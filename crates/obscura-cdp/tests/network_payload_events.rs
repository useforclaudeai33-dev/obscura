//! What a page sends, and what its WebSockets carry, is visible to CDP clients.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use obscura_cdp::dispatch::{dispatch, CdpContext};
use obscura_cdp::types::{CdpRequest, CdpResponse};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const SESSION: &str = "session-1";

async fn send(ctx: &mut CdpContext, method: &str, params: Value) -> CdpResponse {
    dispatch(&CdpRequest { id: 1, method: method.into(), params, session_id: Some(SESSION.into()) }, ctx).await
}

async fn cdp(ctx: &mut CdpContext, method: &str, params: Value) -> Value {
    let response = send(ctx, method, params).await;
    assert!(response.error.is_none(), "CDP {method} failed: {:?}", response.error);
    response.result.unwrap_or_else(|| json!({}))
}

async fn evaluate(ctx: &mut CdpContext, expression: &str) -> Value {
    let result = cdp(ctx, "Runtime.evaluate",
        json!({"expression": expression, "awaitPromise": true, "returnByValue": true})).await;
    assert!(result.get("exceptionDetails").is_none(), "{result}");
    result["result"]["value"].clone()
}

/// Serves `page` at `/`, and answers other requests with `ok` once their
/// whole body has arrived.
async fn http_server(page: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 16_384];
                loop {
                    let read = socket.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 { return; }
                    request.extend_from_slice(&chunk[..read]);
                    let Some(head) = request.windows(4).position(|part| part == b"\r\n\r\n") else { continue };
                    let length = String::from_utf8_lossy(&request[..head]).lines()
                        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok()))
                        .unwrap_or(0);
                    if request.len() >= head + 4 + length { break; }
                }
                let body = if request.starts_with(b"GET / ") { page } else { "ok" };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    base
}

async fn context(page: &'static str) -> CdpContext {
    std::env::set_var("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    let base = http_server(page).await;
    let mut ctx = CdpContext::new();
    let page_id = ctx.create_page();
    ctx.sessions.insert(SESSION.into(), page_id);
    cdp(&mut ctx, "Network.enable", json!({})).await;
    cdp(&mut ctx, "Page.navigate", json!({"url": format!("{base}/"), "waitUntil": "networkidle0"})).await;
    ctx
}

fn sent<'a>(ctx: &'a CdpContext, path: &str) -> &'a Value {
    &ctx.pending_events.iter()
        .find(|event| event.method == "Network.requestWillBeSent"
            && event.params["request"]["url"].as_str().is_some_and(|url| url.ends_with(path)))
        .unwrap_or_else(|| panic!("no request for {path}")).params
}

#[tokio::test(flavor = "current_thread")]
async fn script_request_bodies_are_reported_and_retrievable() {
    // Requests made while the document loads are reported with the navigation.
    let mut ctx = context(r#"<script>globalThis.done = (async () => {
        const post = (path, body) => fetch(path, {method: 'POST', body}).then(response => response.text());
        await post('/text', 'name=caf\u00e9');
        await post('/binary', new Uint8Array([0, 200, 255]));
        await post('/large', 'x'.repeat(100000));
        await fetch('/plain').then(response => response.text());
        await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', '/xhr');
            xhr.onload = resolve;
            xhr.onerror = reject;
            xhr.send('{"a":1}');
        });
        return true;
    })()</script>"#).await;
    assert_eq!(evaluate(&mut ctx, "globalThis.done").await, true);

    let text = sent(&ctx, "/text")["request"].clone();
    assert_eq!(text["hasPostData"], true);
    assert_eq!(text["postData"], "name=caf\u{e9}");
    assert_eq!(text["postDataEntries"], json!([{"bytes": BASE64.encode("name=caf\u{e9}")}]));
    assert_eq!(sent(&ctx, "/xhr")["request"]["postData"], r#"{"a":1}"#);

    let binary = sent(&ctx, "/binary")["request"].clone();
    assert_eq!(binary["hasPostData"], true);
    assert!(binary.get("postData").is_none(), "{binary}");
    assert_eq!(binary["postDataEntries"], json!([{"bytes": BASE64.encode([0u8, 200, 255])}]));

    let large = sent(&ctx, "/large").clone();
    assert_eq!(large["request"]["hasPostData"], true);
    assert!(large["request"].get("postData").is_none());
    let full = cdp(&mut ctx, "Network.getRequestPostData", json!({"requestId": large["requestId"]})).await;
    assert_eq!(full["postData"].as_str().map(str::len), Some(100_000));

    let plain = sent(&ctx, "/plain").clone();
    assert!(plain["request"].get("hasPostData").is_none());
    let missing = send(&mut ctx, "Network.getRequestPostData", json!({"requestId": plain["requestId"]})).await;
    assert!(missing.error.is_some());
}

async fn echo_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/socket", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else { return };
                while let Some(Ok(message)) = socket.next().await {
                    if matches!(message, Message::Text(_) | Message::Binary(_)) && socket.send(message).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

fn exchange(url: &str) -> String {
    format!(r#"(async () => {{
        const socket = new WebSocket({url:?});
        await new Promise((resolve, reject) => {{ socket.onopen = resolve; socket.onerror = reject; }});
        for (const message of ['hello', new Uint8Array([1, 2, 250])]) {{
            const reply = new Promise(resolve => socket.addEventListener('message', resolve, {{once: true}}));
            socket.send(message);
            await reply;
        }}
        const closed = new Promise(resolve => {{ socket.onclose = resolve; }});
        socket.close();
        await closed;
        return true;
    }})()"#)
}

#[tokio::test(flavor = "current_thread")]
async fn page_websockets_emit_network_events() {
    let mut ctx = context("<p>sockets</p>").await;
    ctx.pending_events.clear();
    let url = echo_server().await;
    evaluate(&mut ctx, &exchange(&url)).await;
    evaluate(&mut ctx, "1").await;

    let events = ctx.pending_events.iter()
        .filter(|event| event.method.starts_with("Network.webSocket")).collect::<Vec<_>>();
    assert!(events.iter().all(|event| event.session_id.as_deref() == Some(SESSION)));
    let binary = BASE64.encode([1u8, 2, 250]);
    let summary = events.iter().map(|event| {
        let response = &event.params["response"];
        (event.method.trim_start_matches("Network.webSocket"), response["opcode"].as_u64(), response["payloadData"].as_str())
    }).collect::<Vec<_>>();
    assert_eq!(summary, [
        ("Created", None, None),
        ("WillSendHandshakeRequest", None, None),
        ("HandshakeResponseReceived", None, None),
        ("FrameSent", Some(1), Some("hello")),
        ("FrameReceived", Some(1), Some("hello")),
        ("FrameSent", Some(2), Some(binary.as_str())),
        ("FrameReceived", Some(2), Some(binary.as_str())),
        ("Closed", None, None),
    ]);
    assert_eq!(events[0].params["url"], url);
    let first = events[0].params["requestId"].clone();
    assert!(events.iter().all(|event| event.params["requestId"] == first));

    // Another socket has another id, and a client that disabled the domain
    // hears nothing about it.
    ctx.pending_events.clear();
    evaluate(&mut ctx, &exchange(&url)).await;
    evaluate(&mut ctx, "1").await;
    assert!(ctx.pending_events.iter().any(|event| event.method == "Network.webSocketCreated" && event.params["requestId"] != first));
    cdp(&mut ctx, "Network.disable", json!({})).await;
    ctx.pending_events.clear();
    evaluate(&mut ctx, &exchange(&url)).await;
    evaluate(&mut ctx, "1").await;
    assert!(!ctx.pending_events.iter().any(|event| event.method.starts_with("Network.webSocket")));
}

/// The same through a real connection: some commands are answered before they
/// reach the dispatcher, which the tests above call directly.
#[tokio::test(flavor = "current_thread")]
async fn clients_of_the_server_receive_websocket_events() {
    let url = echo_server().await;
    let ready = std::env::temp_dir().join(format!("obscura-network-events-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&ready);
    tokio::task::LocalSet::new().run_until(async {
        let ready_file = ready.clone();
        tokio::task::spawn_local(async move {
            obscura_cdp::server::start_with_serve_options_limit_and_ready_file(
                0, "127.0.0.1", None, false, None, false, None, true, 8, Some(&ready_file)).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        while !ready.exists() {
            assert!(tokio::time::Instant::now() < deadline, "server did not start");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let address: Value = serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
        let (mut client, _) = tokio_tungstenite::connect_async(
            format!("ws://127.0.0.1:{}/devtools/browser", address["port"].as_u64().unwrap())).await.unwrap();
        let mut events = Vec::new();
        let mut session = Value::Null;
        for (id, method, params) in [
            (1, "Target.createTarget", json!({"url": "about:blank"})),
            (2, "Network.enable", json!({})),
            (3, "Runtime.evaluate", json!({"expression": exchange(&url), "awaitPromise": true, "returnByValue": true})),
            (4, "Runtime.evaluate", json!({"expression": "1"})),
        ] {
            let mut command = json!({"id": id, "method": method, "params": params});
            if !session.is_null() { command["sessionId"] = session.clone(); }
            client.send(Message::Text(command.to_string().into())).await.unwrap();
            loop {
                let frame = tokio::time::timeout_at(deadline, client.next()).await
                    .unwrap_or_else(|_| panic!("timeout waiting for {method}")).unwrap().unwrap();
                let Message::Text(text) = frame else { continue };
                let message: Value = serde_json::from_str(&text).unwrap();
                if message["id"] == id {
                    assert!(message.get("error").is_none(), "{message}");
                    if id == 1 { session = json!(format!("{}-session", message["result"]["targetId"].as_str().unwrap())); }
                    break;
                }
                if let Some(name) = message["method"].as_str().and_then(|name| name.strip_prefix("Network.webSocket")) {
                    assert_eq!(message["sessionId"], session);
                    events.push(name.to_string());
                }
            }
        }
        assert_eq!(events, ["Created", "WillSendHandshakeRequest", "HandshakeResponseReceived",
            "FrameSent", "FrameReceived", "FrameSent", "FrameReceived", "Closed"]);
        let _ = client.close(None).await;
    }).await;
    let _ = std::fs::remove_file(ready);
}
