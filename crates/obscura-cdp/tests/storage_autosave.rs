//! A connection's storage reaches the profile while the connection is open, so
//! killing the process does not lose the whole session.

use std::path::Path;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use obscura_browser::BrowserContext;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message};

type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn call(ws: &mut Ws, method: &str, params: Value, session: Option<&str>) -> Value {
    let mut command = json!({"id":1, "method":method, "params":params});
    if let Some(session) = session { command["sessionId"] = json!(session); }
    ws.send(Message::Text(command.to_string().into())).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next()).await
            .unwrap_or_else(|_| panic!("timeout waiting for {method}"))
            .expect("connection closed").unwrap();
        let Message::Text(text) = frame else { continue };
        let reply: Value = serde_json::from_str(&text).unwrap();
        if reply["id"].as_u64() != Some(1) { continue; }
        assert!(reply.get("error").is_none(), "{method}: {reply}");
        return reply["result"].clone();
    }
}

async fn evaluate(ws: &mut Ws, session: &str, expression: &str) -> Value {
    let result = call(ws, "Runtime.evaluate", json!({
        "expression":expression, "returnByValue":true, "awaitPromise":true,
    }), Some(session)).await;
    assert!(result.get("exceptionDetails").is_none(), "{result}");
    result["result"]["value"].clone()
}

async fn page(ws: &mut Ws, url: &str) -> String {
    let created = call(ws, "Target.createTarget", json!({"url":"about:blank"}), None).await;
    let session = format!("{}-session", created["targetId"].as_str().unwrap());
    call(ws, "Page.navigate", json!({"url":url, "waitUntil":"load"}), Some(&session)).await;
    session
}

async fn wait_for_profile(dir: &Path, origin: &str, expected: &[(String, String)]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let loaded = BrowserContext::with_storage("reload".into(), Some(dir.to_owned()));
        let entries = loaded.local_storage.snapshot(origin);
        if entries == expected { return; }
        assert!(tokio::time::Instant::now() < deadline, "profile: {entries:?}, expected: {expected:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_cookie(dir: &Path, name: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match std::fs::read(dir.join("cookies.json")) {
            Ok(bytes) => {
                let cookies: Value = serde_json::from_slice(&bytes).unwrap();
                if cookies.as_array().unwrap().iter().any(|cookie| cookie["name"] == name) { return; }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("reading cookie persistence acknowledgement: {error}"),
        }
        assert!(tokio::time::Instant::now() < deadline, "connection did not persist cookie {name}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn open_connections_storage_is_saved_periodically() {
    std::env::set_var("OBSCURA_STORAGE_AUTOSAVE_MS", "50");
    let fixture = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", fixture.local_addr().unwrap());
    let fixture_task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = fixture.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0; 4096];
                socket.read(&mut request).await.unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\n<p>storage</p>")
                    .await.unwrap();
            });
        }
    });
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("obscura-storage-autosave-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let ready = root.join("ready.json");
    tokio::task::LocalSet::new().run_until(async {
        let storage_dir = root.clone();
        let ready_file = ready.clone();
        tokio::task::spawn_local(async move {
            obscura_cdp::server::start_with_serve_options_limit_and_ready_file(
                0, "127.0.0.1", None, false, None, false, Some(storage_dir), true, 8,
                Some(&ready_file)).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(tokio::time::Instant::now() < deadline, "server did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let address: Value = serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
        let endpoint = format!("ws://127.0.0.1:{}/devtools/browser", address["port"].as_u64().unwrap());
        let (mut ws, _) = connect_async(&endpoint).await.unwrap();
        let session = page(&mut ws, &format!("{origin}/")).await;
        evaluate(&mut ws, &session,
            "(() => {localStorage.setItem('kept','1');localStorage.setItem('gone','x');document.cookie='autosaved=yes';return true})()").await;
        wait_for_profile(&root, &origin, &[("kept".into(), "1".into()), ("gone".into(), "x".into())]).await;
        wait_for_cookie(&root, "autosaved").await;
        // Later changes are measured against what was saved, not against the start.
        evaluate(&mut ws, &session,
            "(() => {localStorage.setItem('kept','2');localStorage.removeItem('gone');return true})()").await;
        wait_for_profile(&root, &origin, &[("kept".into(), "2".into())]).await;
        assert_eq!(evaluate(&mut ws, &session, "localStorage.getItem('kept')").await, json!("2"));
        // The connection is still open: nothing above came from its shutdown.
        ws.close(None).await.unwrap();
    }).await;
    fixture_task.abort();
    let _ = std::fs::remove_dir_all(root);
}
