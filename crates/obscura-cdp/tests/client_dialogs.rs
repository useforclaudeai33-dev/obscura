//! `confirm()` and friends wait for the CDP client that opted into them.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::Message;

type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn send(client: &mut Client, id: u64, method: &str, params: Value, session: &Value) {
    let mut command = json!({"id": id, "method": method, "params": params});
    if !session.is_null() { command["sessionId"] = session.clone(); }
    client.send(Message::Text(command.to_string().into())).await.unwrap();
}

async fn until(client: &mut Client, wanted: impl Fn(&Value) -> bool) -> Value {
    timeout(Duration::from_secs(30), async {
        loop {
            let Message::Text(text) = client.next().await.unwrap().unwrap() else { continue };
            let message: Value = serde_json::from_str(&text).unwrap();
            if wanted(&message) { return message; }
        }
    }).await.expect("timeout waiting for a message")
}

async fn reply(client: &mut Client, id: u64) -> Value {
    let message = until(client, |message| message["id"] == id).await;
    assert!(message.get("error").is_none(), "{message}");
    message["result"].clone()
}

async fn open(client: &mut Client) -> Value {
    send(client, 1, "Target.createTarget", json!({"url": "about:blank"}), &Value::Null).await;
    let target = reply(client, 1).await;
    json!(format!("{}-session", target["targetId"].as_str().unwrap()))
}

#[tokio::test(flavor = "current_thread")]
async fn a_client_answers_dialogs_and_leaving_releases_the_page() {
    std::env::set_var("OBSCURA_DIALOG_TIMEOUT_MS", "600000");
    let ready = std::env::temp_dir().join(format!("obscura-dialogs-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&ready);
    tokio::task::LocalSet::new().run_until(async {
        let ready_file = ready.clone();
        tokio::task::spawn_local(async move {
            obscura_cdp::server::start_with_serve_options_limit_and_ready_file(
                0, "127.0.0.1", None, false, None, false, None, true, 1, Some(&ready_file)).await.unwrap();
        });
        let start = Instant::now();
        while !ready.exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "server did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let address: Value = serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
        let url = format!("ws://127.0.0.1:{}/devtools/browser", address["port"].as_u64().unwrap());
        let (mut client, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let session = open(&mut client).await;

        for (id, expression, kind, message, default, answer, value) in [
            (10, "confirm('Delete?')", "confirm", "Delete?", "", json!({"accept": true}), json!(true)),
            (20, "confirm()", "confirm", "", "", json!({"accept": false}), json!(false)),
            (30, "prompt('Name', 'draft')", "prompt", "Name", "draft", json!({"accept": true, "promptText": "new"}), json!("new")),
            (40, "prompt('Name')", "prompt", "Name", "", json!({"accept": false}), Value::Null),
            (50, "alert('Done'); 'next'", "alert", "Done", "", json!({"accept": true}), json!("next")),
        ] {
            send(&mut client, id, "Runtime.evaluate", json!({"expression": expression, "returnByValue": true}), &session).await;
            let opening = until(&mut client, |message| message["method"] == "Page.javascriptDialogOpening").await;
            assert_eq!(opening["sessionId"], session);
            let shown = &opening["params"];
            assert_eq!((&shown["type"], &shown["message"], &shown["defaultPrompt"]), (&json!(kind), &json!(message), &json!(default)));
            send(&mut client, id + 1, "Page.handleJavaScriptDialog", answer.clone(), &session).await;
            // The socket thread confirms the answer while the page thread goes
            // on, so the confirmation may arrive before or after the rest.
            let (mut confirmed, mut closed, mut result) = (None, None, None);
            while confirmed.is_none() || closed.is_none() || result.is_none() {
                let message = until(&mut client, |message| message["id"] == id || message["id"] == id + 1
                    || message["method"] == "Page.javascriptDialogClosed").await;
                assert!(message.get("error").is_none(), "{message}");
                if message["id"] == id + 1 { confirmed = Some(()); }
                else if message["id"] == id {
                    assert!(closed.is_some(), "the script went on before its dialog closed");
                    result = Some(message["result"]["result"]["value"].clone());
                } else { closed = Some(message["params"]["result"].clone()); }
            }
            assert_eq!(closed, Some(answer["accept"].clone()));
            assert_eq!(result, Some(value), "{expression}");
        }

        send(&mut client, 60, "Page.handleJavaScriptDialog", json!({"accept": true}), &session).await;
        assert!(until(&mut client, |message| message["id"] == 60).await.get("error").is_some(), "nothing is showing");

        // The only connection slot frees up although its page was waiting.
        send(&mut client, 70, "Runtime.evaluate", json!({"expression": "confirm('Forever?')"}), &session).await;
        until(&mut client, |message| message["method"] == "Page.javascriptDialogOpening").await;
        drop(client);
        let start = Instant::now();
        let mut next = loop {
            if let Ok((client, _)) = tokio_tungstenite::connect_async(&url).await { break client; }
            assert!(start.elapsed() < Duration::from_secs(20), "the page still waits for a client that left");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        open(&mut next).await;
    }).await;
    let _ = std::fs::remove_file(ready);
}
