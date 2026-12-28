//! Regression tests for issue #40, defect 3: a dynamically injected script must
//! be fetched with the headers a browser sends for a script subresource.
//!
//! The server below records the raw request head of every response, so the
//! test checks the browser script headers that actually reached the wire.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use obscura_js::runtime::ObscuraJsRuntime;
use obscura_net::{CookieJar, ObscuraHttpClient};

const SCRIPT_BODY: &str = "globalThis.dynamicScriptLoaded = 1;";
const NAVIGATION_USER_AGENT: &str = "ObscuraScriptHeaderTest/1.0";

/// A local HTTP server that records the raw request head of every request it
/// answers. `respond` builds the whole response for each request.
fn spawn_recording_server_on(
    host: &str,
    respond: impl Fn() -> String + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(format!("{host}:0")).expect("bind local test server");
    let origin = format!("http://{}", listener.local_addr().expect("local address"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let head = read_request_head(&mut stream);
            if head.is_empty() {
                continue;
            }
            captured.lock().expect("request log").push(head);
            let _ = stream.write_all(respond().as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
        }
    });
    (origin, requests)
}

fn spawn_recording_server(
    respond: impl Fn() -> String + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_recording_server_on("127.0.0.1", respond)
}

fn read_request_head(stream: &mut TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn script_response() -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        SCRIPT_BODY.len(),
        SCRIPT_BODY
    )
}

/// Value of a header in a recorded request head, if the request sent it.
fn header_value(request: &str, name: &str) -> Option<String> {
    request
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
}

/// How many times a header was sent in a recorded request head.
fn header_count(request: &str, name: &str) -> usize {
    request
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .count()
}

fn header_names(request: &str) -> Vec<String> {
    request
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(key, _)| key.trim().to_ascii_lowercase())
        .collect()
}

async fn runtime_for(document_url: &str) -> ObscuraJsRuntime {
    let mut runtime = ObscuraJsRuntime::new();
    runtime.set_dom(obscura_dom::parse_html(
        "<!doctype html><html><head></head><body></body></html>",
    ));
    runtime.set_url(document_url);
    let client = ObscuraHttpClient::with_full_options(Arc::new(CookieJar::new()), None, true);
    client.set_user_agent(NAVIGATION_USER_AGENT).await;
    runtime.set_http_client(Arc::new(client));
    runtime.run_page_init();
    runtime
}

/// Injects a classic script element and resolves once it has loaded.
async fn inject_script(runtime: &mut ObscuraJsRuntime, src: &str) {
    let source = format!(
        r#"(async () => {{
            await new Promise((resolve, reject) => {{
                const script = document.createElement('script');
                script.src = {src:?};
                script.onload = () => resolve(true);
                script.onerror = () => reject(new Error('dynamic script failed to load'));
                document.head.appendChild(script);
            }});
            return globalThis.dynamicScriptLoaded === 1;
        }})()"#
    );
    let value = runtime
        .evaluate_for_cdp(&source, true, true)
        .await
        .expect("dynamic script evaluation")
        .value
        .expect("dynamic script value");
    assert_eq!(
        value,
        serde_json::json!(true),
        "the injected script must run"
    );
}

fn only_request(requests: &Arc<Mutex<Vec<String>>>) -> String {
    let logged = requests.lock().expect("request log").clone();
    assert_eq!(
        logged.len(),
        1,
        "expected exactly one request, got {logged:?}"
    );
    logged.into_iter().next().expect("recorded request")
}

/// A script loaded from the document's own origin carries the full browser
/// script subresource header set.
#[tokio::test(flavor = "current_thread")]
async fn a_same_origin_dynamic_script_is_fetched_with_browser_script_headers() {
    let (origin, requests) = spawn_recording_server(script_response);
    let document_url = format!("{origin}/page");
    let mut runtime = runtime_for(&document_url).await;

    inject_script(&mut runtime, &format!("{origin}/dynamic.js")).await;

    let request = only_request(&requests);
    assert_eq!(
        header_value(&request, "accept").as_deref(),
        Some("*/*"),
        "a script subresource is requested with `Accept: */*`: {request}"
    );
    assert_eq!(
        header_value(&request, "referer").as_deref(),
        Some(document_url.as_str()),
        "a same-origin script subresource carries the document URL as Referer: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-dest").as_deref(),
        Some("script"),
        "a script subresource declares `Sec-Fetch-Dest: script`: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-mode").as_deref(),
        Some("no-cors"),
        "a script subresource declares `Sec-Fetch-Mode: no-cors`: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-site").as_deref(),
        Some("same-origin"),
        "a script served by the document's own origin is `same-origin`: {request}"
    );
    assert_eq!(
        header_value(&request, "user-agent").as_deref(),
        Some(NAVIGATION_USER_AGENT),
        "a script subresource uses the navigation's User-Agent: {request}"
    );
    for name in [
        "accept",
        "referer",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
    ] {
        assert_eq!(
            header_count(&request, name),
            1,
            "`{name}` must be sent exactly once: {request}"
        );
    }
}

/// A script on another origin of the same site is `same-site`, and the
/// Referer is trimmed to the document origin exactly as a browser's default
/// referrer policy does.
#[tokio::test(flavor = "current_thread")]
async fn a_same_site_dynamic_script_reports_same_site_and_trims_the_referer() {
    let (document_origin, _document_requests) = spawn_recording_server(script_response);
    let (script_origin, script_requests) = spawn_recording_server(script_response);
    let document_url = format!("{document_origin}/page");
    let mut runtime = runtime_for(&document_url).await;

    inject_script(&mut runtime, &format!("{script_origin}/dynamic.js")).await;

    let request = only_request(&script_requests);
    assert_eq!(
        header_value(&request, "sec-fetch-site").as_deref(),
        Some("same-site"),
        "another origin of the same site is `same-site`: {request}"
    );
    assert_eq!(
        header_value(&request, "referer").as_deref(),
        Some(format!("{document_origin}/").as_str()),
        "a cross-origin script subresource carries only the document origin: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-dest").as_deref(),
        Some("script"),
        "a script subresource declares `Sec-Fetch-Dest: script`: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-mode").as_deref(),
        Some("no-cors"),
        "a script subresource declares `Sec-Fetch-Mode: no-cors`: {request}"
    );
    assert_eq!(
        header_value(&request, "accept").as_deref(),
        Some("*/*"),
        "a script subresource is requested with `Accept: */*`: {request}"
    );
}

/// A script on another site is `cross-site`.
#[tokio::test(flavor = "current_thread")]
async fn a_cross_site_dynamic_script_reports_cross_site() {
    let (document_origin, _document_requests) = spawn_recording_server(script_response);
    let (script_origin, script_requests) = spawn_recording_server_on("127.0.0.2", script_response);
    let document_url = format!("{document_origin}/page");
    let mut runtime = runtime_for(&document_url).await;

    inject_script(&mut runtime, &format!("{script_origin}/dynamic.js")).await;

    let request = only_request(&script_requests);
    assert_eq!(
        header_value(&request, "sec-fetch-site").as_deref(),
        Some("cross-site"),
        "another site is `cross-site`: {request}"
    );
    assert_eq!(
        header_value(&request, "referer").as_deref(),
        Some(format!("{document_origin}/").as_str()),
        "a cross-site script subresource carries only the document origin: {request}"
    );
    assert_eq!(
        header_value(&request, "sec-fetch-dest").as_deref(),
        Some("script"),
        "a script subresource declares `Sec-Fetch-Dest: script`: {request}"
    );
}

/// Every hop of a redirected script fetch is re-evaluated against the document
/// URL, and a hop that left the document's origin never claims `same-origin`.
#[tokio::test(flavor = "current_thread")]
async fn a_redirected_dynamic_script_recomputes_the_site_per_hop() {
    let (final_origin, final_requests) = spawn_recording_server(script_response);
    let location = format!("{final_origin}/final.js");
    let (redirect_origin, redirect_requests) = spawn_recording_server(move || {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    });
    let document_url = format!("{redirect_origin}/page");
    let mut runtime = runtime_for(&document_url).await;

    inject_script(&mut runtime, &format!("{redirect_origin}/dynamic.js")).await;

    let first = only_request(&redirect_requests);
    assert_eq!(
        header_value(&first, "sec-fetch-site").as_deref(),
        Some("same-origin"),
        "the first hop is served by the document's own origin: {first}"
    );
    let second = only_request(&final_requests);
    assert_eq!(
        header_value(&second, "sec-fetch-site").as_deref(),
        Some("same-site"),
        "a redirected hop is classified against the document, never upgraded to same-origin: {second}"
    );
    assert_eq!(
        header_value(&second, "referer").as_deref(),
        Some(format!("{redirect_origin}/").as_str()),
        "the Referer stays the document across a redirect: {second}"
    );
    assert_eq!(
        header_value(&second, "sec-fetch-dest").as_deref(),
        Some("script"),
        "a script subresource declares `Sec-Fetch-Dest: script`: {second}"
    );
}

async fn assert_script_redirect_back_to_document(host: &str, expected_site: &str) {
    let (document_origin, document_requests) = spawn_recording_server(script_response);
    let location = format!("{document_origin}/script.js");
    let (redirect_origin, redirect_requests) = spawn_recording_server(move || {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    });
    let redirect_url = redirect_origin.replace("127.0.0.1", host);
    let mut runtime = runtime_for(&format!("{document_origin}/page?private=1")).await;
    inject_script(&mut runtime, &format!("{redirect_url}/redirect.js")).await;

    let first = only_request(&redirect_requests);
    assert_eq!(header_value(&first, "sec-fetch-site").as_deref(), Some(expected_site));
    let final_request = only_request(&document_requests);
    assert_eq!(header_value(&final_request, "sec-fetch-site").as_deref(), Some(expected_site));
    assert_eq!(
        header_value(&final_request, "referer").as_deref(),
        Some(format!("{document_origin}/").as_str()),
        "a redirect through another origin must not reveal the document path: {final_request}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_same_site_redirect_back_to_the_document_keeps_its_site_and_referrer() {
    assert_script_redirect_back_to_document("127.0.0.1", "same-site").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_cross_site_redirect_back_to_the_document_keeps_its_site_and_referrer() {
    assert_script_redirect_back_to_document("localhost", "cross-site").await;
}

/// fetch() carries its own fetch metadata, never a script's or a navigation's.
#[tokio::test(flavor = "current_thread")]
async fn a_plain_fetch_carries_fetch_metadata() {
    let (origin, requests) = spawn_recording_server(script_response);
    let document_url = format!("{origin}/page");
    let mut runtime = runtime_for(&document_url).await;

    let value = runtime
        .evaluate_for_cdp(
            r#"(async () => (await fetch("/data.js")).text())()"#,
            true,
            true,
        )
        .await
        .expect("fetch evaluation")
        .value
        .expect("fetch value");
    assert_eq!(value, serde_json::json!(SCRIPT_BODY));

    let request = only_request(&requests);
    for (name, expected) in [
        ("accept", "*/*"),
        ("referer", document_url.as_str()),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-origin"),
    ] {
        assert_eq!(header_value(&request, name).as_deref(), Some(expected), "{name}: {request}");
        assert_eq!(header_count(&request, name), 1, "{name}: {request}");
    }
}

/// The same request over the stealth transport, whose defaults describe a
/// navigation.
#[cfg(feature = "stealth")]
#[tokio::test(flavor = "current_thread")]
async fn a_stealth_fetch_does_not_claim_to_be_a_navigation() {
    let (origin, requests) = spawn_recording_server(script_response);
    let document_url = format!("{origin}/page");
    let mut runtime = runtime_for(&document_url).await;
    runtime.set_stealth_client(Arc::new(obscura_net::StealthHttpClient::with_proxy(
        Arc::new(CookieJar::new()), None, true,
    )));
    runtime
        .evaluate_for_cdp(r#"(async () => (await fetch("/data.js")).text())()"#, true, true)
        .await
        .expect("fetch evaluation");
    let request = only_request(&requests);
    for (name, expected) in [
        ("accept", "*/*"),
        ("referer", document_url.as_str()),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=1, i"),
    ] {
        assert_eq!(header_value(&request, name).as_deref(), Some(expected), "{name}: {request}");
        assert_eq!(header_count(&request, name), 1, "{name}: {request}");
    }
}

/// sendBeacon() reports true for a request it really sends.
#[tokio::test(flavor = "current_thread")]
async fn send_beacon_posts_its_data() {
    let (origin, requests) = spawn_recording_server(script_response);
    let document_url = format!("{origin}/page");
    let mut runtime = runtime_for(&document_url).await;
    let value = runtime
        .evaluate_for_cdp(
            r#"(async () => {
                const queued = navigator.sendBeacon('/vitals', 'hello');
                const oversized = navigator.sendBeacon('/vitals', new Uint8Array(65537));
                let rejected = '';
                try { navigator.sendBeacon('ftp://example.com/', ''); } catch (error) { rejected = error.name; }
                await (await fetch('/after')).text();
                return [queued, oversized, rejected];
            })()"#,
            true,
            true,
        )
        .await
        .expect("beacon evaluation")
        .value
        .expect("beacon value");
    assert_eq!(value, serde_json::json!([true, false, "TypeError"]));
    let logged = requests.lock().expect("request log").clone();
    let beacons: Vec<_> = logged.iter().filter(|request| request.starts_with("POST /vitals ")).collect();
    assert_eq!(beacons.len(), 1, "{logged:?}");
    let beacon = beacons[0];
    assert_eq!(header_value(beacon, "content-type").as_deref(), Some("text/plain;charset=UTF-8"));
    assert_eq!(header_value(beacon, "content-length").as_deref(), Some("5"));
    assert_eq!(header_value(beacon, "sec-fetch-mode").as_deref(), Some("no-cors"));
    assert_eq!(header_value(beacon, "origin").as_deref(), Some(origin.as_str()));
}

/// What a request is for decides its headers: a text body names its type, the
/// cache mode reaches the wire, and a frame announces a navigation.
#[tokio::test(flavor = "current_thread")]
async fn request_headers_follow_the_body_cache_mode_and_destination() {
    let (origin, requests) = spawn_recording_server(script_response);
    let document_url = format!("{origin}/page");
    let mut runtime = runtime_for(&document_url).await;
    runtime
        .evaluate_for_cdp(
            r#"(async () => {
                await (await fetch('/text', {method: 'POST', body: 'a'})).text();
                await (await fetch('/json', {method: 'POST', body: '{}', headers: {'content-type': 'application/json'}})).text();
                await (await fetch('/fresh', {cache: 'no-store'})).text();
                const frame = document.createElement('iframe');
                frame.src = '/frame';
                document.body.append(frame);
                // The frame's request started first; these round trips let it land.
                for (let i = 0; i < 20; i++) await (await fetch('/after')).text();
            })()"#,
            true,
            true,
        )
        .await
        .expect("request evaluation");
    let logged = requests.lock().expect("request log").clone();
    let request = |path: &str| {
        logged
            .iter()
            .find(|request| request.lines().next().is_some_and(|line| line.contains(&format!(" {path} "))))
            .unwrap_or_else(|| panic!("no request for {path}: {logged:?}"))
    };
    for (path, name, expected) in [
        ("/text", "content-type", Some("text/plain;charset=UTF-8")),
        ("/json", "content-type", Some("application/json")),
        ("/fresh", "cache-control", Some("no-cache")),
        ("/fresh", "pragma", Some("no-cache")),
        ("/after", "cache-control", None),
        ("/frame", "sec-fetch-dest", Some("iframe")),
        ("/frame", "sec-fetch-mode", Some("navigate")),
        ("/frame", "sec-fetch-site", Some("same-origin")),
        ("/frame", "upgrade-insecure-requests", Some("1")),
        ("/frame", "referer", Some(document_url.as_str())),
    ] {
        assert_eq!(header_value(request(path), name).as_deref(), expected, "{path} {name}");
    }
}
