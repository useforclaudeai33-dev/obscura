//! `alert()`, `confirm()` and `prompt()` answered by a CDP client.
//!
//! These calls block page script, and with it the connection thread that owns
//! the page, so the question and its answer have to travel on the socket's I/O
//! thread. That is the same reason `Runtime.terminateExecution` is served there.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use obscura_js::ops::{DialogHandler, DialogRequest};
use serde_json::json;
use tokio::sync::mpsc::UnboundedSender;

use crate::dispatch::InterruptRoutes;
use crate::types::{CdpEvent, CdpRequest, CdpResponse};

/// How long a dialog waits for its client. `None` keeps dialogs
/// noninteractive, so a client that never answers cannot freeze its page.
pub(crate) fn configured_timeout() -> Option<Duration> {
    std::env::var("OBSCURA_DIALOG_TIMEOUT_MS").ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|&ms: &u64| ms > 0)
        .map(Duration::from_millis)
}

struct Open {
    page: String,
    /// `Some(None)` is a dismissal, `Some(Some(text))` an acceptance.
    answer: Option<Option<String>>,
}

#[derive(Default)]
struct State {
    /// The connection's writer; `None` before it connects and after it leaves.
    client: Option<UnboundedSender<String>>,
    open: Option<Open>,
}

#[derive(Default)]
pub(crate) struct Dialogs {
    routes: InterruptRoutes,
    state: Mutex<State>,
    answered: Condvar,
}

impl Dialogs {
    pub(crate) fn new(routes: InterruptRoutes) -> Self {
        Self { routes, ..Default::default() }
    }

    pub(crate) fn connect(&self, client: UnboundedSender<String>) {
        self.state.lock().unwrap().client = Some(client);
    }

    /// The client is gone: release a waiting page, and never wait again.
    pub(crate) fn disconnect(&self) {
        let mut state = self.state.lock().unwrap();
        state.client = None;
        if let Some(open) = &mut state.open { open.answer.get_or_insert(None); }
        self.answered.notify_all();
    }

    pub(crate) fn handler(self: &Arc<Self>, timeout: Duration) -> DialogHandler {
        let dialogs = self.clone();
        Arc::new(move |request| dialogs.ask(request, timeout))
    }

    fn ask(&self, request: DialogRequest, timeout: Duration) -> Option<String> {
        let sessions: Vec<String> = self.routes.lock().unwrap().iter()
            .filter(|(_, page)| **page == request.page_id)
            .map(|(session, _)| session.clone()).collect();
        let mut state = self.state.lock().unwrap();
        let client = state.client.clone()?;
        if sessions.is_empty() { return None; }
        let emit = |method: &str, params: serde_json::Value| for session in &sessions {
            let event = CdpEvent { method: method.into(), params: params.clone(), session_id: Some(session.clone()) };
            if let Ok(text) = serde_json::to_string(&event) { let _ = client.send(text); }
        };
        state.open = Some(Open { page: request.page_id, answer: None });
        emit("Page.javascriptDialogOpening", json!({"url": request.url, "type": request.kind,
            "message": request.message, "hasBrowserHandler": false, "defaultPrompt": request.default_prompt}));
        let deadline = Instant::now() + timeout;
        while state.open.as_ref().is_some_and(|open| open.answer.is_none()) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { break; }
            state = self.answered.wait_timeout(state, left).unwrap().0;
        }
        let answer = state.open.take().and_then(|open| open.answer).flatten();
        emit("Page.javascriptDialogClosed", json!({"result": answer.is_some(), "userInput": answer.as_deref().unwrap_or("")}));
        answer
    }

    /// Serve `Page.handleJavaScriptDialog` for a page that is waiting. `None`
    /// leaves the command to the dispatcher, which owns `beforeunload`.
    pub(crate) fn handle(&self, request: &CdpRequest) -> Option<CdpResponse> {
        if request.method != "Page.handleJavaScriptDialog" { return None; }
        let page = self.routes.lock().unwrap().get(request.session_id.as_ref()?)?.clone();
        let mut state = self.state.lock().unwrap();
        let open = state.open.as_mut().filter(|open| open.page == page && open.answer.is_none())?;
        let Some(accept) = request.params.get("accept").and_then(|value| value.as_bool()) else {
            return Some(CdpResponse::error(request.id, -32602, "accept required".into(), request.session_id.clone()));
        };
        let text = request.params.get("promptText").and_then(|value| value.as_str()).unwrap_or("");
        open.answer = Some(accept.then(|| text.to_string()));
        self.answered.notify_all();
        Some(CdpResponse::success(request.id, json!({}), request.session_id.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> DialogRequest {
        DialogRequest { page_id: "page-1".into(), url: String::new(), kind: "confirm".into(),
            message: "Sure?".into(), default_prompt: String::new() }
    }

    #[test]
    fn nobody_to_ask_dismisses_at_once_and_silence_dismisses_in_time() {
        let routes = InterruptRoutes::default();
        let dialogs = Dialogs::new(routes.clone());
        let hour = Duration::from_secs(3600);
        assert_eq!(dialogs.ask(request(), hour), None, "no client");
        let (client, mut sent) = tokio::sync::mpsc::unbounded_channel();
        dialogs.connect(client);
        assert_eq!(dialogs.ask(request(), hour), None, "no session on this page");
        assert!(sent.try_recv().is_err());

        routes.lock().unwrap().insert("session-1".into(), "page-1".into());
        assert_eq!(dialogs.ask(request(), Duration::from_millis(30)), None);
        assert!(sent.try_recv().unwrap().contains("javascriptDialogOpening"));
        assert!(sent.try_recv().unwrap().contains("javascriptDialogClosed"));

        dialogs.disconnect();
        assert_eq!(dialogs.ask(request(), hour), None, "client left");
    }
}
