use serde_json::{json, Value};

use crate::cookie_params::{parse_cdp_cookie, parse_delete_cookies_params};
use crate::dispatch::CdpContext;
use crate::domains::network::cookie_info_to_cdp_json;

fn cookie_jar_for(
    ctx: &CdpContext,
    params: &Value,
    session_id: &Option<String>,
) -> Result<std::sync::Arc<obscura_net::CookieJar>, String> {
    match params.get("browserContextId").and_then(|value| value.as_str()) {
        Some(id) => ctx
            .browser_context(id)
            .map(|context| context.cookie_jar.clone())
            .ok_or_else(|| format!("Browser context not found: {}", id)),
        None => Ok(ctx
            .get_session_page(session_id)
            .map(|page| page.context.cookie_jar.clone())
            .unwrap_or_else(|| ctx.default_context.cookie_jar.clone())),
    }
}

/// The `DOMStorage` domain over the context's `localStorage`. Values are read
/// from the browser side, without running script in the page.
pub fn handle_dom_storage(
    method: &str,
    params: &Value,
    ctx: &CdpContext,
    session_id: &Option<String>,
) -> Result<Value, String> {
    if matches!(method, "enable" | "disable") { return Ok(json!({})); }
    let id = params.get("storageId").ok_or("storageId required")?;
    if id.get("isLocalStorage").and_then(Value::as_bool) != Some(true) {
        return Err("Only localStorage is supported".to_string());
    }
    let origin = id.get("securityOrigin").or_else(|| id.get("storageKey"))
        .and_then(Value::as_str).and_then(|origin| url::Url::parse(origin).ok())
        .map(|url| url.origin()).filter(|origin| origin.is_tuple())
        .ok_or("Invalid storage origin")?.ascii_serialization();
    let store = match session_id {
        Some(_) => &ctx.get_session_page(session_id).ok_or("No page for session")?.context.local_storage,
        None => &ctx.default_context.local_storage,
    };
    let text = |name: &str| params.get(name).and_then(Value::as_str)
        .map(str::to_string).ok_or_else(|| format!("{name} required"));
    match method {
        "getDOMStorageItems" => Ok(json!({ "entries": store.snapshot(&origin) })),
        "setDOMStorageItem" => {
            if store.set(&origin, text("key")?, text("value")?) { Ok(json!({})) }
            else { Err("Storage quota exceeded".to_string()) }
        }
        "removeDOMStorageItem" => {
            store.remove(&origin, &text("key")?);
            Ok(json!({}))
        }
        "clear" => {
            for (key, _) in store.snapshot(&origin) { store.remove(&origin, &key); }
            Ok(json!({}))
        }
        _ => Err(format!("Unknown DOMStorage method: {method}")),
    }
}

pub async fn handle(
    method: &str,
    params: &Value,
    ctx: &mut CdpContext,
    session_id: &Option<String>,
) -> Result<Value, String> {
    match method {
        "getCookies" => {
            let cookies = cookie_jar_for(ctx, params, session_id)?.get_all_cookies();
            let cdp_cookies: Vec<Value> = cookies.iter().map(cookie_info_to_cdp_json).collect();
            Ok(json!({ "cookies": cdp_cookies }))
        }
        "setCookies" => {
            if let Some(cookies) = params.get("cookies").and_then(|v| v.as_array()) {
                let parsed: Vec<_> = cookies.iter().filter_map(parse_cdp_cookie).collect();
                cookie_jar_for(ctx, params, session_id)?.set_cookies_from_cdp_with_scope(
                    parsed
                        .into_iter()
                        .map(|cookie| (cookie.cookie, cookie.host_only)),
                );
            }
            Ok(json!({}))
        }
        "clearCookies" => {
            cookie_jar_for(ctx, params, session_id)?.clear();
            Ok(json!({}))
        }
        "deleteCookies" => {
            if let Some(filter) = parse_delete_cookies_params(params) {
                cookie_jar_for(ctx, params, session_id)?.delete_cookies_filtered(
                    &filter.name,
                    &filter.domain,
                    filter.path.as_deref(),
                );
            }
            Ok(json!({}))
        }
        _ => Ok(json!({})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obscura_net::CookieInfo;

    fn sample_cookie(value: &str) -> CookieInfo {
        CookieInfo {
            name: "sid".to_string(),
            value: value.to_string(),
            domain: "example.com".to_string(),
            path: "/".to_string(),
            secure: false,
            http_only: false,
            same_site: String::new(),
            expires: None,
        }
    }

    #[tokio::test]
    async fn clear_cookies_is_scoped_to_browser_context() {
        let mut ctx = CdpContext::new();
        let browser_context_id = ctx.create_browser_context();
        ctx.browser_context(&browser_context_id)
            .unwrap()
            .cookie_jar
            .set_cookies_from_cdp(vec![sample_cookie("isolated")]);
        ctx.default_context
            .cookie_jar
            .set_cookies_from_cdp(vec![sample_cookie("default")]);

        handle(
            "clearCookies",
            &json!({ "browserContextId": browser_context_id }),
            &mut ctx,
            &None,
        )
        .await
        .unwrap();

        assert!(ctx
            .browser_context(&browser_context_id)
            .unwrap()
            .cookie_jar
            .get_all_cookies()
            .is_empty());
        let default = ctx.default_context.cookie_jar.get_all_cookies();
        assert_eq!(default.len(), 1);
        assert_eq!(default[0].value, "default");
    }

    #[test]
    fn dom_storage_reads_and_writes_local_storage() {
        let mut ctx = CdpContext::new();
        let page = ctx.create_page();
        ctx.sessions.insert("driver".into(), page);
        let session = Some("driver".to_string());
        let by_origin = json!({"securityOrigin": "https://example.test", "isLocalStorage": true});
        let by_key = json!({"storageKey": "https://example.test/", "isLocalStorage": true});
        handle_dom_storage("setDOMStorageItem",
            &json!({"storageId": by_origin, "key": "k", "value": "v"}), &ctx, &session).unwrap();
        let read = |id: &Value| handle_dom_storage("getDOMStorageItems",
            &json!({"storageId": id}), &ctx, &session).unwrap();
        assert_eq!(read(&by_key), json!({"entries": [["k", "v"]]}));
        assert_eq!(read(&json!({"securityOrigin": "https://other.test", "isLocalStorage": true})),
            json!({"entries": []}));
        handle_dom_storage("removeDOMStorageItem",
            &json!({"storageId": by_key, "key": "k"}), &ctx, &session).unwrap();
        assert_eq!(read(&by_origin), json!({"entries": []}));
        assert!(handle_dom_storage("getDOMStorageItems",
            &json!({"storageId": {"securityOrigin": "data:,x", "isLocalStorage": true}}), &ctx, &session).is_err());
    }

    #[tokio::test]
    async fn clear_cookies_without_context_clears_default_context() {
        let mut ctx = CdpContext::new();
        ctx.default_context
            .cookie_jar
            .set_cookies_from_cdp(vec![sample_cookie("default")]);

        handle("clearCookies", &json!({}), &mut ctx, &None)
            .await
            .unwrap();

        assert!(ctx.default_context.cookie_jar.get_all_cookies().is_empty());
    }
}
