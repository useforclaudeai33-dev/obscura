#[cfg(feature = "stealth")]
use std::collections::HashMap;
#[cfg(feature = "stealth")]
use std::error::Error;
#[cfg(feature = "stealth")]
use std::sync::Arc;
#[cfg(feature = "stealth")]
use std::time::Duration;

#[cfg(feature = "stealth")]
use futures_util::StreamExt;
#[cfg(feature = "stealth")]
use tokio::sync::RwLock;
#[cfg(feature = "stealth")]
use url::Url;

#[cfg(feature = "stealth")]
use crate::disk_cache::{CachedResponse, DiskCache};
#[cfg(feature = "stealth")]
use crate::stealth_platform::StealthPlatform;

pub const STEALTH_USER_AGENT: &str = StealthPlatform::Windows.user_agent();
pub const STEALTH_NAVIGATOR_PLATFORM: &str = StealthPlatform::Windows.navigator_platform();
pub const STEALTH_UA_PLATFORM: &str = StealthPlatform::Windows.ua_platform();
pub const STEALTH_UA_PLATFORM_VERSION: &str = StealthPlatform::Windows.ua_platform_version();
#[cfg(feature = "stealth")]
use crate::client::{
    chrome_client_hints, cors_required, env_allows_private_network, error_chain, request_error, fetch_file_url, is_forbidden_ip,
    redirect_taints_origin, request_fetch_site, request_origin_header, request_referrer, response_too_large,
    same_site_context, serialized_request_origin, validate_cors_response, validate_request_mode,
    validate_url, CallbackRegistry, InFlightGuard, ObscuraNetError, RequestInfo, RequestMode,
    BodyReadFailure, ResourceRequest, ResourceType, Response, SsrfGuardResolver,
};
#[cfg(feature = "stealth")]
use wreq::IntoEmulation;
#[cfg(feature = "stealth")]
use crate::cookies::{CookieJar, SameSiteContext};

/// The wreq half of [`SsrfGuardResolver`]. `validate_url` only inspects the
/// host *string*, so on its own it lets a public name that resolves inward
/// straight through — the reqwest client closes that with a `dns_resolver`, and
/// until this impl existed the stealth client did not, which made `--stealth` a
/// downgrade in protection rather than only a change of fingerprint. The
/// deny-set is shared, so the two transports cannot drift apart.
#[cfg(feature = "stealth")]
impl wreq::dns::Resolve for SsrfGuardResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let allow = self.allow_private || env_allows_private_network();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?
                .collect();
            if !allow {
                if let Some(bad) = addrs.iter().find(|sa| is_forbidden_ip(sa.ip())) {
                    return Err(ObscuraNetError::Blocked(format!(
                        "SSRF blocked: '{}' resolves to forbidden address {}",
                        host,
                        bad.ip()
                    )).into());
                }
            }
            let iter: wreq::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// The connection settings of Chrome on `platform`.
#[cfg(feature = "stealth")]
fn chrome_emulation(platform: StealthPlatform) -> wreq::Emulation {
    wreq_util::Emulation::builder()
        .profile(wreq_util::Profile::Chrome157)
        .platform(platform.wreq())
        .build()
        .into_emulation()
}

/// Chrome's settings for a WebSocket. The handshake offers HTTP/1.1 only, and
/// Chrome sends application settings (ALPS) only along with HTTP/2.
#[cfg(feature = "stealth")]
pub(crate) fn websocket_emulation(platform: StealthPlatform) -> wreq::Emulation {
    let mut emulation = chrome_emulation(platform);
    emulation.headers = Default::default();
    if let Some(tls) = emulation.tls_options.as_mut() {
        tls.alps_protocols = None;
    }
    emulation
}

/// What every request of the identity carries unless it says otherwise.
#[cfg(feature = "stealth")]
fn default_headers(platform: StealthPlatform) -> wreq::header::HeaderMap {
    let (brands, ua_platform, mobile) = chrome_client_hints(platform.user_agent());
    [
        ("sec-ch-ua", brands.as_str()),
        ("sec-ch-ua-mobile", mobile),
        ("sec-ch-ua-platform", ua_platform.as_str()),
        ("user-agent", platform.user_agent()),
        ("accept", "*/*"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "en-US,en;q=0.9"),
    ]
    .into_iter()
    .filter_map(|(name, value)| {
        let value = wreq::header::HeaderValue::from_str(value).ok()?;
        Some((wreq::header::HeaderName::from_static(name), value))
    })
    .collect()
}

/// The order and HTTP/1 spelling Chrome gives a request's headers. Chrome
/// scatters page-supplied headers by a hash of the whole set; here they sit
/// together, sorted, so equal requests stay equal.
#[cfg(feature = "stealth")]
fn chrome_header_order<'a>(
    navigation: bool,
    script: bool,
    supplied: impl Iterator<Item = &'a String>,
) -> wreq::header::OrigHeaderMap {
    const FIRST: &[&str] = &["Host", "Connection", "Content-Length"];
    const NAVIGATION: &[&str] = &[
        "Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Origin",
        "Content-Type", "Upgrade-Insecure-Requests", "User-Agent",
    ];
    const SUBRESOURCE: &[&str] = &[
        "Pragma", "Cache-Control", "sec-ch-ua-platform", "User-Agent", "sec-ch-ua",
        "Content-Type", "sec-ch-ua-mobile",
    ];
    const LAST: &[&str] = &[
        "Accept", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User",
        "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie",
        // Where Chrome's HTTP cache adds its validators.
        "If-None-Match", "If-Modified-Since", "priority",
    ];
    // A module script's Origin leads the request-specific headers.
    let origin: &[&str] = if script { &["Origin"] } else { &[] };
    let middle = if navigation { NAVIGATION } else { SUBRESOURCE };
    let known = || FIRST.iter().chain(origin).chain(middle).chain(LAST);
    let mut own: Vec<&String> = supplied
        .filter(|name| !known().any(|known| known.eq_ignore_ascii_case(name)))
        .collect();
    own.sort_by_key(|name| name.to_ascii_lowercase());
    own.dedup_by(|a, b| a.eq_ignore_ascii_case(b));

    let mut order = wreq::header::OrigHeaderMap::new();
    let mut seen = std::collections::HashSet::new();
    let leading = FIRST.iter().chain(origin).chain(middle).map(|name| name.to_string());
    let trailing = LAST.iter().map(|name| name.to_string());
    for name in leading.chain(own.into_iter().cloned()).chain(trailing) {
        if seen.insert(name.to_ascii_lowercase()) {
            order.insert(name);
        }
    }
    order
}

#[cfg(feature = "stealth")]
fn tracker_blocking_enabled(value: Option<&str>) -> bool {
    !matches!(
        value.map(str::trim),
        Some(value) if matches!(value.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
    )
}

#[cfg(feature = "stealth")]
fn is_tracker_blocked(url: &Url, block_trackers: bool) -> bool {
    block_trackers && url.host_str().is_some_and(crate::blocklist::is_blocked)
}

#[cfg(feature = "stealth")]
fn wreq_response_header_value<'a>(
    headers: &'a wreq::header::HeaderMap,
    name: &'static str,
    url: &Url,
) -> Result<Option<&'a str>, ObscuraNetError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ObscuraNetError::Cors(format!(
            "{} returned multiple {} headers",
            url, name
        )));
    }
    first.to_str().map(Some).map_err(|_| {
        ObscuraNetError::Cors(format!("{} returned an invalid {} header", url, name))
    })
}

#[cfg(feature = "stealth")]
fn validate_wreq_cors_response(
    request: &ResourceRequest,
    target: &Url,
    serialized_origin: &str,
    headers: &wreq::header::HeaderMap,
) -> Result<(), ObscuraNetError> {
    if !cors_required(request, target) {
        return Ok(());
    }
    let allow_origin =
        wreq_response_header_value(headers, "access-control-allow-origin", target)?;
    let allow_credentials =
        wreq_response_header_value(headers, "access-control-allow-credentials", target)?;
    validate_cors_response(
        request,
        target,
        serialized_origin,
        allow_origin,
        allow_credentials,
    )
}

#[cfg(feature = "stealth")]
async fn read_wreq_body_limited(
    response: wreq::Response,
    url: &Url,
    limit: usize,
) -> Result<Vec<u8>, ObscuraNetError> {
    let mut body = Vec::new();
    read_wreq_body_into(response, url, limit, &mut body).await.map_err(|failure| failure.error)?;
    Ok(body)
}

#[cfg(feature = "stealth")]
async fn read_wreq_body_into(
    response: wreq::Response,
    url: &Url,
    limit: usize,
    body: &mut Vec<u8>,
) -> Result<(), BodyReadFailure> {
    if response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| length > limit as u64)
    {
        return Err(BodyReadFailure::failed(response_too_large(url, limit)));
    }

    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(limit);
    let stream = response.bytes_stream();
    futures_util::pin_mut!(stream);
    body.reserve_exact(capacity);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            BodyReadFailure {
                timeout: error.is_timeout(),
                error: ObscuraNetError::Network(format!("Failed to read body: {}", error_chain(&error))),
            }
        })?;
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(BodyReadFailure::failed(response_too_large(url, limit)));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(())
}

#[cfg(feature = "stealth")]
async fn send_get_with_connection_reset_retry(
    request: wreq::RequestBuilder,
    url: &Url,
) -> Result<wreq::Response, wreq::Error> {
    let retry = request.try_clone();
    match request.send().await {
        Err(error) if error.is_connection_reset() => {
            let Some(retry) = retry else {
                return Err(error);
            };
            tracing::debug!(%url, "retrying GET after connection reset");
            retry.send().await
        }
        result => result,
    }
}

/// File access runs off the page's thread; a page may ask for thousands of files.
#[cfg(feature = "stealth")]
async fn load_cached(disk: Option<&Arc<DiskCache>>, url: &Url, limit: usize) -> Option<CachedResponse> {
    let (disk, url) = (disk?.clone(), url.clone());
    tokio::task::spawn_blocking(move || disk.load(&url)).await.ok().flatten()
        .filter(|cached| cached.body.len() <= limit)
}

#[cfg(feature = "stealth")]
fn store_cached(disk: Arc<DiskCache>, url: &Url, headers: &HashMap<String, String>, body: &[u8]) {
    let (url, headers, body) = (url.clone(), headers.clone(), body.to_vec());
    drop(tokio::task::spawn_blocking(move || disk.store(&url, &headers, &body)));
}

/// A `304`: the stored body, under headers updated from the server's answer.
#[cfg(feature = "stealth")]
async fn refresh_cached(
    disk: &Arc<DiskCache>, url: &Url, stale: CachedResponse, not_modified: HashMap<String, String>,
) -> (HashMap<String, String>, Vec<u8>) {
    let (disk, url) = (disk.clone(), url.clone());
    let fallback = stale.headers.clone();
    tokio::task::spawn_blocking(move || (disk.revalidated(&url, &stale, &not_modified), stale.body))
        .await
        .unwrap_or((fallback, Vec::new()))
}

/// A cache hit is still a request the page made: observers see it like any other.
#[cfg(feature = "stealth")]
#[allow(clippy::too_many_arguments)]
async fn finish_cached(
    document_request: crate::DocumentRequest,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    url: Url,
    redirected_from: Vec<Url>,
    method: &str,
    referer: Option<&str>,
    callbacks: Option<&CallbackRegistry>,
    request_info: &RequestInfo,
) -> Response {
    let response = Response { url, status: 200, headers, body, redirected_from };
    let mut captured = document_request.response(response, method, referer.unwrap_or(""));
    captured.complete();
    if let Some(callbacks) = callbacks {
        callbacks.fire_response(request_info, captured.get()).await;
    }
    captured.finish()
}

#[cfg(feature = "stealth")]
pub struct StealthHttpClient {
    client: Result<wreq::Client, ObscuraNetError>,
    allow_private_network: bool,
    /// Lets `fetch_file_url` read local files. Off by default.
    pub allow_file_access: bool,
    pub block_trackers: bool,
    pub cookie_jar: Arc<CookieJar>,
    pub extra_headers: RwLock<HashMap<String, String>>,
    pub in_flight: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) platform: StealthPlatform,
    user_agent: Option<String>,
    user_agent_hints: Option<(String, String, &'static str)>,
}

/// Scripted fetch exposes these headers before consuming the bounded body.
#[cfg(feature = "stealth")]
pub struct StealthResponseHeaders {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: futures_util::future::BoxFuture<'static, Result<Vec<u8>, ObscuraNetError>>,
}

#[cfg(feature = "stealth")]
impl StealthHttpClient {
    pub fn new(cookie_jar: Arc<CookieJar>) -> Self {
        Self::with_proxy(cookie_jar, None, false)
    }

    /// As [`Self::with_proxy_and_platform`] with the default (Windows) identity.
    pub fn with_proxy(
        cookie_jar: Arc<CookieJar>,
        proxy_url: Option<&str>,
        allow_private_network: bool,
    ) -> Self {
        Self::with_proxy_and_platform(
            cookie_jar,
            proxy_url,
            allow_private_network,
            StealthPlatform::default(),
        )
    }

    /// Builds the client with the Chrome identity of `platform`.
    pub fn with_proxy_and_platform(
        cookie_jar: Arc<CookieJar>,
        proxy_url: Option<&str>,
        allow_private_network: bool,
        platform: StealthPlatform,
    ) -> Self {
        Self {
            client: Self::build_client(proxy_url, allow_private_network, platform),
            allow_private_network,
            allow_file_access: false,
            block_trackers: tracker_blocking_enabled(
                std::env::var("OBSCURA_BLOCK_TRACKERS").ok().as_deref(),
            ),
            cookie_jar,
            extra_headers: RwLock::new(HashMap::new()),
            in_flight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            platform,
            user_agent: None,
            user_agent_hints: None,
        }
    }

    fn build_client(
        proxy_url: Option<&str>,
        allow_private_network: bool,
        platform: StealthPlatform,
    ) -> Result<wreq::Client, ObscuraNetError> {
        let proxy = proxy_url.map(crate::client::stealth_proxy).transpose()?;
        let mut emulation = chrome_emulation(platform);
        // The profile's own headers describe a typed navigation of its version.
        emulation.headers = default_headers(platform);

        let mut builder = wreq::Client::builder()
            .emulation(emulation)
            // Read a folded header line (obs-fold) as Chrome does instead of
            // failing the response. Set after `emulation()`, which overwrites
            // `http1_options`; the Chrome profile leaves them unset.
            .http1_options(
                wreq::http1::Http1Options::builder()
                    .allow_obsolete_multiline_headers_in_responses(true)
                    .build(),
            )
            .timeout(Duration::from_secs(30))
            // SSRF guard: reject hostnames that resolve to a private/loopback
            // IP. Use the same opt-in as the `validate_url` calls below so
            // `--allow-private-network` reaches this transport (#793); the
            // resolver still honours OBSCURA_ALLOW_PRIVATE_NETWORK on its own.
            .dns_resolver(Arc::new(SsrfGuardResolver::new(allow_private_network)))
            .redirect(wreq::redirect::Policy::none());

        // Honor SSL_CERT_FILE / SSL_CERT_DIR in the stealth client too.
        //
        // `client.rs` (the reqwest path) already reads these via `configured_root_paths()` and
        // feeds `add_root_certificate`, so a private CA works there. This client did not, which
        // made the *better-fingerprinted* transport the only one unable to reach hosts behind a
        // private/national CA (measured against a Brazilian government portal whose leaf is
        // issued by an ICP-Brasil intermediate: `--stealth` failed with CERTIFICATE_VERIFY_FAILED
        // while the reqwest path, with SSL_CERT_FILE set, completed the handshake).
        //
        // Two deliberate constraints:
        //
        // 1. `tls_cert_store` is used, NOT `tls_options`. `emulation()` overwrites `tls_options`
        //    wholesale ("This will overwrite the existing configuration"), so setting TLS options
        //    here would silently discard the Chrome fingerprint — the whole point of this client.
        //    `tls_cert_store` is a separate field on the config and composes with emulation.
        //
        // 2. Opt-in only. Supplying a store REPLACES the webpki roots (see `set_cert_store` in
        //    `tls/conn/ext.rs`), it does not add to them. Applying it unconditionally would break
        //    every ordinary site whenever the bundle is incomplete. With neither variable set,
        //    behaviour is byte-for-byte what it was before.
        if crate::client::custom_cert_store_requested(
            std::env::var_os("SSL_CERT_FILE").as_deref(),
            std::env::var_os("SSL_CERT_DIR").as_deref(),
        ) {
            match wreq::tls::trust::CertStore::builder().set_default_paths().build() {
                Ok(store) => builder = builder.tls_cert_store(store),
                Err(error) => tracing::warn!(
                    %error,
                    "SSL_CERT_FILE/SSL_CERT_DIR set but the certificate store failed to build; \
                     continuing with the default roots"
                ),
            }
        }

        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }

        builder
            .build()
            .map_err(|err| ObscuraNetError::Network(format!("failed to build wreq stealth client: {err}")))
    }

    fn client(&self) -> Result<&wreq::Client, ObscuraNetError> {
        self.client.as_ref().map_err(Clone::clone)
    }

    /// The underlying client, for the WebSocket upgrade in `websocket.rs`.
    pub(crate) fn wreq_client(&self) -> Result<&wreq::Client, ObscuraNetError> {
        self.client()
    }

    pub(crate) fn allows_private_network(&self) -> bool {
        self.allow_private_network
    }

    /// The OS family the emulation profile claims.
    pub fn platform(&self) -> StealthPlatform {
        self.platform
    }

    /// Overrides the emulation's User-Agent for every request (`--user-agent`),
    /// with client hints derived from it. `None` keeps the
    /// default UA and hints of the chosen platform untouched.
    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.user_agent_hints = user_agent.as_deref().map(chrome_client_hints);
        self.user_agent = user_agent;
        self
    }

    /// Browser-generated requests use the same identity as navigation.
    pub async fn user_agent(&self) -> String {
        self.extra_headers.read().await.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.as_str())
            .or(self.user_agent.as_deref())
            .unwrap_or(self.platform.user_agent()).to_string()
    }

    pub async fn fetch(&self, url: &Url) -> Result<Response, ObscuraNetError> {
        self.fetch_with_callbacks(url, None).await
    }

    pub async fn fetch_with_callbacks(
        &self,
        url: &Url,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_with_profile(url, ResourceRequest::navigation(), callbacks)
            .await
    }

    pub async fn fetch_resource_with_callbacks(
        &self,
        url: &Url,
        request: ResourceRequest,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_with_profile(url, request, callbacks).await
    }

    /// Continue an intercepted subresource with request-local overrides.
    pub async fn fetch_resource_request_with_callbacks(
        &self, url: &Url, request: ResourceRequest, method: &str,
        body: Option<Vec<u8>>, headers: Option<HashMap<String, String>>,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_request(url, request, callbacks, method, body, headers).await
    }

    async fn fetch_with_profile(
        &self,
        url: &Url,
        request: ResourceRequest,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_request(url, request, callbacks, "GET", None, None).await
    }

    /// Continue a navigation without changing another page's headers or pool.
    pub async fn fetch_navigation_request(
        &self, url: &Url, method: &str, body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>, callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_navigation_request_from_document(url, method, body, headers, None, callbacks).await
    }

    /// Fetch a navigation with an optional owning document, retaining it across redirects.
    pub async fn fetch_navigation_request_from_document(
        &self, url: &Url, method: &str, body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>, initiator: Option<&Url>,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        let request = initiator.map(ResourceRequest::navigation_from_document)
            .unwrap_or_else(ResourceRequest::navigation);
        self.fetch_request(url, request, callbacks, method, body, headers).await
    }

    async fn fetch_request(
        &self, url: &Url, request: ResourceRequest, callbacks: Option<&CallbackRegistry>,
        method: &str, mut body: Option<Vec<u8>>, mut request_headers: Option<HashMap<String, String>>,
    ) -> Result<Response, ObscuraNetError> {
        let mut method = wreq::Method::from_bytes(method.as_bytes())
            .map_err(|error| ObscuraNetError::Network(error.to_string()))?;
        validate_url(url, self.allow_private_network)?;
        validate_request_mode(&request, url)?;
        let document_request = crate::DocumentRequest::claim(request.resource_type);
        if url.scheme() == "file" {
            return fetch_file_url(url, request.max_response_bytes, self.allow_file_access).await;
        }

        let mut current_url = url.clone();

        if is_tracker_blocked(&current_url, self.block_trackers) {
            tracing::debug!("Blocked tracker: {}", current_url);
            return Ok(Response {
                status: 0,
                url: current_url,
                headers: HashMap::new(),
                body: Vec::new(),
                redirected_from: Vec::new(),
            });
        }

        let mut redirects = Vec::new();
        let mut redirect_tainted = false;
        let mut referrer = request.referrer.clone().or_else(|| request.initiator.clone());
        let mut request_callback_fired = false;

        // Follow up to 20 redirects (Fetch spec + the reqwest path): 0..=20 makes
        // 21 requests, so the 20th hop is followed and only the 21st fails.
        for _ in 0..=20 {
            validate_request_mode(&request, &current_url)?;
            let mut req = self.client()?.request(method.clone(), current_url.as_str());

            req = req
                .header("accept", request.accept())
                .header("sec-fetch-site", request_fetch_site(&request, &current_url, redirect_tainted))
                .header("sec-fetch-mode", request.mode.header_value())
                .header("sec-fetch-dest", request.destination())
                .header("priority", request.priority());
            if let Some(languages) = crate::identity_overrides().accept_language() {
                req = req.header("accept-language", languages);
            }
            if request.mode == RequestMode::Navigate {
                req = req
                    .header("upgrade-insecure-requests", "1");
                // Only a navigation the user started carries it.
                if request.initiator.is_none() {
                    req = req.header("sec-fetch-user", "?1");
                }
            }
            let referer = request_referrer(referrer.as_ref(), &current_url);
            if let Some(referer) = &referer {
                req = req.header("referer", referer);
            }
            let request_origin = serialized_request_origin(&request, redirect_tainted);

            let cookie_header = if request.sends_credentials_to(&current_url) {
                self.cookie_jar.get_cookie_header_in_context(
                    &current_url,
                    same_site_context(
                        &request,
                        &current_url,
                        matches!(method, wreq::Method::GET | wreq::Method::HEAD),
                    ),
                )
            } else {
                String::new()
            };
            if !cookie_header.is_empty() {
                req = req.header("Cookie", &cookie_header);
            }

            let extra_headers = self.extra_headers.read().await;
            let supplied = request_headers.as_ref();
            let effective_headers = supplied.unwrap_or(&extra_headers);
            let header_ua = effective_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str());
            if let Some(ua) = header_ua.or(self.user_agent.as_deref()) {
                let computed_hints = header_ua.map(chrome_client_hints);
                req = req.header("user-agent", ua);
                if let Some((brands, platform, mobile)) = computed_hints.as_ref().or(self.user_agent_hints.as_ref()) {
                    for (name, value) in [
                        ("sec-ch-ua", brands.as_str()),
                        ("sec-ch-ua-platform", platform.as_str()),
                        ("sec-ch-ua-mobile", *mobile),
                    ] {
                        if !effective_headers.keys().any(|key| key.eq_ignore_ascii_case(name)) {
                            req = req.header(name, value);
                        }
                    }
                }
            }
            for (k, v) in effective_headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) {
                if k.eq_ignore_ascii_case("origin") {
                    continue;
                }
                req = req.header(k.as_str(), v.as_str());
            }
            if let Some(origin) = request_origin_header(&request, &current_url, &request_origin, matches!(method, wreq::Method::GET | wreq::Method::HEAD)) {
                req = req.header("origin", origin);
            }

            req = req.orig_headers(chrome_header_order(
                request.mode == RequestMode::Navigate,
                request.resource_type == ResourceType::Script,
                effective_headers.keys(),
            ));

            let request_info = RequestInfo {
                url: current_url.clone(),
                method: method.to_string(),
                headers: effective_headers.clone(),
                resource_type: request.resource_type,
            };

            if let Some(bytes) = &body {
                if method == wreq::Method::POST && !effective_headers.keys().any(|name| name.eq_ignore_ascii_case("content-type")) {
                    req = req.header("content-type", "application/x-www-form-urlencoded");
                }
                req = req.body(bytes.clone());
            }
            drop(extra_headers);
            if !request_callback_fired {
                if let Some(callbacks) = callbacks {
                    callbacks.fire_request(&request_info).await;
                }
                request_callback_fired = true;
            }

            let disk = crate::disk_cache::configured().filter(|_| {
                request.resource_type != ResourceType::Document
                    && crate::disk_cache::request_is_cacheable(
                        method.as_str(),
                        &current_url,
                        Some(request_fetch_site(&request, &current_url, redirect_tainted)),
                        Some(request.mode.header_value()),
                        &request_info.headers,
                    )
            });
            let mut cached = load_cached(disk.as_ref(), &current_url, request.max_response_bytes).await;
            if let Some(hit) = cached.take_if(|hit| hit.fresh) {
                return Ok(finish_cached(
                    document_request, hit.headers, hit.body, current_url, redirects,
                    method.as_str(), referer.as_deref(), callbacks, &request_info,
                ).await);
            }
            if let Some(stale) = &cached {
                for (name, value) in stale.validators() {
                    req = req.header(name, value);
                }
            }

            let in_flight = InFlightGuard::new(&self.in_flight);
            let resp = if method == wreq::Method::GET {
                send_get_with_connection_reset_retry(req, &current_url).await
            } else { req.send().await }

                .map_err(|e| {
                    request_error(&current_url, &e)
                })?;

            let status = resp.status();
            validate_wreq_cors_response(
                &request,
                &current_url,
                &request_origin,
                resp.headers(),
            )?;

            if request.sends_credentials_to(&current_url) {
                for val in resp.headers().get_all("set-cookie") {
                    if let Ok(s) = val.to_str() {
                        self.cookie_jar.set_cookie(s, &current_url);
                    }
                }
            }

            let mut response_headers: HashMap<String, String> = HashMap::new();
            for (k, v) in resp.headers().iter() {
                crate::client::merge_response_header(
                    &mut response_headers,
                    k.as_str().to_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                );
            }

            if status == wreq::StatusCode::NOT_MODIFIED {
                if let (Some(disk), Some(stale)) = (&disk, cached) {
                    drop(in_flight);
                    let (headers, body) = refresh_cached(disk, &current_url, stale, response_headers).await;
                    return Ok(finish_cached(
                        document_request, headers, body, current_url, redirects,
                        method.as_str(), referer.as_deref(), callbacks, &request_info,
                    ).await);
                }
            }

            if status.is_redirection() {
                if let Some(location) = resp.headers().get("location") {
                    let location_str = location.to_str().map_err(|_| {
                        ObscuraNetError::Network("Invalid redirect Location".into())
                    })?;
                    let next_url = current_url.join(location_str).map_err(|e| {
                        ObscuraNetError::Network(format!("Invalid redirect URL: {}", e))
                    })?;
                    validate_url(&next_url, self.allow_private_network)?;
                    validate_request_mode(&request, &next_url)?;
                    referrer = referer.as_deref().map(Url::parse).transpose()
                        .map_err(|error| ObscuraNetError::Network(format!("Invalid redirect referrer: {error}")))?;
                    redirect_tainted |=
                        redirect_taints_origin(&request, &current_url, &next_url);
                    if next_url.origin() != current_url.origin() {
                        if let Some(headers) = request_headers.as_mut() {
                            headers.retain(|name, _| !name.eq_ignore_ascii_case("authorization"));
                        }
                    }
                    redirects.push(current_url.clone());
                    current_url = next_url;
                    if (status.as_u16() == 303 && method != wreq::Method::GET && method != wreq::Method::HEAD)
                        || (matches!(status.as_u16(), 301 | 302) && method == wreq::Method::POST) {
                        method = wreq::Method::GET; body = None;
                        if let Some(headers) = request_headers.as_mut() {
                            headers.retain(|name, _| !matches!(name.to_ascii_lowercase().as_str(),
                                "content-type" | "content-encoding" | "content-language" | "content-location" | "content-length"));
                        }
                    }
                    continue;
                }
            }

            let response = Response {
                url: current_url,
                status: status.as_u16(),
                headers: response_headers,
                body: Vec::new(),
                redirected_from: redirects,
            };
            let mut captured = document_request.response(response, method.as_str(), referer.as_deref().unwrap_or(""));
            let read = {
                let response = captured.get_mut();
                read_wreq_body_into(resp, &response.url, request.max_response_bytes, &mut response.body).await
            };
            if let Err(failure) = read {
                captured.failed(failure.timeout);
                return Err(failure.error);
            }
            captured.complete();
            drop(in_flight);
            if let (Some(disk), 200) = (disk, captured.get().status) {
                let response = captured.get();
                store_cached(disk, &response.url, &response.headers, &response.body);
            }
            if let Some(callbacks) = callbacks {
                callbacks.fire_response(&request_info, captured.get()).await;
            }
            return Ok(captured.finish());
        }

        Err(ObscuraNetError::TooManyRedirects(url.to_string()))
    }

    /// One request with no redirect following, for scripted fetch()/XHR. The
    /// caller supplies the Fetch credentials decision for this redirect hop,
    /// while this method preserves the Chrome transport fingerprint.
    pub async fn send_single(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        send_cookies: bool,
        store_cookies: bool,
    ) -> Result<Response, ObscuraNetError> {
        self.send_single_with_context(
            method,
            url,
            headers,
            body,
            send_cookies.then_some(SameSiteContext::SameSite),
            store_cookies,
        )
        .await
    }

    /// One request with an explicit cookie site context. Scripted fetch/XHR
    /// uses this so Strict and Lax cookies cannot leak cross-site.
    pub async fn send_single_with_context(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        store_cookies: bool,
    ) -> Result<Response, ObscuraNetError> {
        let response = self.send_single_headers_with_context(
            method, url, headers, body, cookie_context, store_cookies, 64 * 1024 * 1024,
        ).await?;
        Ok(Response {
            url: url.clone(), status: response.status, headers: response.headers,
            body: response.body.await?, redirected_from: Vec::new(),
        })
    }

    /// Preserve request policy and cookie handling while deferring body reads.
    pub async fn send_single_headers_with_context(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        store_cookies: bool,
        max_body_bytes: usize,
    ) -> Result<StealthResponseHeaders, ObscuraNetError> {
        if is_tracker_blocked(url, self.block_trackers) {
            tracing::debug!("Blocked tracker: {}", url);
            return Ok(StealthResponseHeaders {
                status: 0,
                headers: HashMap::new(),
                body: Box::pin(async { Ok(Vec::new()) }),
            });
        }

        let given = |name: &str| headers.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str());
        let disk = match crate::disk_cache::configured() {
            Some(disk) => {
                let shared = self.extra_headers.read().await;
                crate::disk_cache::request_is_cacheable(
                    method, url, given("sec-fetch-site"), given("sec-fetch-mode"),
                    headers.iter().chain(shared.iter()),
                ).then_some(disk)
            }
            None => None,
        };
        let mut cached = load_cached(disk.as_ref(), url, max_body_bytes).await;
        if let Some(hit) = cached.take_if(|hit| hit.fresh) {
            return Ok(StealthResponseHeaders {
                status: 200, headers: hit.headers, body: Box::pin(async move { Ok(hit.body) }),
            });
        }

        let req_method = method
            .parse::<wreq::Method>()
            .map_err(|e| ObscuraNetError::Network(format!("invalid method '{}': {}", method, e)))?;
        let mut req = self.client()?.request(req_method, url.as_str());
        if let Some(languages) = crate::identity_overrides().accept_language() {
            req = req.header("accept-language", languages);
        }

        if let Some(context) = cookie_context {
            let cookie_header = self.cookie_jar.get_cookie_header_in_context(url, context);
            if !cookie_header.is_empty() {
                req = req.header("cookie", &cookie_header);
            }
        }
        let extra_headers = self.extra_headers.read().await;
        let header_ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str())
            .or_else(|| extra_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str()));
        if let Some(ua) = header_ua.or(self.user_agent.as_deref()) {
            let computed_hints = header_ua.map(chrome_client_hints);
            req = req.header("user-agent", ua);
            if let Some((brands, platform, mobile)) = computed_hints.as_ref().or(self.user_agent_hints.as_ref()) {
                for (name, value) in [
                    ("sec-ch-ua", brands.as_str()),
                    ("sec-ch-ua-platform", platform.as_str()),
                    ("sec-ch-ua-mobile", *mobile),
                ] {
                    if !headers.keys().chain(extra_headers.keys()).any(|key| key.eq_ignore_ascii_case(name)) {
                        req = req.header(name, value);
                    }
                }
            }
        }
        for (k, v) in extra_headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) {
            if (k.eq_ignore_ascii_case("sec-ch-ua") || k.eq_ignore_ascii_case("sec-ch-ua-platform")
                || k.eq_ignore_ascii_case("sec-ch-ua-mobile"))
                && headers.keys().any(|name| name.eq_ignore_ascii_case(k)) {
                continue;
            }
            req = req.header(k.as_str(), v.as_str());
        }
        let value = |name: &str| headers.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str());
        req = req.orig_headers(chrome_header_order(
            value("sec-fetch-mode") == Some("navigate"),
            value("sec-fetch-dest") == Some("script"),
            headers.keys().chain(extra_headers.keys()),
        ));
        drop(extra_headers);
        for (k, v) in headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(stale) = &cached {
            for (name, value) in stale.validators() {
                req = req.header(name, value);
            }
        }
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }

        let in_flight = InFlightGuard::new(&self.in_flight);
        let resp = req.send().await.map_err(|e| {
            request_error(url, &e)
        })?;

        let status = resp.status();
        if store_cookies {
            for val in resp.headers().get_all("set-cookie") {
                if let Ok(s) = val.to_str() {
                    self.cookie_jar.set_cookie(s, url);
                }
            }
        }
        let response_headers: HashMap<String, String> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string()))
            .collect();
        if status == wreq::StatusCode::NOT_MODIFIED {
            if let (Some(disk), Some(stale)) = (&disk, cached) {
                let (headers, body) = refresh_cached(disk, url, stale, response_headers).await;
                return Ok(StealthResponseHeaders {
                    status: 200, headers, body: Box::pin(async move { Ok(body) }),
                });
            }
        }
        let body_url = url.clone();
        let keep = disk.filter(|_| status == wreq::StatusCode::OK).map(|disk| (disk, response_headers.clone()));
        Ok(StealthResponseHeaders {
            status: status.as_u16(),
            headers: response_headers,
            body: Box::pin(async move {
                let _in_flight = in_flight;
                let body = read_wreq_body_limited(resp, &body_url, max_body_bytes).await?;
                if let Some((disk, headers)) = keep {
                    store_cached(disk, &body_url, &headers, &body);
                }
                Ok(body)
            }),
        })
    }

    pub async fn set_extra_headers(&self, headers: HashMap<String, String>) {
        *self.extra_headers.write().await = headers;
    }

    pub fn active_requests(&self) -> u32 {
        self.in_flight.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn is_network_idle(&self) -> bool {
        self.active_requests() == 0
    }
}

#[cfg(all(test, feature = "stealth"))]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use url::Url;

    use super::{
        StealthHttpClient, is_tracker_blocked, send_get_with_connection_reset_retry,
        tracker_blocking_enabled,
    };
    use crate::client::{ObscuraNetError, SsrfGuardResolver};
    use crate::cookies::CookieJar;
    use crate::stealth_platform::StealthPlatform;
    use wreq::dns::{Name, Resolve};

    #[tokio::test]
    async fn stealth_typed_dns_policy_refusals_survive_transport_wrapping() {
        struct Resolver(bool);
        impl Resolve for Resolver {
            fn resolve(&self, _: Name) -> wreq::dns::Resolving {
                let blocked = self.0;
                Box::pin(async move {
                    let error = if blocked {
                        ObscuraNetError::Blocked("test resolver denied the destination".into())
                    } else {
                        ObscuraNetError::Network("SSRF blocked: untrusted error text".into())
                    };
                    Err(error.into())
                })
            }
        }
        for blocked in [true, false] {
            let mut client = StealthHttpClient::new(Arc::new(CookieJar::new()));
            client.client = Ok(wreq::Client::builder().no_proxy()
                .dns_resolver(Arc::new(Resolver(blocked))).build().unwrap());
            let error = client.fetch(&Url::parse("http://policy.example.test/").unwrap()).await.unwrap_err();
            assert_eq!(matches!(error, ObscuraNetError::Blocked(_)), blocked, "{error}");
        }
    }

    #[tokio::test]
    async fn stealth_user_agent_override_has_consistent_wire_hints_for_navigation_and_script_fetch() {
        let agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
        ];
        let hints = [
            "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"",
            "\"Chromium\";v=\"130\", \"Google Chrome\";v=\"130\", \"Not?A_Brand\";v=\"99\"",
            "\"Chromium\";v=\"140\", \"Not=A?Brand\";v=\"24\", \"Google Chrome\";v=\"140\"",
        ];
        let platforms = ["\"Windows\"", "\"macOS\"", "\"Linux\""];
        for scripted in [false, true] {
            for override_mode in 0..if scripted { 3 } else { 2 } {
                let extra = override_mode > 0;
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let url = Url::parse(&format!("http://{}/",listener.local_addr().unwrap())).unwrap();
                let server = std::thread::spawn(move || {
                    let (mut socket,_) = listener.accept().unwrap();
                    let mut request=Vec::new();let mut bytes=[0;4096];
                    while !request.windows(4).any(|part|part==b"\r\n\r\n") {
                        let n=Read::read(&mut socket,&mut bytes).unwrap();assert!(n>0);request.extend_from_slice(&bytes[..n]);
                    }
                    Write::write_all(&mut socket,b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                    String::from_utf8(request).unwrap()
                });
                let client=StealthHttpClient::with_proxy(Arc::new(CookieJar::new()),None,true).with_user_agent(Some(agents[0].into()));
                if extra {client.extra_headers.write().await.insert("user-agent".into(),agents[1].into());}
                let request_headers = if override_mode == 2 { [("User-Agent".into(), agents[2].into())].into() } else { std::collections::HashMap::new() };
                let response=if scripted {client.send_single("GET",&url,&request_headers,&[],true,true).await.unwrap()}
                    else {client.fetch(&url).await.unwrap()};
                assert_eq!(response.status,200);
                let wire=server.join().unwrap();
                for (name, expected) in [
                    ("user-agent", agents[override_mode]),
                    ("sec-ch-ua", hints[override_mode]),
                    ("sec-ch-ua-platform", platforms[override_mode]),
                ] {
                    let values = wire.lines().filter_map(|line| line.split_once(':'))
                        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.trim()).collect::<Vec<_>>();
                    assert_eq!(values, vec![expected], "{name}: scripted={scripted}, override={override_mode}: {wire}");
                }
            }
        }
    }

    // Orders recorded from Chrome 159 over HTTP/2.
    #[test]
    fn stealth_header_order_matches_chrome() {
        let order = |navigation, script, supplied: &[&str], sent: &str| {
            let supplied: Vec<String> = supplied.iter().map(|name| name.to_string()).collect();
            let order = super::chrome_header_order(navigation, script, supplied.iter());
            let names: Vec<_> = order.iter().map(|(name, _)| name.as_str().to_string()).collect();
            let sent: Vec<_> = sent.split(',').collect();
            let mut sorted = sent.clone();
            sorted.sort_by_key(|name| names.iter().position(|known| known == name).expect(name));
            assert_eq!(sorted, sent);
        };
        order(true, false, &[], "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,cookie,priority");
        order(false, false, &["Content-Type"], "content-length,sec-ch-ua-platform,user-agent,sec-ch-ua,content-type,sec-ch-ua-mobile,accept,origin,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,cookie,priority");
        order(false, false, &[], "pragma,cache-control,sec-ch-ua-platform,user-agent,sec-ch-ua,sec-ch-ua-mobile,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,cookie,priority");
        order(false, true, &[], "origin,sec-ch-ua-platform,user-agent,sec-ch-ua,sec-ch-ua-mobile,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,cookie,priority");
        order(false, false, &["X-Beta", "x-alpha", "x-beta"], "sec-ch-ua-mobile,x-alpha,x-beta,accept");
    }

    #[test]
    fn stealth_default_headers_claim_one_chrome_version() {
        let headers = super::default_headers(StealthPlatform::Windows);
        assert_eq!(headers["sec-ch-ua"], "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"");
        assert!(headers["user-agent"].to_str().unwrap().contains(" Chrome/159.0.0.0 "));
    }

    #[tokio::test]
    async fn stealth_subresources_do_not_look_like_navigations() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            (0..3).map(|_| {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut bytes = [0; 4096];
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let n = Read::read(&mut socket, &mut bytes).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&bytes[..n]);
                }
                Write::write_all(&mut socket, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                String::from_utf8(request).unwrap().to_ascii_lowercase()
            }).collect::<Vec<_>>()
        });
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let module = crate::ResourceRequest::module_script(&url, &url);
        client.fetch_resource_with_callbacks(&url, module, None).await.unwrap();
        client.fetch_navigation_request_from_document(&url, "GET", None, None, Some(&url), None).await.unwrap();
        client.fetch(&url).await.unwrap();
        let [module, from_page, typed]: [String; 3] = server.join().unwrap().try_into().unwrap();
        assert!(!module.contains("upgrade-insecure-requests") && !module.contains("sec-fetch-user"), "{module}");
        assert!(module.contains(&format!("origin: {}\r\n", url.origin().ascii_serialization())), "{module}");
        assert!(from_page.contains("upgrade-insecure-requests: 1") && !from_page.contains("sec-fetch-user"), "{from_page}");
        assert!(typed.contains("sec-fetch-user: ?1"), "{typed}");
    }

    #[tokio::test]
    async fn stealth_explicit_client_hints_override_generated_values() {
        for scripted in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut bytes = [0; 4096];
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let n = Read::read(&mut socket, &mut bytes).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&bytes[..n]);
                }
                Write::write_all(&mut socket, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                String::from_utf8(request).unwrap()
            });
            let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
                .with_user_agent(Some("Mozilla/5.0 Chrome/120.0.0.0".into()));
            client.extra_headers.write().await.extend([
                ("sec-ch-ua".into(), "\"Custom\";v=\"1\"".into()),
                ("sec-ch-ua-platform".into(), "\"Custom OS\"".into()),
                ("sec-ch-ua-mobile".into(), "?1".into()),
            ]);
            let request_headers = if scripted { [
                ("Sec-CH-UA".into(), "\"Request\";v=\"2\"".into()),
                ("Sec-CH-UA-Platform".into(), "\"Request OS\"".into()),
                ("Sec-CH-UA-Mobile".into(), "?0".into()),
            ].into() } else { std::collections::HashMap::new() };
            let status = if scripted {
                client.send_single("GET", &url, &request_headers, &[], true, true).await.unwrap().status
            } else {
                client.fetch(&url).await.unwrap().status
            };
            assert_eq!(status, 200);
            let wire = server.join().unwrap();
            for (name, expected) in [
                ("sec-ch-ua", if scripted { "\"Request\";v=\"2\"" } else { "\"Custom\";v=\"1\"" }),
                ("sec-ch-ua-platform", if scripted { "\"Request OS\"" } else { "\"Custom OS\"" }),
                ("sec-ch-ua-mobile", if scripted { "?0" } else { "?1" }),
            ] {
                let values = wire.lines().filter_map(|line| line.split_once(':'))
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.trim()).collect::<Vec<_>>();
                assert_eq!(values, vec![expected], "{name}: scripted={scripted}: {wire}");
            }
        }
    }

    // Mirrors client::ssrf_tests::resolver_blocks_hostname_that_resolves_to_loopback.
    // Both transports must agree: a host-string check alone cannot see that a
    // public name points inward, so the stealth client needs the same resolver.
    #[tokio::test]
    async fn stealth_resolver_blocks_hostname_that_resolves_to_loopback() {
        let resolver = SsrfGuardResolver::new(false);
        let res = resolver.resolve(Name::from("localtest.me")).await;
        assert!(res.is_err(), "localtest.me -> 127.0.0.1 must be blocked");
    }

    #[tokio::test]
    async fn stealth_resolver_does_not_block_public_host() {
        // Tolerate a no-network sandbox: only an actual SSRF rejection fails.
        let resolver = SsrfGuardResolver::new(false);
        match resolver.resolve(Name::from("example.com")).await {
            Ok(_) => {}
            Err(e) => assert!(
                !e.to_string().contains("SSRF blocked"),
                "example.com wrongly SSRF-blocked: {e}"
            ),
        }
    }

    const PLAIN_BODY: &str = "<!DOCTYPE html><html><body><p id=\"mark\">gzip ok</p></body></html>";

    #[test]
    fn tracker_blocking_environment_defaults_to_enabled() {
        for value in [
            None,
            Some(""),
            Some("1"),
            Some("true"),
            Some("yes"),
            Some("on"),
            Some("invalid"),
        ] {
            assert!(
                tracker_blocking_enabled(value),
                "{value:?} must leave tracker blocking enabled"
            );
        }
        for value in [
            Some("0"), Some("false"), Some(" NO "), Some("off"), Some(" FALSE "),
        ] {
            assert!(
                !tracker_blocking_enabled(value),
                "{value:?} must disable tracker blocking"
            );
        }
    }

    // The stealth transport delegates file:// to the shared loader, so it
    // inherits the same opt-in instead of reading local files unconditionally.
    #[tokio::test]
    async fn stealth_client_reads_file_urls_only_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.html");
        std::fs::write(&path, "local-secret").unwrap();
        let url = Url::from_file_path(&path).unwrap();

        let mut client = StealthHttpClient::new(Arc::new(CookieJar::new()));
        assert!(client.fetch(&url).await.is_err());
        client.allow_file_access = true;
        assert_eq!(client.fetch(&url).await.unwrap().body, b"local-secret");
    }

    #[test]
    fn tracker_blocking_respects_host_and_setting() {
        let url = Url::parse("https://www.google-analytics.com/collect").unwrap();

        assert!(is_tracker_blocked(&url, true));
        assert!(!is_tracker_blocked(&url, false));
        assert!(!is_tracker_blocked(
            &Url::parse("https://example.com/").unwrap(), true,
        ));
        assert!(!is_tracker_blocked(
            &Url::parse("file:///tmp/page.html").unwrap(), true,
        ));
    }

    #[test]
    fn tracker_blocking_constructor_reads_environment() {
        let client = StealthHttpClient::new(Arc::new(CookieJar::new()));
        let expected = tracker_blocking_enabled(
            std::env::var("OBSCURA_BLOCK_TRACKERS").ok().as_deref(),
        );
        assert_eq!(client.block_trackers, expected);
    }

    async fn assert_tracker_blocking_request(scripted: bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let mut client = StealthHttpClient::with_proxy(
            Arc::new(CookieJar::new()),
            Some(&proxy),
            true,
        );
        let url = Url::parse("http://www.google-analytics.com/collect").unwrap();
        let headers = std::collections::HashMap::new();

        client.block_trackers = true;
        let blocked = if scripted {
            client.send_single("GET", &url, &headers, &[], false, false)
                .await
        } else {
            client.fetch(&url).await
        }.expect("blocked tracker returns an empty response");
        assert_eq!(blocked.status, 0);
        assert!(blocked.body.is_empty());
        assert!(tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await.is_err());

        let server = tokio::spawn(async move {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await.expect("request reaches local proxy").unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut buffer = [0u8; 1024];
                let count = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                    .await.expect("request headers arrive").unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(String::from_utf8(request).unwrap().starts_with(
                "GET http://www.google-analytics.com/collect HTTP/1.1\r\n",
            ));
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await.unwrap();
        });

        client.block_trackers = false;
        let allowed = if scripted {
            client.send_single("GET", &url, &headers, &[], false, false)
                .await
        } else {
            client.fetch(&url).await
        }.expect("disabled blocking allows the request");
        assert_eq!(allowed.status, 200);
        assert_eq!(allowed.body, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tracker_blocking_navigation_request() {
        assert_tracker_blocking_request(false).await;
    }

    #[tokio::test]
    async fn tracker_blocking_scripted_request() {
        assert_tracker_blocking_request(true).await;
    }

    // gzip (level 9) of PLAIN_BODY, hardcoded so the fixture needs no
    // compression dependency. A wrong byte fails the assert below.
    const GZIP_BODY: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xb3, 0x51,
        0x74, 0xf1, 0x77, 0x0e, 0x89, 0x0c, 0x70, 0x55, 0xc8, 0x28, 0xc9, 0xcd,
        0xb1, 0xb3, 0x81, 0x90, 0x49, 0xf9, 0x29, 0x95, 0x76, 0x36, 0x05, 0x0a,
        0x99, 0x29, 0xb6, 0x4a, 0xb9, 0x89, 0x45, 0xd9, 0x4a, 0x76, 0xe9, 0x55,
        0x99, 0x05, 0x0a, 0xf9, 0xd9, 0x36, 0xfa, 0x05, 0x76, 0x36, 0xfa, 0x10,
        0x69, 0x7d, 0xb0, 0x5a, 0x00, 0x80, 0x3d, 0x1c, 0x5f, 0x41, 0x00, 0x00,
        0x00,
    ];

    fn reset_fixture(respond_after_reset: bool) -> (u16, std::thread::JoinHandle<usize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let attempts = if respond_after_reset { 2 } else { 1 };
            for attempt in 0..attempts {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let read = stream.read(&mut buf).unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..read]);
                }

                if attempt == 0 {
                    let socket = socket2::Socket::from(stream);
                    socket.set_linger(Some(Duration::ZERO)).unwrap();
                    drop(socket);
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .unwrap();
                }
            }
            attempts
        });
        (port, server)
    }

    #[tokio::test]
    async fn stealth_get_recovers_from_connection_reset() {
        let (port, server) = reset_fixture(true);
        let client = wreq::Client::builder().no_proxy().build().unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let response = send_get_with_connection_reset_retry(client.get(url.as_str()), &url)
            .await
            .expect("an idempotent GET should recover from one connection reset");

        assert_eq!(response.status(), wreq::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "ok");
        assert_eq!(server.join().unwrap(), 2);
    }

    #[tokio::test]
    async fn stealth_post_does_not_retry_connection_reset() {
        let (port, server) = reset_fixture(false);
        let client = StealthHttpClient {
            client: Ok(wreq::Client::builder().no_proxy().build().unwrap()),
            allow_private_network: true,
            allow_file_access: false,
            block_trackers: true,
            cookie_jar: Arc::new(CookieJar::new()),
            extra_headers: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            in_flight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            platform: StealthPlatform::Windows,
            user_agent: None,
            user_agent_hints: None,
        };
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let error = client
            .send_single(
                "POST",
                &url,
                &std::collections::HashMap::new(),
                b"payload",
                false,
                false,
            )
            .await
            .expect_err("POST must not be retried after a connection reset");

        assert!(matches!(error, ObscuraNetError::Network(_)));
        assert_eq!(server.join().unwrap(), 1);
    }

    /// Serves `body` with an ETag, answers a matching validator with 304, and
    /// counts `(200, 304)` replies.
    async fn cacheable_fixture(cache_control: &'static str, body: &'static [u8]) -> (u16, Arc<[std::sync::atomic::AtomicUsize; 2]>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counts: Arc<[std::sync::atomic::AtomicUsize; 2]> = Arc::default();
        let seen = counts.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let read = stream.read(&mut buf).await.unwrap();
                    if read == 0 { break; }
                    request.extend_from_slice(&buf[..read]);
                }
                let known = String::from_utf8_lossy(&request).to_ascii_lowercase().contains("if-none-match: \"v1\"");
                seen[usize::from(known)].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (status, length) = if known { ("304 Not Modified", 0) } else { ("200 OK", body.len()) };
                let head = format!("HTTP/1.1 {status}\r\ncache-control: {cache_control}\r\netag: \"v1\"\r\ncontent-type: image/png\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                if !known { let _ = stream.write_all(body).await; }
                let _ = stream.shutdown().await;
            }
        });
        (port, counts)
    }

    /// Every client below has its own cookie jar, as separate profiles do.
    /// nextest gives each test its own process, which the variable needs.
    #[tokio::test]
    async fn stealth_disk_cache_is_shared_revalidated_and_bypassed_on_request() {
        use crate::{ResourceRequest, ResourceType};
        use std::{collections::HashMap, sync::atomic::Ordering::SeqCst};
        const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0xff, 0x00, 0xfe];
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("OBSCURA_HTTP_CACHE_DIR", dir.path());
        let client = || StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let same_origin = |extra: &[(&str, &str)]| -> HashMap<String, String> {
            [("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors")].iter().chain(extra)
                .map(|(name, value)| (name.to_string(), value.to_string())).collect()
        };
        let settled = |url: Url| async move {
            // The write happens off-thread after the body is handed out.
            let disk = crate::disk_cache::configured().unwrap();
            for _ in 0..500 {
                if disk.load(&url).is_some() { return; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the response was never stored");
        };

        let (port, counts) = cacheable_fixture("max-age=3600", PNG).await;
        let url = Url::parse(&format!("http://127.0.0.1:{port}/a.png")).unwrap();
        let get = |headers: HashMap<String, String>| {
            let (client, url) = (client(), url.clone());
            async move { client.send_single("GET", &url, &headers, b"", true, true).await.unwrap() }
        };
        assert_eq!(get(same_origin(&[])).await.body, PNG);
        settled(url.clone()).await;
        assert_eq!(get(same_origin(&[])).await.body, PNG);
        assert_eq!(counts[0].load(SeqCst), 1, "a fresh copy needs no request");
        let image = ResourceRequest::subresource(ResourceType::Image, &url);
        assert_eq!(client().fetch_resource_with_callbacks(&url, image, None).await.unwrap().body, PNG);
        assert_eq!(counts[0].load(SeqCst), 1, "an element and fetch() share the entry");
        get(same_origin(&[("cache-control", "no-cache")])).await;
        assert_eq!(counts[0].load(SeqCst), 2, "a page asking for a new copy gets one");

        let (port, counts) = cacheable_fixture("max-age=0", PNG).await;
        let url = Url::parse(&format!("http://127.0.0.1:{port}/b.png")).unwrap();
        client().send_single("GET", &url, &same_origin(&[]), b"", true, true).await.unwrap();
        settled(url.clone()).await;
        let again = client().send_single("GET", &url, &same_origin(&[]), b"", true, true).await.unwrap();
        assert_eq!((again.status, again.body.as_slice()), (200, PNG), "the page never sees the 304");
        assert_eq!((counts[0].load(SeqCst), counts[1].load(SeqCst)), (1, 1));
    }

    // See `navigation_accepts_a_folded_response_header` in client.rs: the
    // stealth transport must read a folded header as Chrome does.
    #[tokio::test]
    async fn stealth_client_accepts_a_folded_response_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let response = "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\n  https://a.example\n  https://b.example\r\ncontent-length: 6\r\nconnection: close\r\n\r\nfolded";
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

        let resp = client
            .fetch(&url)
            .await
            .expect("a folded header must not fail the response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), "folded");
    }

    #[tokio::test]
    async fn stealth_network_error_names_the_cause() {
        // A port nobody listens on: the message must say the connection was
        // refused instead of only "error sending request", and must not be a
        // Debug dump of the error structs.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let message = client.fetch(&url).await.expect_err("nothing listens").to_string();
        assert!(message.to_lowercase().contains("refused"), "{message}");
        assert!(!message.contains("source: Some("), "{message}");
    }

    /// Serve one `Content-Encoding: gzip` response on an ephemeral port.
    async fn gzip_fixture() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        GZIP_BODY.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(GZIP_BODY).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        port
    }

    // The emulation profile advertises gzip, so origins compress. Without the
    // decoder the raw gzip bytes reach the HTML parser as document text.
    #[tokio::test]
    async fn stealth_client_decodes_gzip_response() {
        let port = gzip_fixture().await;
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

        let resp = client.fetch(&url).await.expect("fixture must be reachable");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), PLAIN_BODY, "gzip body must be decompressed");
    }

    // #793: the opt-in must reach the DNS resolver. `validate_url` already
    // honours it for the localhost host, so a hostname target exercises the
    // resolver itself; before the fix the resolver was pinned to block and
    // refused loopback hostnames even with the flag set. Only the allowed
    // leg is asserted: CI sets OBSCURA_ALLOW_PRIVATE_NETWORK, which also
    // lifts the default block.
    #[tokio::test]
    async fn stealth_client_honors_allow_private_network_for_loopback_hostnames() {
        let port = gzip_fixture().await;
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://localhost:{port}/")).unwrap();

        let resp = client
            .fetch(&url)
            .await
            .expect("loopback hostname must be reachable with the opt-in");
        assert_eq!(resp.status, 200);
    }
}
