//! Optional on-disk HTTP cache for same-origin subresources.
//!
//! The in-memory resource cache is small and dies with the process, so a page
//! with thousands of static files downloads all of them on every start. With
//! `OBSCURA_HTTP_CACHE_DIR` set, responses are kept in that directory and
//! reused under the ordinary HTTP rules: a fresh entry is served without a
//! request, a stale one is revalidated with its `ETag`/`Last-Modified`.
//!
//! Several processes, each with its own cookies, may point at one directory.
//! It is therefore a *shared* cache (RFC 9111 section 3): only responses that
//! say how long they live are stored, and never one that is `private`, sets a
//! cookie, varies on anything but the encoding, or answers an authorized
//! request.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;

const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_MB: u64 = 1024;
const SUFFIX: &str = "obc";

#[derive(Serialize, Deserialize)]
struct Meta {
    url: String,
    headers: HashMap<String, String>,
    /// Unix seconds after which the entry must be revalidated.
    fresh_until: u64,
    body_bytes: usize,
}

/// A stored `200` response.
pub struct CachedResponse {
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub fresh: bool,
}

impl CachedResponse {
    /// The conditional headers that ask the server whether this copy is current.
    pub fn validators(&self) -> Vec<(&'static str, String)> {
        [("if-none-match", "etag"), ("if-modified-since", "last-modified")]
            .into_iter()
            .filter_map(|(request, response)| Some((request, self.headers.get(response)?.clone())))
            .collect()
    }
}

pub struct DiskCache {
    dir: PathBuf,
}

/// The cache configured for this process, if any.
pub fn configured() -> Option<Arc<DiskCache>> {
    static CACHE: OnceLock<Option<Arc<DiskCache>>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let dir = std::env::var_os("OBSCURA_HTTP_CACHE_DIR").filter(|dir| !dir.is_empty())?;
            let limit = std::env::var("OBSCURA_HTTP_CACHE_MAX_MB")
                .ok()
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(DEFAULT_MAX_MB);
            match DiskCache::open(PathBuf::from(dir)) {
                Ok(cache) => {
                    let cache = Arc::new(cache);
                    let pruned = cache.clone();
                    std::thread::spawn(move || pruned.prune(limit.saturating_mul(1024 * 1024)));
                    Some(cache)
                }
                Err(error) => {
                    tracing::warn!("OBSCURA_HTTP_CACHE_DIR is unusable, continuing without it: {error}");
                    None
                }
            }
        })
        .clone()
}

/// Whether a request may be answered from, and its response kept in, the cache.
/// `headers` are the ones the page or the client added, by any case.
pub fn request_is_cacheable<'a>(
    method: &str,
    url: &Url,
    fetch_site: Option<&str>,
    fetch_mode: Option<&str>,
    headers: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> bool {
    method == "GET"
        && matches!(url.scheme(), "http" | "https")
        && fetch_site == Some("same-origin")
        && fetch_mode != Some("navigate")
        && !headers.into_iter().any(|(name, _)| {
            // `cache: "no-store" | "no-cache" | "reload"` arrives as
            // Cache-Control/Pragma; a page doing its own validation or asking
            // for a range must reach the server as well.
            [
                "authorization", "cache-control", "pragma", "range", "origin", "if-none-match",
                "if-modified-since", "if-match", "if-unmodified-since", "if-range",
            ]
            .iter()
            .any(|blocked| name.eq_ignore_ascii_case(blocked))
        })
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

/// Seconds a shared cache may reuse the response, or `None` when it must not be
/// stored. Only explicit lifetimes count; nothing is guessed.
fn lifetime(headers: &HashMap<String, String>) -> Option<u64> {
    if headers.contains_key("set-cookie") {
        return None;
    }
    if headers.get("vary").is_some_and(|vary| {
        vary.split(',').any(|name| !name.trim().eq_ignore_ascii_case("accept-encoding"))
    }) {
        return None;
    }
    let (mut max_age, mut shared) = (None, None);
    for directive in headers.get("cache-control")?.split(',') {
        let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
        let seconds = value.trim().trim_matches('"').parse::<u64>().ok();
        match name.trim().to_ascii_lowercase().as_str() {
            "no-store" | "no-cache" | "private" => return None,
            "max-age" => max_age = Some(seconds?),
            "s-maxage" => shared = Some(seconds?),
            _ => {}
        }
    }
    let age = headers.get("age").and_then(|age| age.trim().parse::<u64>().ok()).unwrap_or(0);
    // Zero is "stale on arrival": worth storing only to revalidate later.
    Some(shared.or(max_age)?.saturating_sub(age))
}

impl DiskCache {
    pub fn open(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, url: &Url) -> PathBuf {
        let hash = |salt: u8| {
            let mut hasher = std::hash::DefaultHasher::new();
            (salt, url.as_str()).hash(&mut hasher);
            hasher.finish()
        };
        // The URL is checked on read, so a collision is only a miss.
        self.dir.join(format!("{:016x}{:016x}.{SUFFIX}", hash(0), hash(1)))
    }

    pub fn load(&self, url: &Url) -> Option<CachedResponse> {
        self.load_at(url, unix_now())
    }

    fn load_at(&self, url: &Url, now: u64) -> Option<CachedResponse> {
        let mut file = std::fs::File::open(self.path(url)).ok()?;
        let mut length = [0u8; 4];
        file.read_exact(&mut length).ok()?;
        let length = u32::from_le_bytes(length) as usize;
        if length > 1024 * 1024 {
            return None;
        }
        let mut meta = vec![0; length];
        file.read_exact(&mut meta).ok()?;
        let meta: Meta = serde_json::from_slice(&meta).ok()?;
        if meta.url != url.as_str() || meta.body_bytes > MAX_ENTRY_BYTES {
            return None;
        }
        let mut body = Vec::with_capacity(meta.body_bytes);
        file.read_to_end(&mut body).ok()?;
        // A truncated or half-written file is a miss, never a short body.
        (body.len() == meta.body_bytes).then_some(CachedResponse {
            fresh: now < meta.fresh_until,
            headers: meta.headers,
            body,
        })
    }

    /// Keep a complete `200` response, or drop the old copy if this one may not be kept.
    pub fn store(&self, url: &Url, headers: &HashMap<String, String>, body: &[u8]) {
        self.store_at(url, headers, body, unix_now());
    }

    fn store_at(&self, url: &Url, headers: &HashMap<String, String>, body: &[u8], now: u64) {
        let path = self.path(url);
        let seconds = lifetime(headers).filter(|seconds| {
            body.len() <= MAX_ENTRY_BYTES
                && (*seconds > 0 || headers.contains_key("etag") || headers.contains_key("last-modified"))
        });
        let Some(seconds) = seconds else {
            let _ = std::fs::remove_file(path);
            return;
        };
        let meta = Meta {
            url: url.to_string(),
            headers: headers.clone(),
            fresh_until: now.saturating_add(seconds),
            body_bytes: body.len(),
        };
        if let Err(error) = self.write(&path, &meta, body) {
            tracing::debug!("HTTP cache write failed: {error}");
        }
    }

    /// Written aside and renamed, so a reader in another process sees either the
    /// old entry or the new one.
    fn write(&self, path: &Path, meta: &Meta, body: &[u8]) -> std::io::Result<()> {
        let meta = serde_json::to_vec(meta)?;
        let mut file = tempfile::Builder::new().suffix(".tmp").tempfile_in(&self.dir)?;
        file.write_all(&(meta.len() as u32).to_le_bytes())?;
        file.write_all(&meta)?;
        file.write_all(body)?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    /// The server answered `304`: take over its freshness and return the headers
    /// the page should see for the stored body.
    pub fn revalidated(
        &self,
        url: &Url,
        cached: &CachedResponse,
        not_modified: &HashMap<String, String>,
    ) -> HashMap<String, String> {
        let mut headers = cached.headers.clone();
        // The old Age belongs to the old response.
        headers.remove("age");
        for (name, value) in not_modified {
            // These describe the empty 304 itself, not the stored body.
            if !matches!(name.as_str(), "content-length" | "content-encoding" | "content-type" | "transfer-encoding") {
                headers.insert(name.clone(), value.clone());
            }
        }
        self.store(url, &headers, &cached.body);
        headers
    }

    /// Delete the oldest entries until the directory fits, and leftovers of
    /// interrupted writes.
    fn prune(&self, max_bytes: u64) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        let now = SystemTime::now();
        let mut files = Vec::new();
        let mut total = 0u64;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(info) = entry.metadata() else { continue };
            let modified = info.modified().unwrap_or(UNIX_EPOCH);
            match path.extension().and_then(|extension| extension.to_str()) {
                Some(SUFFIX) => {
                    total += info.len();
                    files.push((modified, info.len(), path));
                }
                Some("tmp") if now.duration_since(modified).is_ok_and(|age| age > Duration::from_secs(3600)) => {
                    let _ = std::fs::remove_file(path);
                }
                // Anything else in the directory is not ours.
                _ => {}
            }
        }
        files.sort();
        for (_, bytes, path) in files {
            if total <= max_bytes {
                break;
            }
            if std::fs::remove_file(path).is_ok() {
                total -= bytes;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> (tempfile::TempDir, DiskCache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::open(dir.path().join("http")).unwrap();
        (dir, cache)
    }

    fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    fn url() -> Url {
        Url::parse("https://example.test/a.png?v=1").unwrap()
    }

    #[test]
    fn a_stored_binary_body_is_fresh_until_its_max_age_minus_age() {
        let (_dir, cache) = cache();
        let body: Vec<u8> = (0..=255).collect();
        cache.store_at(&url(), &headers(&[("cache-control", "public, max-age=100"), ("age", "40")]), &body, 1_000);
        let hit = cache.load_at(&url(), 1_059).unwrap();
        assert!(hit.fresh);
        assert_eq!(hit.body, body);
        assert!(!cache.load_at(&url(), 1_060).unwrap().fresh);
        assert!(cache.load(&Url::parse("https://example.test/a.png?v=2").unwrap()).is_none());
    }

    #[test]
    fn responses_a_shared_cache_must_not_keep_are_not_stored_and_replace_the_old_copy() {
        for refused in [
            &[("cache-control", "max-age=9, private")][..],
            &[("cache-control", "no-store")],
            &[("cache-control", "no-cache, max-age=9")],
            &[("cache-control", "max-age=9"), ("set-cookie", "a=1")],
            &[("cache-control", "max-age=9"), ("vary", "Accept-Encoding, Cookie")],
            &[("cache-control", "max-age=x")],
            &[("cache-control", "max-age=0")],
            &[("etag", "\"a\"")],
            &[],
        ] {
            let (_dir, cache) = cache();
            cache.store(&url(), &headers(&[("cache-control", "max-age=60")]), b"old");
            assert!(cache.load(&url()).is_some());
            cache.store(&url(), &headers(refused), b"new");
            assert!(cache.load(&url()).is_none(), "{refused:?}");
        }
    }

    #[test]
    fn a_stale_copy_is_revalidated_and_becomes_fresh_again() {
        let (_dir, cache) = cache();
        let stored = headers(&[
            ("cache-control", "max-age=60"), ("age", "60"), ("etag", "\"v1\""), ("content-type", "image/png"),
        ]);
        cache.store(&url(), &stored, b"png");
        let stale = cache.load(&url()).unwrap();
        assert!(!stale.fresh);
        assert_eq!(stale.validators(), [("if-none-match", "\"v1\"".to_string())]);
        let merged = cache.revalidated(&url(), &stale, &headers(&[("cache-control", "max-age=60"), ("content-length", "0")]));
        assert_eq!(merged.get("content-type").map(String::as_str), Some("image/png"));
        assert!(!merged.contains_key("content-length"));
        let hit = cache.load(&url()).unwrap();
        assert!(hit.fresh);
        assert_eq!(hit.body, b"png");
    }

    #[test]
    fn a_truncated_entry_is_a_miss() {
        let (_dir, cache) = cache();
        cache.store(&url(), &headers(&[("cache-control", "max-age=60")]), b"0123456789");
        let path = cache.path(&url());
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(cache.load(&url()).is_none());
    }

    #[test]
    fn only_plain_same_origin_gets_use_the_cache() {
        let ask = |method: &str, site: &str, mode: &str, extra: &[(&str, &str)]| {
            request_is_cacheable(method, &url(), Some(site), Some(mode), &headers(extra))
        };
        assert!(ask("GET", "same-origin", "no-cors", &[("Accept", "*/*")]));
        assert!(!ask("POST", "same-origin", "cors", &[]));
        assert!(!ask("GET", "cross-site", "no-cors", &[]));
        assert!(!ask("GET", "same-origin", "navigate", &[]));
        for name in ["Cache-Control", "pragma", "Range", "Authorization", "If-None-Match"] {
            assert!(!ask("GET", "same-origin", "cors", &[(name, "x")]), "{name}");
        }
    }

    #[test]
    fn pruning_removes_the_oldest_entries_and_leaves_foreign_files() {
        let (_dir, cache) = cache();
        let entry = |n: u32| Url::parse(&format!("https://example.test/{n}")).unwrap();
        let foreign = cache.dir.join("notes.txt");
        std::fs::write(&foreign, vec![0; 5_000]).unwrap();
        for n in 0..3 {
            cache.store(&entry(n), &headers(&[("cache-control", "max-age=60")]), &[0; 1_000]);
            let file = std::fs::File::options().write(true).open(cache.path(&entry(n))).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(1_000 + u64::from(n))).unwrap();
        }
        cache.prune(2_500);
        assert!(cache.load(&entry(0)).is_none());
        assert!(cache.load(&entry(1)).is_some() && cache.load(&entry(2)).is_some());
        assert!(foreign.exists());
    }
}
