//! Identity values an operator can pin for a whole process: the browser's
//! languages, screen, CPU count, and device memory. The page (`navigator`,
//! `screen`, `Intl`) and the network (`Accept-Language`) read the same values,
//! so they cannot disagree.

use std::sync::OnceLock;

pub const LANGUAGES_ENV: &str = "OBSCURA_LANGUAGES";
pub const SCREEN_ENV: &str = "OBSCURA_SCREEN";
pub const HARDWARE_CONCURRENCY_ENV: &str = "OBSCURA_HARDWARE_CONCURRENCY";
pub const DEVICE_MEMORY_ENV: &str = "OBSCURA_DEVICE_MEMORY";
pub const WEBGL_ENV: &str = "OBSCURA_WEBGL";

#[derive(Debug, Default, Clone, PartialEq)]
pub struct IdentityOverrides {
    pub languages: Option<Vec<String>>,
    pub screen: Option<(u32, u32)>,
    pub hardware_concurrency: Option<u32>,
    pub device_memory: Option<f64>,
    /// Create WebGL contexts that accept every call and draw nothing.
    pub discard_webgl: bool,
}

/// The overrides in this process's environment, read once.
pub fn identity_overrides() -> &'static IdentityOverrides {
    static OVERRIDES: OnceLock<IdentityOverrides> = OnceLock::new();
    OVERRIDES.get_or_init(|| IdentityOverrides::from_lookup(|key| std::env::var(key).ok()))
}

impl IdentityOverrides {
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        fn read<T>(
            lookup: &impl Fn(&str) -> Option<String>,
            key: &str,
            parse: impl Fn(&str) -> Result<T, String>,
        ) -> Option<T> {
            let raw = lookup(key).filter(|value| !value.trim().is_empty())?;
            match parse(&raw) {
                Ok(value) => Some(value),
                Err(error) => {
                    tracing::warn!("Ignoring invalid {key}: {error}");
                    None
                }
            }
        }
        Self {
            languages: read(&lookup, LANGUAGES_ENV, parse_languages),
            screen: read(&lookup, SCREEN_ENV, parse_screen),
            hardware_concurrency: read(&lookup, HARDWARE_CONCURRENCY_ENV, parse_hardware_concurrency),
            device_memory: read(&lookup, DEVICE_MEMORY_ENV, parse_device_memory),
            discard_webgl: read(&lookup, WEBGL_ENV, parse_webgl).unwrap_or_default(),
        }
    }

    /// The `Accept-Language` value for the configured languages.
    pub fn accept_language(&self) -> Option<String> {
        self.languages.as_deref().map(accept_language)
    }

    /// The locale `Intl` defaults to.
    pub fn locale(&self) -> &str {
        self.languages.as_ref().and_then(|list| list.first()).map_or("en-US", String::as_str)
    }
}

/// Comma-separated BCP 47 tags in order of preference, e.g. `zh-TW,zh,en-US,en`.
pub fn parse_languages(value: &str) -> Result<Vec<String>, String> {
    let list: Vec<String> = value.split(',').map(|tag| tag.trim().to_string()).collect();
    for tag in &list {
        let mut parts = tag.split('-');
        let primary = parts.next().unwrap_or_default();
        let valid = (2..=8).contains(&primary.len())
            && primary.bytes().all(|byte| byte.is_ascii_alphabetic())
            && parts.all(|part| {
                (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            });
        if !valid {
            return Err(format!("{tag:?} is not a language tag"));
        }
    }
    Ok(list)
}

/// `WIDTHxHEIGHT` in CSS pixels.
pub fn parse_screen(value: &str) -> Result<(u32, u32), String> {
    let error = || format!("{value:?} is not WIDTHxHEIGHT with each side from 200 to 16384");
    let (width, height) = value.trim().split_once(['x', 'X']).ok_or_else(error)?;
    let side = |raw: &str| raw.trim().parse::<u32>().ok().filter(|n| (200..=16384).contains(n));
    Ok((side(width).ok_or_else(error)?, side(height).ok_or_else(error)?))
}

pub fn parse_hardware_concurrency(value: &str) -> Result<u32, String> {
    value.trim().parse::<u32>().ok().filter(|n| (1..=512).contains(n))
        .ok_or_else(|| format!("{value:?} is not a CPU count from 1 to 512"))
}

/// Browsers round the memory they report to one of these amounts, in GiB.
pub fn parse_device_memory(value: &str) -> Result<f64, String> {
    const REPORTED: [f64; 8] = [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0];
    value.trim().parse::<f64>().ok().filter(|n| REPORTED.contains(n))
        .ok_or_else(|| format!("{value:?} is not one of 0.25, 0.5, 1, 2, 4, 8, 16, 32"))
}

pub fn parse_webgl(value: &str) -> Result<bool, String> {
    match value.trim() {
        "discard" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{value:?} is not discard or off")),
    }
}

/// Chrome lowers the quality by 0.1 per language and stops at 0.1.
fn accept_language(languages: &[String]) -> String {
    languages.iter().enumerate().map(|(index, tag)| match index {
        0 => tag.clone(),
        _ => format!("{tag};q=0.{}", 10usize.saturating_sub(index).max(1)),
    }).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overrides(pairs: &[(&str, &str)]) -> IdentityOverrides {
        IdentityOverrides::from_lookup(|key| {
            pairs.iter().find(|(name, _)| *name == key).map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn identity_overrides_read_every_configured_value() {
        let read = overrides(&[
            (LANGUAGES_ENV, "zh-TW, zh,en-US,en"),
            (SCREEN_ENV, "2560x1440"),
            (HARDWARE_CONCURRENCY_ENV, "12"),
            (DEVICE_MEMORY_ENV, "8"),
            (WEBGL_ENV, "discard"),
        ]);
        assert!(read.discard_webgl);
        assert_eq!(read.accept_language().as_deref(), Some("zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7"));
        assert_eq!(read.locale(), "zh-TW");
        assert_eq!(read.screen, Some((2560, 1440)));
        assert_eq!(read.hardware_concurrency, Some(12));
        assert_eq!(read.device_memory, Some(8.0));
    }

    #[test]
    fn identity_overrides_ignore_unset_and_invalid_values() {
        assert_eq!(overrides(&[]), IdentityOverrides::default());
        assert_eq!(IdentityOverrides::default().locale(), "en-US");
        assert_eq!(overrides(&[
            (LANGUAGES_ENV, "zh-TW\r\nX-Injected: 1"),
            (SCREEN_ENV, "1920"),
            (HARDWARE_CONCURRENCY_ENV, "0"),
            (DEVICE_MEMORY_ENV, "7"),
            (WEBGL_ENV, "on"),
        ]), IdentityOverrides::default());
    }

    #[test]
    fn identity_overrides_keep_accept_language_quality_positive() {
        let many: Vec<String> = (0..14).map(|_| "en".to_string()).collect();
        assert!(accept_language(&many).ends_with("en;q=0.1"));
    }
}
