//! The plugin's configuration, config precedence, tag table and log
//! formatting, kept free of proxy-wasm hostcalls so they are unit testable
//! natively (cargo test).

use std::collections::HashMap;

use serde::Deserialize;

/// Longest SNI logged, in bytes (a DNS name is at most 253).
const MAX_SNI_LEN: usize = 255;

/// Longest error logged for an invalid router config, in bytes.
const MAX_ERR_LEN: usize = 256;

/// Most distinct tags with counters per VM; connections of further tags
/// are counted under the default config's tag.
pub const MAX_TAGS: usize = 256;

/// The filter state key holding a router's merged config, a JSON object
/// string; set by an earlier filter in the router's chain.
pub fn filter_state_key(plugin_name: &str) -> String {
    format!("envoy-control-plane.plugins.{plugin_name}")
}

/// `{"tag": "db"}`: the tag names the counters and the log line.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_tag")]
    pub tag: String,
}

fn default_tag() -> String {
    "tcp".into()
}

impl Default for Config {
    fn default() -> Config {
        Config { tag: default_tag() }
    }
}

impl Config {
    /// Parses and validates a JSON config; an empty one is the default.
    pub fn parse(raw: &[u8]) -> Result<Config, String> {
        if raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(Config::default());
        }
        let v: serde_json::Value =
            serde_json::from_slice(raw).map_err(|e| format!("invalid JSON config: {e}"))?;
        // serde would also accept a struct as a sequence, e.g. ["db"].
        if !v.is_object() {
            return Err("config is not a JSON object".into());
        }
        let c = Config::deserialize(v).map_err(|e| format!("invalid config: {e}"))?;
        validate_tag(&c.tag)?;
        Ok(c)
    }

    /// A connection's effective config: the router's merged config when
    /// present, else the default (the plugin configuration). A router
    /// config that is present but invalid also yields the default, with the
    /// error to log; it is the router's problem, not the plugin's.
    pub fn resolve(router: Option<&[u8]>, default: &Config) -> (Config, Option<String>) {
        let Some(raw) = router else {
            return (default.clone(), None);
        };
        // Unlike the plugin configuration, a blank router config is not "{}".
        let parsed = if raw.iter().all(u8::is_ascii_whitespace) {
            Err("empty config".into())
        } else {
            Config::parse(raw)
        };
        match parsed {
            Ok(c) => (c, None),
            Err(err) => (default.clone(), Some(sanitize_err(&err))),
        }
    }
}

/// An error as logged: it may quote the router's label, so control
/// characters become '?', and it is capped at MAX_ERR_LEN bytes.
fn sanitize_err(err: &str) -> String {
    let mut out = String::new();
    for c in err.chars() {
        let c = if c.is_control() { '?' } else { c };
        if out.len() + c.len_utf8() > MAX_ERR_LEN {
            break;
        }
        out.push(c);
    }
    out
}

/// The counters of each tag, created on first use, at most MAX_TAGS of
/// them (the fallback tag is always admitted).
pub struct Tags<T> {
    by_tag: HashMap<String, T>,
}

impl<T: Clone> Tags<T> {
    pub fn new() -> Tags<T> {
        Tags {
            by_tag: HashMap::new(),
        }
    }

    /// The counters of tag, created with new(tag) when missing; those of
    /// fallback once the table is full.
    pub fn get(&mut self, tag: &str, fallback: &str, new: impl Fn(&str) -> T) -> T {
        if let Some(t) = self.by_tag.get(tag) {
            return t.clone();
        }
        let tag = if self.by_tag.len() < MAX_TAGS {
            tag
        } else {
            fallback
        };
        self.by_tag
            .entry(tag.to_owned())
            .or_insert_with(|| new(tag))
            .clone()
    }
}

/// A tag matches ^[a-z0-9_-]{1,32}$: it is part of metric names.
fn validate_tag(tag: &str) -> Result<(), String> {
    let ok = (1..=32).contains(&tag.len())
        && tag
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("tag {tag:?} does not match ^[a-z0-9_-]{{1,32}}$"))
    }
}

/// The SNI as logged: the client chooses it, so only [A-Za-z0-9.-_*] is
/// kept (anything else, including each byte of a multi-byte character,
/// becomes '?'), capped at 255 bytes; "-" when absent or empty.
pub fn sanitize_sni(sni: &[u8]) -> String {
    if sni.is_empty() {
        return "-".into();
    }
    sni.iter()
        .take(MAX_SNI_LEN)
        .map(|&c| {
            if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'*') {
                c as char
            } else {
                '?'
            }
        })
        .collect()
}

/// The line logged when a connection ends.
pub fn stats_line(tag: &str, source: &str, sni: &str, rx: u64, tx: u64) -> String {
    format!("wasm-tcp-stats: tag={tag} source={source} sni={sni} rx={rx} tx={tx}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tag() {
        assert_eq!(Config::parse(br#"{"tag":"db"}"#).unwrap().tag, "db");
        assert_eq!(Config::parse(b"{}").unwrap().tag, "tcp");
        assert_eq!(Config::parse(b"").unwrap().tag, "tcp");
        assert_eq!(Config::parse(br#"{"tag":"a_b-9"}"#).unwrap().tag, "a_b-9");
        let max = "a".repeat(32);
        assert_eq!(
            Config::parse(format!(r#"{{"tag":"{max}"}}"#).as_bytes())
                .unwrap()
                .tag,
            max
        );
    }

    #[test]
    fn parse_rejects() {
        let long = format!(r#"{{"tag":"{}"}}"#, "a".repeat(33));
        for raw in [
            &br#"{"tag":""}"#[..],
            br#"{"tag":"DB"}"#,
            br#"{"tag":"a.b"}"#,
            br#"{"tag":"a b"}"#,
            br#"{"tag":1}"#,
            br#"{"tag":"db","extra":true}"#,
            b"[]",
            br#"["db"]"#,
            b"null",
            b"{",
            long.as_bytes(),
        ] {
            assert!(
                Config::parse(raw).is_err(),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn resolve() {
        let default = Config::parse(br#"{"tag":"base"}"#).unwrap();
        let tag = |router: Option<&[u8]>| {
            let (c, err) = Config::resolve(router, &default);
            (c.tag, err.is_some())
        };
        assert_eq!(tag(None), ("base".into(), false));
        assert_eq!(tag(Some(br#"{"tag":"db"}"#)), ("db".into(), false));
        // A router config is complete (already merged): no tag is "tcp".
        assert_eq!(tag(Some(b"{}")), ("tcp".into(), false));
        for raw in [
            &b""[..],
            b" ",
            b"{",
            br#"{"tag":"DB"}"#,
            br#"{"tag":"db","x":1}"#,
            b"[]",
        ] {
            assert_eq!(
                tag(Some(raw)),
                ("base".into(), true),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn resolve_error_is_sanitized() {
        let raw = format!("{{\"a\\nb{}\":1}}", "x".repeat(400));
        let (_, err) = Config::resolve(Some(raw.as_bytes()), &Config::default());
        let err = err.unwrap();
        assert!(err.contains("unknown field"), "{err}");
        assert!(!err.contains('\n'), "{err}");
        assert!(err.len() <= MAX_ERR_LEN, "{}", err.len());
    }

    #[test]
    fn key() {
        assert_eq!(
            filter_state_key("tcp-stats"),
            "envoy-control-plane.plugins.tcp-stats"
        );
    }

    #[test]
    fn tags() {
        let mut tags = Tags::new();
        let new = |t: &str| t.to_owned();
        assert_eq!(tags.get("db", "tcp", new), "db");
        for i in 1..MAX_TAGS {
            assert_eq!(tags.get(&format!("t{i}"), "tcp", new), format!("t{i}"));
        }
        // Full: known tags still resolve, new ones fall back, and the
        // fallback is admitted beyond the cap.
        assert_eq!(tags.get("db", "tcp", new), "db");
        assert_eq!(tags.get("new", "tcp", new), "tcp");
        assert_eq!(tags.by_tag.len(), MAX_TAGS + 1);
        assert_eq!(tags.get("other", "tcp", |_| panic!("redefined")), "tcp");
        assert_eq!(tags.by_tag.len(), MAX_TAGS + 1);
    }

    #[test]
    fn sni() {
        assert_eq!(sanitize_sni(b""), "-");
        assert_eq!(sanitize_sni(b"mail.example.com"), "mail.example.com");
        assert_eq!(sanitize_sni(b"*.a_b-c.example"), "*.a_b-c.example");
        assert_eq!(sanitize_sni(b"a b\nc=d"), "a?b?c?d");
        assert_eq!(sanitize_sni("é".as_bytes()), "??");
        assert_eq!(sanitize_sni("x".repeat(300).as_bytes()).len(), 255);
    }

    #[test]
    fn line() {
        assert_eq!(
            stats_line("db", "10.0.0.5:51234", "mail.example.com", 123, 456),
            "wasm-tcp-stats: tag=db source=10.0.0.5:51234 sni=mail.example.com rx=123 tx=456"
        );
    }
}
