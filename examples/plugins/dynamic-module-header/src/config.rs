//! The filter's configuration, kept free of SDK calls so it is unit
//! testable without Envoy.

use serde::Deserialize;

/// Longest accepted header value, in bytes.
const MAX_VALUE_LEN: usize = 8192;

/// One response header to add: `{"header": "x-banner", "value": "hello"}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderConfig {
    pub header: String,
    pub value: String,
}

impl HeaderConfig {
    /// Parses and validates a JSON config. The header name is lowercased
    /// (HTTP/2 and HTTP/3 only carry lowercase names).
    pub fn parse(raw: &[u8]) -> Result<HeaderConfig, String> {
        let mut c: HeaderConfig =
            serde_json::from_slice(raw).map_err(|e| format!("invalid JSON config: {e}"))?;
        c.header = c.header.to_ascii_lowercase();
        validate_name(&c.header)?;
        validate_value(&c.value)?;
        Ok(c)
    }
}

/// An HTTP field name: a non-empty token (RFC 9110), never a pseudo-header.
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("header must not be empty".into());
    }
    if let Some(c) = name.bytes().find(|c| !is_token_byte(*c)) {
        return Err(format!(
            "header {name:?} contains {:?}, which is not allowed in a header name",
            c as char
        ));
    }
    Ok(())
}

/// A field value without control characters (no CR, LF or NUL: they would
/// split or truncate the header), bounded in length.
fn validate_value(value: &str) -> Result<(), String> {
    if value.len() > MAX_VALUE_LEN {
        return Err(format!("value is longer than {MAX_VALUE_LEN} bytes"));
    }
    if value.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
        return Err("value must not contain control characters".into());
    }
    Ok(())
}

fn is_token_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_lowercases() {
        let c = HeaderConfig::parse(br#"{"header":"X-Banner","value":"hi there"}"#).unwrap();
        assert_eq!(
            c,
            HeaderConfig {
                header: "x-banner".into(),
                value: "hi there".into()
            }
        );
    }

    #[test]
    fn rejects_invalid() {
        for (raw, want) in [
            (&br#"{"header":"x-a"}"#[..], "missing field `value`"),
            (
                br#"{"header":"x-a","value":"v","extra":1}"#,
                "unknown field",
            ),
            (br#"[1]"#, "invalid JSON config"),
            (br#"{"header":"","value":"v"}"#, "must not be empty"),
            (
                br#"{"header":":status","value":"v"}"#,
                "not allowed in a header name",
            ),
            (
                br#"{"header":"x a","value":"v"}"#,
                "not allowed in a header name",
            ),
            (
                br#"{"header":"x-a","value":"a\r\nx-b: c"}"#,
                "control characters",
            ),
            (
                br#"{"header":"x-a","value":"a\u0000"}"#,
                "control characters",
            ),
        ] {
            let err = HeaderConfig::parse(raw).unwrap_err();
            assert!(
                err.contains(want),
                "{}: {err}",
                String::from_utf8_lossy(raw)
            );
        }
        let long = format!(
            r#"{{"header":"x-a","value":"{}"}}"#,
            "v".repeat(MAX_VALUE_LEN + 1)
        );
        assert!(HeaderConfig::parse(long.as_bytes()).is_err());
    }
}
