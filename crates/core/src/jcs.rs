//! JSON Canonicalization Scheme (RFC 8785) for the values glassbox hashes.
//!
//! Hand-rolled (DECISIONS.md) and deliberately restricted. Ledger records and
//! checkpoints contain only strings, integers, booleans, null, arrays and
//! objects, so:
//! - object keys are sorted by their UTF-16 code units, as RFC 8785 requires;
//! - strings use the ECMAScript `JSON.stringify` escapes (`\"`, `\\`, `\b`,
//!   `\f`, `\n`, `\r`, `\t`, other controls as lowercase `\u00xx`; everything
//!   else literal);
//! - integers must fit exactly in an IEEE double (|n| ≤ 2^53) and are written
//!   in plain decimal. Non-integer numbers are **rejected** instead of risking
//!   an inexact ECMAScript number serialization.

use std::fmt::Write as _;

use serde_json::Value;

/// Largest integer exactly representable as an IEEE 754 double.
pub const MAX_SAFE_INTEGER: u64 = 1 << 53;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// A non-integer number, or an integer beyond ±2^53.
    UnsupportedNumber(String),
}

impl std::fmt::Display for JcsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JcsError::UnsupportedNumber(n) => {
                write!(
                    f,
                    "number {n} can't be canonicalized (integers up to 2^53 only)"
                )
            }
        }
    }
}

impl std::error::Error for JcsError {}

/// The canonical JSON text of `value`.
pub fn canonicalize(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

fn write_value(out: &mut String, value: &Value) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64().filter(|u| *u <= MAX_SAFE_INTEGER) {
                let _ = write!(out, "{u}");
            } else if let Some(i) = n.as_i64().filter(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER) {
                let _ = write!(out, "{i}");
            } else {
                return Err(JcsError::UnsupportedNumber(n.to_string()));
            }
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, v)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, v)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_strips_whitespace() -> Result<(), JcsError> {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "x"});
        assert_eq!(
            canonicalize(&v)?,
            r#"{"a":"x","b":[1,{"a":true,"z":null}]}"#
        );
        Ok(())
    }

    #[test]
    fn sorts_by_utf16_code_units_not_bytes() -> Result<(), JcsError> {
        // U+E000 (one UTF-16 unit, 0xE000) sorts after U+1F600 (surrogates
        // 0xD83D…) in UTF-16, but before it in UTF-8 byte order.
        let v = json!({"\u{e000}": 1, "\u{1f600}": 2});
        assert_eq!(canonicalize(&v)?, "{\"\u{1f600}\":2,\"\u{e000}\":1}");
        Ok(())
    }

    #[test]
    fn rfc8785_string_escapes() -> Result<(), JcsError> {
        let v = json!("\u{0}\u{8}\t\n\u{c}\r\u{1f}\"\\/é€😀");
        assert_eq!(
            canonicalize(&v)?,
            "\"\\u0000\\b\\t\\n\\f\\r\\u001f\\\"\\\\/é€😀\""
        );
        Ok(())
    }

    #[test]
    fn integers_only_within_double_precision() -> Result<(), JcsError> {
        assert_eq!(
            canonicalize(&json!([0, -7, 9007199254740992u64]))?,
            "[0,-7,9007199254740992]"
        );
        assert!(canonicalize(&json!(9007199254740993u64)).is_err());
        assert!(canonicalize(&json!(1.5)).is_err());
        Ok(())
    }

    #[test]
    fn matches_serde_for_plain_ascii_records() -> Result<(), JcsError> {
        // For sorted ASCII keys and no floats, JCS equals compact serde_json
        // with a BTreeMap, a useful sanity check of the escaping.
        let v = json!({"a": "line1\nline2\t\"q\"", "b": [1, 2, {"c": "\u{1}"}]});
        let sorted: std::collections::BTreeMap<String, Value> =
            serde_json::from_value(v.clone()).unwrap_or_default();
        assert_eq!(
            canonicalize(&v)?,
            serde_json::to_string(&sorted).unwrap_or_default()
        );
        Ok(())
    }
}
