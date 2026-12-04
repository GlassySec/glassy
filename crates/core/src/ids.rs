//! Deduplication keys and deterministic event ids.
//!
//! The same action can arrive from several sources (transcript + hook, later
//! OTLP). Each source derives the same [`DedupeKey`] for the same action, and
//! the event id is a hash of that key, so re-importing a file or receiving a
//! hook after the transcript line is idempotent.
//!
//! Key precedence (see `docs/event-schema.md`):
//! 1. Tool invocations: `(session_id, tool_use_id, phase)`. Claude Code's
//!    `toolu_…` id appears in transcripts (`tool_use.id` /
//!    `tool_result.tool_use_id`), hook payloads (`tool_use_id`) and OTLP
//!    events (`tool_use_id`).
//! 2. User prompts: `(session_id, prompt_id)` — `promptId` in transcripts,
//!    `prompt_id` in hooks, `prompt.id` in OTLP.
//! 3. Source records without a cross-source id (assistant text, thinking,
//!    system notices): `(session_id, record_uuid, block_index)`.
//! 4. Fallback: a content hash of `(session_id, kind, tool_name, canonical
//!    input, timestamp rounded to 2 s)`.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{EventKind, TimestampMs};

/// Phase of a tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Call,
    Result,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Call => "call",
            Phase::Result => "result",
        }
    }
}

/// Identity of an action, independent of which source reported it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DedupeKey {
    Tool {
        session_id: String,
        tool_use_id: String,
        phase: Phase,
    },
    Prompt {
        session_id: String,
        prompt_id: String,
    },
    Record {
        session_id: String,
        record_uuid: String,
        block: u32,
    },
    Fallback {
        session_id: String,
        digest: String,
    },
}

/// Fallback timestamps are rounded to this window so that the same action
/// reported by two sources with slightly different clocks still matches.
pub const FALLBACK_WINDOW_MS: i64 = 2_000;

impl DedupeKey {
    /// Build a fallback key from content when no source id is available.
    /// `canonical_input` must be canonical JSON so key order doesn't matter.
    pub fn fallback(
        session_id: &str,
        kind: EventKind,
        tool_name: Option<&str>,
        canonical_input: &str,
        timestamp: TimestampMs,
    ) -> Self {
        let bucket = timestamp.div_euclid(FALLBACK_WINDOW_MS);
        let material = serde_json::json!([
            kind.as_str(),
            tool_name.unwrap_or(""),
            canonical_input,
            bucket
        ]);
        DedupeKey::Fallback {
            session_id: session_id.to_owned(),
            digest: sha256_hex(material.to_string().as_bytes()),
        }
    }

    pub fn session_id(&self) -> &str {
        match self {
            DedupeKey::Tool { session_id, .. }
            | DedupeKey::Prompt { session_id, .. }
            | DedupeKey::Record { session_id, .. }
            | DedupeKey::Fallback { session_id, .. } => session_id,
        }
    }

    /// Unambiguous string form: a JSON array, so no separator can collide
    /// with characters inside ids. Stored in `events.dedupe_key`.
    pub fn as_key_string(&self) -> String {
        let v = match self {
            DedupeKey::Tool {
                session_id,
                tool_use_id,
                phase,
            } => serde_json::json!(["tool", session_id, tool_use_id, phase.as_str()]),
            DedupeKey::Prompt {
                session_id,
                prompt_id,
            } => serde_json::json!(["prompt", session_id, prompt_id]),
            DedupeKey::Record {
                session_id,
                record_uuid,
                block,
            } => serde_json::json!(["record", session_id, record_uuid, block]),
            DedupeKey::Fallback { session_id, digest } => {
                serde_json::json!(["fallback", session_id, digest])
            }
        };
        v.to_string()
    }

    pub fn event_id(&self) -> EventId {
        EventId::from_key(self)
    }
}

impl fmt::Display for DedupeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_key_string())
    }
}

/// Deterministic event id: the first 128 bits of SHA-256(dedupe key), hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub String);

impl EventId {
    pub fn from_key(key: &DedupeKey) -> Self {
        let digest = Sha256::digest(key.as_key_string().as_bytes());
        EventId(hex::encode(&digest[..16]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `HMAC-SHA256(key, msg)` (RFC 2104), written out on `sha2` so no extra
/// crate is needed. Used for secret fingerprints and S3 request signing.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|x| x ^ 0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.map(|x| x ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(id: &str, phase: Phase) -> DedupeKey {
        DedupeKey::Tool {
            session_id: "s1".into(),
            tool_use_id: id.into(),
            phase,
        }
    }

    #[test]
    fn same_action_same_id_across_sources() {
        // A transcript and a hook both derive this key from the toolu id.
        assert_eq!(
            tool("toolu_01", Phase::Call).event_id(),
            tool("toolu_01", Phase::Call).event_id()
        );
    }

    #[test]
    fn call_and_result_differ() {
        assert_ne!(
            tool("toolu_01", Phase::Call).event_id(),
            tool("toolu_01", Phase::Result).event_id()
        );
    }

    #[test]
    fn key_string_is_unambiguous() {
        // Ids containing the would-be separator must not collide.
        let a = DedupeKey::Prompt {
            session_id: "a\",\"b".into(),
            prompt_id: "c".into(),
        };
        let b = DedupeKey::Prompt {
            session_id: "a".into(),
            prompt_id: "b\",\"c".into(),
        };
        assert_ne!(a.as_key_string(), b.as_key_string());
        assert_ne!(a.event_id(), b.event_id());
    }

    #[test]
    fn event_id_is_32_hex_chars() {
        let id = tool("x", Phase::Call).event_id();
        assert_eq!(id.as_str().len(), 32);
        assert!(id.as_str().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fallback_tolerates_small_clock_skew_within_window() {
        let k1 = DedupeKey::fallback("s", EventKind::ShellCommand, Some("Bash"), "{}", 10_100);
        let k2 = DedupeKey::fallback("s", EventKind::ShellCommand, Some("Bash"), "{}", 11_900);
        let k3 = DedupeKey::fallback("s", EventKind::ShellCommand, Some("Bash"), "{}", 12_100);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn key_string_snapshot() {
        insta::assert_snapshot!(tool("toolu_01ABC", Phase::Result).as_key_string(), @r#"["tool","s1","toolu_01ABC","result"]"#);
    }
}
