//! Validation of events against the published JSON Schema
//! (`crates/core/schemas/event.v2.json`).
//!
//! The checks are hand-written (no schema engine dependency) and mirror the
//! schema's constraints; tests keep the two in sync. Ingest quarantines
//! events that fail instead of storing them, and never crashes on them.

use crate::model::Event;

/// The published schema, embedded so it ships with the crate.
pub const EVENT_SCHEMA_V2: &str = include_str!("../schemas/event.v2.json");

/// Latest timestamp accepted (2200-01-01, Unix ms): anything later is a
/// corrupt or hostile record.
pub const MAX_TIMESTAMP_MS: i64 = 7_258_118_400_000;
const SHORT_TEXT: usize = 512;

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nonzero_hex(s: &str, len: usize) -> bool {
    is_hex(s, len) && s.bytes().any(|b| b != b'0')
}

/// Check one (enriched) event. Returns the first problem found.
pub fn validate(e: &Event) -> Result<(), String> {
    if !is_hex(e.id.as_str(), 32) {
        return Err("id is not 32 hex characters".into());
    }
    if e.session_id.is_empty() || e.session_id.chars().count() > 256 {
        return Err("session_id is empty or longer than 256 characters".into());
    }
    if e.session_id.chars().any(char::is_control) {
        return Err("session_id contains control characters".into());
    }
    if let Some(p) = &e.parent_id
        && !is_hex(p.as_str(), 32)
    {
        return Err("parent_id is not 32 hex characters".into());
    }
    if e.seq < 0 {
        return Err("seq is negative".into());
    }
    if !(0..=MAX_TIMESTAMP_MS).contains(&e.timestamp) {
        return Err(format!("timestamp {} is out of range", e.timestamp));
    }
    for (name, v) in [
        ("agent_id", &e.agent_id),
        ("tool_name", &e.tool_name),
        ("tool_use_id", &e.tool_use_id),
        ("prompt_id", &e.prompt_id),
        ("model", &e.model),
    ] {
        if v.as_ref().is_some_and(|s| s.chars().count() > SHORT_TEXT) {
            return Err(format!("{name} is longer than {SHORT_TEXT} characters"));
        }
    }
    if let Some(f) = &e.file
        && (f.path.is_empty() || f.path.chars().count() > 4096)
    {
        return Err("file.path is empty or longer than 4096 characters".into());
    }
    if let Some(o) = &e.output
        && o.blob.as_deref().is_some_and(|b| !is_hex(b, 64))
    {
        return Err("output.blob is not a sha256 hex digest".into());
    }
    if let Some(r) = &e.raw
        && !is_hex(&r.blob, 64)
    {
        return Err("raw.blob is not a sha256 hex digest".into());
    }
    if e.sources.is_empty() {
        return Err("sources is empty".into());
    }
    match e.trace_id.as_deref() {
        Some(t) if nonzero_hex(t, 32) => {}
        _ => return Err("trace_id is missing or not 32 non-zero hex characters".into()),
    }
    match e.span_id.as_deref() {
        Some(s) if nonzero_hex(s, 16) => {}
        _ => return Err("span_id is missing or not 16 non-zero hex characters".into()),
    }
    if e.parent_span_id
        .as_deref()
        .is_some_and(|s| !nonzero_hex(s, 16))
    {
        return Err("parent_span_id is not 16 non-zero hex characters".into());
    }
    if e.surface.is_none() {
        return Err("surface is missing".into());
    }
    if e.context.as_ref().is_some_and(|c| !c.is_object()) {
        return Err("context is not an object".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{DedupeKey, EventId};
    use crate::model::{EventKind, ExitCodeOrigin, FileChange, FileOp, Output, RawRef, Source};
    use crate::trace::{Surface, enrich};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    fn schema() -> Value {
        serde_json::from_str(EVENT_SCHEMA_V2).expect("schema is valid JSON")
    }

    fn enum_of(path: &[&str]) -> BTreeSet<String> {
        let s = schema();
        let mut v = &s;
        for p in path {
            v = &v[p];
        }
        v.as_array()
            .expect("enum")
            .iter()
            .map(|s| s.as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// An event with every optional field set.
    fn full_event() -> Event {
        let key = DedupeKey::Tool {
            session_id: "sess-1".into(),
            tool_use_id: "toolu_1".into(),
            phase: crate::ids::Phase::Result,
        };
        let parent = EventId::from_key(&DedupeKey::Tool {
            session_id: "sess-1".into(),
            tool_use_id: "toolu_1".into(),
            phase: crate::ids::Phase::Call,
        });
        let digest = "a".repeat(64);
        let mut e = Event {
            id: key.event_id(),
            dedupe_key: key.as_key_string(),
            session_id: "sess-1".into(),
            parent_id: Some(parent),
            agent_id: Some("a1".into()),
            seq: 1,
            timestamp: 1_767_225_600_000,
            kind: EventKind::ToolResult,
            tool_name: Some("Bash".into()),
            tool_use_id: Some("toolu_1".into()),
            prompt_id: Some("p1".into()),
            text: Some("t".into()),
            input: Some(json!({"command": "psql -c 'SELECT 1 FROM t'"})),
            output: Some(Output {
                preview: "(1 row)".into(),
                blob: Some(digest.clone()),
                total_bytes: 7,
                truncated: false,
            }),
            exit_code: Some(0),
            exit_code_origin: Some(ExitCodeOrigin::Reported),
            is_error: false,
            duration_ms: Some(5),
            model: Some("m".into()),
            file: Some(FileChange {
                path: "/tmp/demo/a.rs".into(),
                op: FileOp::Edit,
                hunks: Vec::new(),
            }),
            sources: vec![Source::Transcript],
            raw: Some(RawRef {
                blob: digest,
                origin: "x.jsonl".into(),
                line: Some(1),
            }),
            risks: Vec::new(),
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            surface: None,
            context: None,
        };
        enrich(&mut e);
        e
    }

    #[test]
    fn schema_properties_cover_every_serialized_field() {
        let mut e = full_event();
        e.risks.push(crate::model::RiskTag {
            rule_id: "r".into(),
            severity: crate::model::Severity::Low,
            title: "t".into(),
            explanation: "x".into(),
            owasp_id: None,
            heuristic: false,
            controls: Vec::new(),
            confidence: None,
        });
        let fields: BTreeSet<String> = serde_json::to_value(&e)
            .expect("serializes")
            .as_object()
            .expect("object")
            .keys()
            .cloned()
            .collect();
        let props: BTreeSet<String> = schema()["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .cloned()
            .collect();
        assert_eq!(fields, props, "schema properties and Event fields differ");
        for r in schema()["required"].as_array().expect("required") {
            assert!(fields.contains(r.as_str().unwrap_or_default()));
        }
    }

    #[test]
    fn schema_enums_match_the_model() {
        let kinds: BTreeSet<String> = [
            EventKind::UserPrompt,
            EventKind::AssistantMessage,
            EventKind::Thinking,
            EventKind::ToolCall,
            EventKind::ToolResult,
            EventKind::FileEdit,
            EventKind::FileRead,
            EventKind::ShellCommand,
            EventKind::McpCall,
            EventKind::WebFetch,
            EventKind::Subagent,
            EventKind::Error,
            EventKind::System,
        ]
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect();
        assert_eq!(enum_of(&["properties", "kind", "enum"]), kinds);
        let surfaces: BTreeSet<String> =
            Surface::ALL.iter().map(|s| s.as_str().to_owned()).collect();
        assert_eq!(enum_of(&["properties", "surface", "enum"]), surfaces);
        let sources: BTreeSet<String> =
            [Source::Transcript, Source::Hook, Source::Otlp, Source::Demo]
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect();
        assert_eq!(
            enum_of(&["properties", "sources", "items", "enum"]),
            sources
        );
    }

    #[test]
    fn enriched_events_validate() {
        let e = full_event();
        assert_eq!(validate(&e), Ok(()));
        assert!(e.parent_span_id.is_some());
        assert_eq!(
            e.context.as_ref().map(|c| c["sql"]["rows"].clone()),
            Some(json!(1))
        );
    }

    #[test]
    fn invalid_events_are_rejected_with_a_reason() {
        type Mutate = Box<dyn Fn(&mut Event)>;
        let cases: Vec<(&str, Mutate)> = vec![
            ("id", Box::new(|e| e.id = EventId("xyz".into()))),
            ("session_id", Box::new(|e| e.session_id = String::new())),
            ("control", Box::new(|e| e.session_id = "a\nb".into())),
            ("timestamp", Box::new(|e| e.timestamp = -1)),
            ("timestamp", Box::new(|e| e.timestamp = i64::MAX)),
            (
                "tool_name",
                Box::new(|e| e.tool_name = Some("x".repeat(600))),
            ),
            ("sources", Box::new(|e| e.sources.clear())),
            ("trace_id", Box::new(|e| e.trace_id = Some("0".repeat(32)))),
            ("span_id", Box::new(|e| e.span_id = None)),
            ("surface", Box::new(|e| e.surface = None)),
            ("context", Box::new(|e| e.context = Some(json!([1])))),
            (
                "raw.blob",
                Box::new(|e| {
                    if let Some(r) = e.raw.as_mut() {
                        r.blob = "nope".into();
                    }
                }),
            ),
        ];
        for (what, f) in cases {
            let mut e = full_event();
            f(&mut e);
            let err = validate(&e).expect_err(what);
            assert!(
                err.contains(what.split('.').next().unwrap_or(what)) || what == "control",
                "{what}: {err}"
            );
        }
    }
}
