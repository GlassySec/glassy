//! SIEM export (Phase C, C7): the canonical security event every encoder
//! reads, and the encoders themselves (pure functions, so every format is
//! tested without a network).
//!
//! What leaves is already redacted: action summaries are the store's
//! redacted previews, and no event carries tool output, prompts, raw
//! records or secret fingerprints.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Event types a sink can subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// Every tool call (opt-in: volume).
    Action,
    /// A rule matched.
    Finding,
    /// A hook decision above `observe` (blocked and asked included).
    Decision,
    /// An approval step.
    Approval,
    /// Something that matters for enforcement's integrity.
    Integrity,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::Action => "action",
            EventType::Finding => "finding",
            EventType::Decision => "decision",
            EventType::Approval => "approval",
            EventType::Integrity => "integrity",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRef {
    /// Event kind (`shell_command`, `file_read`, …).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Redacted, truncated.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRef {
    pub id: String,
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_ms: Option<i64>,
    #[serde(default)]
    pub suspicious: bool,
}

/// The canonical security event (`schemas/security-event.v1.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Stable across retries and re-sends: the idempotency key.
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// Milliseconds since the epoch (UTC).
    pub time: i64,
    /// `info`, `low`, `medium`, `high`, `critical`.
    pub severity: String,
    pub agent: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleRef>,
    /// `observe` … `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    /// False: detected, not prevented (or paused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionRef>,
    /// One sentence, from glassbox's own facts.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalRef>,
    /// For integrity events: what happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_kind: Option<String>,
    /// Where to see it (a local link only works on the same machine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub product_version: String,
}

/// Severity names in order.
pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub fn severity_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(0)
}

fn severity_id(s: &str) -> u8 {
    severity_rank(s) as u8 + 1
}

/// A field capped at 32 KB, as every destination accepts.
pub fn cap(s: &str) -> String {
    const MAX: usize = 32 * 1024;
    if s.len() <= MAX {
        return s.to_owned();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated]", &s[..end])
}

// ---- canonical JSON ---------------------------------------------------------------

/// The webhook body: `{type, timestamp, data}` (Standard Webhooks shape).
pub fn webhook_body(e: &SecurityEvent) -> String {
    json!({
        "type": format!("glassbox.{}", e.kind),
        "timestamp": crate::time::format_rfc3339_utc(e.time),
        "data": e,
    })
    .to_string()
}

// ---- OCSF -------------------------------------------------------------------------

/// OCSF versions glassbox emits (D13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OcsfVersion {
    #[default]
    #[serde(rename = "1.10")]
    V1_10,
    #[serde(rename = "1.8")]
    V1_8,
}

impl OcsfVersion {
    fn as_str(self) -> &'static str {
        match self {
            OcsfVersion::V1_10 => "1.10.0",
            OcsfVersion::V1_8 => "1.8.0",
        }
    }
}

/// OCSF disposition ids used here.
mod disposition {
    pub const ALLOWED: u8 = 1;
    pub const BLOCKED: u8 = 2;
    pub const APPROVED: u8 = 8;
    pub const DELAYED: u8 = 14;
    pub const DETECTED: u8 = 15;
    pub const LOGGED: u8 = 17;
    pub const REJECTED: u8 = 25;
}

/// The OCSF activity class for an action kind: Process Activity (1007),
/// File System Activity (1001), HTTP Activity (4002) or API Activity (6003).
fn action_class(kind: &str) -> (u32, u32, &'static str) {
    match kind {
        "shell_command" => (1007, 1, "Process Activity"),
        "file_read" | "file_edit" => (1001, 1, "File System Activity"),
        "web_fetch" => (4002, 4, "HTTP Activity"),
        _ => (6003, 6, "API Activity"),
    }
}

/// One OCSF event for a canonical event. Decisions and actions are the
/// action's own activity event with the `security_control` profile;
/// findings and integrity events are Detection Findings (2004).
pub fn ocsf(e: &SecurityEvent, v: OcsfVersion) -> Value {
    let metadata = json!({
        "version": v.as_str(),
        "uid": e.id,
        "product": { "name": "glassbox", "vendor_name": "glassbox", "version": e.product_version },
        "profiles": ["security_control", "ai_operation"],
        "log_name": e.kind,
    });
    let unmapped = json!({ "glassbox": e });
    let sev = severity_id(&e.severity);
    let message = if e.why.is_empty() {
        e.rules.first().map(|r| r.title.clone()).unwrap_or_default()
    } else {
        e.why.clone()
    };
    match e.kind.as_str() {
        "finding" | "integrity" => {
            let title = e
                .rules
                .first()
                .map(|r| {
                    if r.title.is_empty() {
                        r.id.clone()
                    } else {
                        r.title.clone()
                    }
                })
                .or_else(|| e.integrity_kind.clone())
                .unwrap_or_else(|| "glassbox finding".into());
            json!({
                "class_uid": 2004, "class_name": "Detection Finding",
                "category_uid": 2, "category_name": "Findings",
                "activity_id": 1, "activity_name": "Create",
                "type_uid": 200401,
                "time": e.time,
                "severity_id": sev, "severity": e.severity,
                "status_id": 1, "status": "New",
                "message": cap(&message),
                "finding_info": {
                    "uid": e.id,
                    "title": title,
                    "desc": cap(&e.why),
                    "types": [e.kind],
                    "analytic": e.rules.first().map(|r| json!({"uid": r.id, "name": r.title, "type_id": 1, "type": "Rule"})),
                },
                "metadata": metadata,
                "unmapped": unmapped,
            })
        }
        _ => {
            let action_kind = e.action.as_ref().map(|a| a.kind.as_str()).unwrap_or("");
            let (class_uid, category_uid, class_name) = action_class(action_kind);
            let (action_id, disposition_id) =
                match (e.kind.as_str(), e.decision.as_deref(), e.enforced) {
                    ("approval", _, _) => {
                        match e.approval.as_ref().and_then(|a| a.verdict.as_deref()) {
                            Some("approved") => (1, disposition::APPROVED),
                            Some("denied") => (2, disposition::REJECTED),
                            _ => (3, disposition::DELAYED),
                        }
                    }
                    ("decision", Some("block"), Some(true)) => (2, disposition::BLOCKED),
                    ("decision", Some("ask"), Some(true)) => (3, disposition::DELAYED),
                    ("decision", _, Some(false)) => (1, disposition::DETECTED),
                    ("decision", _, _) => (1, disposition::ALLOWED),
                    _ => (1, disposition::LOGGED),
                };
            let activity_id = 99;
            json!({
                "class_uid": class_uid, "class_name": class_name,
                "category_uid": category_uid,
                "activity_id": activity_id, "activity_name": "Other",
                "type_uid": class_uid * 100 + activity_id,
                "time": e.time,
                "severity_id": sev, "severity": e.severity,
                "action_id": action_id,
                "disposition_id": disposition_id,
                "message": cap(&message),
                "actor": { "app_name": e.agent, "session": { "uid": e.session_id } },
                "metadata": metadata,
                "unmapped": unmapped,
            })
        }
    }
}

// ---- OTLP logs ----------------------------------------------------------------------

fn kv(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

/// OTLP/HTTP JSON logs: one record per event, the event name in
/// `eventName`, correlated through trace and span ids, `security_rule.*`
/// for the rule.
pub fn otlp_logs(events: &[SecurityEvent]) -> String {
    let records: Vec<Value> = events
        .iter()
        .map(|e| {
            let mut attrs = vec![
                kv("glassbox.event.id", &e.id),
                kv("glassbox.event.type", &e.kind),
                kv("glassbox.session.id", &e.session_id),
                kv("gen_ai.agent.name", &e.agent),
            ];
            if let Some(r) = e.rules.first() {
                attrs.push(kv("security_rule.uuid", &r.id));
                if !r.title.is_empty() {
                    attrs.push(kv("security_rule.name", &r.title));
                }
            }
            if let Some(d) = &e.decision {
                attrs.push(kv("glassbox.decision", d));
            }
            if let Some(en) = e.enforced {
                attrs.push(kv("glassbox.enforced", if en { "true" } else { "false" }));
            }
            if let Some(a) = &e.approval {
                attrs.push(kv("glassbox.approval.step", &a.step));
            }
            let sev_number = match severity_rank(&e.severity) {
                4 => 21,
                3 => 17,
                2 => 13,
                _ => 9,
            };
            let mut rec = json!({
                "timeUnixNano": (e.time.max(0) as u128 * 1_000_000).to_string(),
                "observedTimeUnixNano": (e.time.max(0) as u128 * 1_000_000).to_string(),
                "eventName": format!("glassbox.{}", e.kind),
                "severityNumber": sev_number,
                "severityText": e.severity,
                "body": { "stringValue": cap(if e.why.is_empty() { &e.kind } else { &e.why }) },
                "attributes": attrs,
            });
            if let (Some(t), Some(s)) = (&e.trace_id, &e.span_id) {
                rec["traceId"] = json!(t);
                rec["spanId"] = json!(s);
            }
            rec
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [kv("service.name", "glassbox")] },
            "scopeLogs": [{ "scope": { "name": "glassbox.security" }, "logRecords": records }],
        }]
    })
    .to_string()
}

// ---- Standard Webhooks ------------------------------------------------------------

/// Base64 (standard alphabet, padded).
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The `webhook-signature` header: `v1,<base64 HMAC-SHA256(secret, "id.ts.body")>`.
/// A `whsec_`-prefixed secret is base64-decoded first, as the spec says.
pub fn standard_webhook_signature(
    secret: &str,
    id: &str,
    timestamp_secs: i64,
    body: &str,
) -> String {
    let key = secret
        .strip_prefix("whsec_")
        .and_then(crate::injection::base64_decode)
        .unwrap_or_else(|| secret.as_bytes().to_vec());
    let mac = crate::ids::hmac_sha256(&key, format!("{id}.{timestamp_secs}.{body}").as_bytes());
    format!("v1,{}", base64(&mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: &str) -> SecurityEvent {
        SecurityEvent {
            id: "sev_1".into(),
            kind: kind.into(),
            time: 1_790_000_000_000,
            severity: "high".into(),
            agent: "claude-code".into(),
            session_id: "s".into(),
            rules: vec![RuleRef {
                id: "secret-read.ssh".into(),
                title: "SSH key read".into(),
                controls: vec![],
            }],
            decision: Some("block".into()),
            phase: Some("pre".into()),
            enforced: Some(true),
            action: Some(ActionRef {
                kind: "shell_command".into(),
                tool: Some("Bash".into()),
                summary: "cat ~/.ssh/id_rsa".into(),
                event_id: None,
            }),
            why: "SSH key read: reading a private key.".into(),
            product_version: "0.2.0".into(),
            ..SecurityEvent::default()
        }
    }

    #[test]
    fn ocsf_maps_classes_and_dispositions() {
        let d = ocsf(&sample("decision"), OcsfVersion::V1_10);
        assert_eq!(d["class_uid"], 1007);
        assert_eq!(d["disposition_id"], 2);
        assert_eq!(d["action_id"], 2);
        assert_eq!(d["type_uid"], 100799);
        assert_eq!(d["metadata"]["version"], "1.10.0");
        assert_eq!(d["metadata"]["uid"], "sev_1");
        let mut asked = sample("decision");
        asked.decision = Some("ask".into());
        assert_eq!(ocsf(&asked, OcsfVersion::V1_8)["disposition_id"], 14);
        let f = ocsf(&sample("finding"), OcsfVersion::V1_8);
        assert_eq!(f["class_uid"], 2004);
        assert_eq!(f["type_uid"], 200401);
        assert_eq!(f["metadata"]["version"], "1.8.0");
        assert_eq!(f["finding_info"]["analytic"]["uid"], "secret-read.ssh");
        assert_eq!(f["severity_id"], 4);
    }

    #[test]
    fn otlp_and_webhook_shapes() -> Result<(), serde_json::Error> {
        let v: Value = serde_json::from_str(&otlp_logs(&[sample("decision")]))?;
        let rec = &v["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(rec["eventName"], "glassbox.decision");
        assert!(
            rec["attributes"]
                .as_array()
                .is_some_and(|a| a.iter().any(|kv| kv["key"] == "security_rule.uuid"))
        );
        let w: Value = serde_json::from_str(&webhook_body(&sample("finding")))?;
        assert_eq!(w["type"], "glassbox.finding");
        assert_eq!(w["data"]["id"], "sev_1");
        Ok(())
    }

    #[test]
    fn base64_and_standard_webhook_signature() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // The Standard Webhooks spec's example.
        assert_eq!(
            standard_webhook_signature(
                "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
                "msg_p5jXN8AQM9LWM0D4loKWxJek",
                1_614_265_330,
                "{\"test\": 2432232314}",
            ),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
        assert_eq!(cap("abc"), "abc");
    }
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    /// The published schema and the struct agree: every field the struct
    /// can emit is declared, and every required field is always emitted.
    #[test]
    fn the_schema_matches_the_struct() -> Result<(), serde_json::Error> {
        let schema: Value =
            serde_json::from_str(include_str!("../schemas/security-event.v1.json"))?;
        let props = schema["properties"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        let full = SecurityEvent {
            id: "x".into(),
            kind: "decision".into(),
            severity: "info".into(),
            project: Some("p".into()),
            trace_id: Some("t".into()),
            span_id: Some("s".into()),
            rules: vec![RuleRef {
                id: "r".into(),
                title: "t".into(),
                controls: vec!["c".into()],
            }],
            decision: Some("block".into()),
            phase: Some("pre".into()),
            enforced: Some(true),
            action: Some(ActionRef {
                kind: "k".into(),
                tool: Some("t".into()),
                summary: "s".into(),
                event_id: Some("e".into()),
            }),
            why: "w".into(),
            approval: Some(ApprovalRef {
                id: "a".into(),
                step: "used".into(),
                ..ApprovalRef::default()
            }),
            integrity_kind: Some("i".into()),
            link: Some("l".into()),
            ..SecurityEvent::default()
        };
        for key in serde_json::to_value(&full)?
            .as_object()
            .cloned()
            .unwrap_or_default()
            .keys()
        {
            assert!(props.contains_key(key), "{key} isn't in the schema");
        }
        let minimal = serde_json::to_value(SecurityEvent::default())?;
        for req in schema["required"].as_array().cloned().unwrap_or_default() {
            assert!(
                minimal.get(req.as_str().unwrap_or("")).is_some(),
                "{req} not always emitted"
            );
        }
        Ok(())
    }
}

// ---- C7b destinations ----------------------------------------------------------------

/// Splunk sourcetype per event type (CIM-style data in the `event`).
fn splunk_sourcetype(e: &SecurityEvent) -> &'static str {
    match e.kind.as_str() {
        "action" => "glassbox:agent:action",
        "finding" => "glassbox:agent:finding",
        _ => "glassbox:agent:audit",
    }
}

/// What a decision did, in words SIEM field conventions use.
fn outcome_word(e: &SecurityEvent) -> &'static str {
    match (e.decision.as_deref(), e.enforced) {
        (Some("block"), Some(true)) => "blocked",
        (Some("ask"), Some(true)) => "delayed",
        (Some(_), Some(false)) => "detected",
        _ => match e.approval.as_ref().and_then(|a| a.verdict.as_deref()) {
            Some("approved") => "allowed",
            Some("denied") => "blocked",
            _ => "allowed",
        },
    }
}

/// Splunk HEC: one JSON object per event, concatenated (HEC's batch form).
pub fn splunk_hec(events: &[SecurityEvent], index: Option<&str>) -> String {
    let mut out = String::new();
    for e in events {
        let mut ev = serde_json::to_value(e).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut ev {
            m.insert("vendor_product".into(), json!("glassbox"));
            m.insert("action".into(), json!(outcome_word(e)));
            if let Some(r) = e.rules.first() {
                m.insert("signature_id".into(), json!(r.id));
                m.insert(
                    "signature".into(),
                    json!(if r.title.is_empty() { &r.id } else { &r.title }),
                );
            }
        }
        let mut obj = json!({
            "time": e.time as f64 / 1000.0,
            "source": "glassbox",
            "sourcetype": splunk_sourcetype(e),
            "event": ev,
        });
        if let Some(i) = index {
            obj["index"] = json!(i);
        }
        out.push_str(&obj.to_string());
        out.push('\n');
    }
    out
}

/// The Elastic data stream for an event: `logs-glassbox.<dataset>-<namespace>`.
pub fn elastic_index(e: &SecurityEvent, namespace: &str) -> String {
    let dataset = match e.kind.as_str() {
        "action" => "action",
        "finding" => "finding",
        _ => "audit",
    };
    format!("logs-glassbox.{dataset}-{namespace}")
}

/// An ECS document for an event.
pub fn ecs(e: &SecurityEvent) -> Value {
    let mut doc = json!({
        "@timestamp": crate::time::format_rfc3339_utc(e.time),
        "event": {
            "id": e.id,
            "kind": if e.kind == "finding" || e.kind == "integrity" { "alert" } else { "event" },
            "category": ["process"],
            "type": ["info"],
            "action": e.kind,
            "outcome": match outcome_word(e) { "blocked" | "delayed" => "failure", _ => "success" },
            "severity": severity_rank(&e.severity) * 25,
            "dataset": format!("glassbox.{}", if e.kind == "action" || e.kind == "finding" { e.kind.as_str() } else { "audit" }),
            "module": "glassbox",
            "reason": e.why,
        },
        "message": if e.why.is_empty() { e.kind.clone() } else { e.why.clone() },
        "glassbox": e,
    });
    if let Some(r) = e.rules.first() {
        doc["rule"] = json!({ "id": r.id, "name": if r.title.is_empty() { &r.id } else { &r.title }, "ruleset": "glassbox" });
    }
    if let (Some(t), Some(s)) = (&e.trace_id, &e.span_id) {
        doc["trace"] = json!({ "id": t });
        doc["span"] = json!({ "id": s });
    }
    if let Some(a) = &e.action {
        let (category, field) = match a.kind.as_str() {
            "shell_command" => ("process", Some(("process", "command_line"))),
            "file_read" | "file_edit" => ("file", Some(("file", "path"))),
            "web_fetch" => ("web", Some(("url", "full"))),
            _ => ("process", None),
        };
        doc["event"]["category"] = json!([category]);
        if let Some((obj, key)) = field
            && !a.summary.is_empty()
        {
            doc[obj] = json!({ key: cap(&a.summary) });
        }
    }
    doc
}

/// An Elastic `_bulk` body: `create` with the event id as `_id`, so a
/// re-sent event is a conflict (already there), never a duplicate.
pub fn elastic_bulk(events: &[SecurityEvent], namespace: &str) -> String {
    let mut out = String::new();
    for e in events {
        out.push_str(
            &json!({ "create": { "_index": elastic_index(e, namespace), "_id": e.id } })
                .to_string(),
        );
        out.push('\n');
        out.push_str(&ecs(e).to_string());
        out.push('\n');
    }
    out
}

/// Datadog logs older than this are rejected by the intake.
pub const DATADOG_MAX_AGE_MS: i64 = 18 * 3_600_000;

/// Datadog logs intake v2: a JSON array. Events older than 18 hours are
/// sent with `now` as their time and the real time in
/// `glassbox.original_time`.
pub fn datadog(events: &[SecurityEvent], service: &str, now: i64) -> String {
    let logs: Vec<Value> = events
        .iter()
        .map(|e| {
            let stale = now.saturating_sub(e.time) > DATADOG_MAX_AGE_MS;
            let status = match e.severity.as_str() {
                "critical" => "critical",
                "high" => "error",
                "medium" => "warning",
                "low" => "notice",
                _ => "info",
            };
            let mut tags = vec![
                format!("type:{}", e.kind),
                format!("severity:{}", e.severity),
            ];
            if !e.agent.is_empty() {
                tags.push(format!("agent:{}", e.agent));
            }
            if let Some(d) = &e.decision {
                tags.push(format!("decision:{d}"));
            }
            json!({
                "ddsource": "glassbox",
                "service": service,
                "ddtags": tags.join(","),
                "status": status,
                "message": if e.why.is_empty() { e.kind.clone() } else { cap(&e.why) },
                "timestamp": if stale { now } else { e.time },
                "glassbox": e,
                "original_time": stale.then_some(e.time),
            })
        })
        .collect();
    Value::Array(logs).to_string()
}

/// A record for Microsoft Sentinel (Logs Ingestion API), in ASIM terms:
/// Agent Event for actions, Alert Event for findings, Audit Event for
/// decisions, approvals and integrity events. The DCR maps it to its table.
pub fn asim(e: &SecurityEvent) -> Value {
    let schema = match e.kind.as_str() {
        "action" => "AgentEvent",
        "finding" => "AlertEvent",
        _ => "AuditEvent",
    };
    let result = match outcome_word(e) {
        "blocked" | "delayed" => "Failure",
        _ => "Success",
    };
    json!({
        "TimeGenerated": crate::time::format_rfc3339_utc(e.time),
        "EventSchema": schema,
        "EventSchemaVersion": "0.1",
        "EventType": e.kind,
        "EventResult": result,
        "EventSeverity": match e.severity.as_str() {
            "critical" | "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            _ => "Informational",
        },
        "EventOriginalUid": e.id,
        "EventProduct": "glassbox",
        "EventVendor": "glassbox",
        "EventMessage": cap(&e.why),
        "RuleName": e.rules.first().map(|r| r.id.clone()),
        "ActingAppName": e.agent,
        "AdditionalFields": e,
    })
}

// ---- syslog and CEF --------------------------------------------------------------

/// CEF header field escaping: backslash and pipe.
fn cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

/// CEF extension value escaping: backslash, equals sign, line breaks.
fn cef_value(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// `CEF:0|glassbox|glassbox|<version>|<signature id>|<name>|<severity>|<extension>`.
pub fn cef(e: &SecurityEvent) -> String {
    let sig = e
        .rules
        .first()
        .map(|r| r.id.clone())
        .or_else(|| e.integrity_kind.clone())
        .unwrap_or_else(|| e.kind.clone());
    let name = e
        .rules
        .first()
        .map(|r| {
            if r.title.is_empty() {
                r.id.clone()
            } else {
                r.title.clone()
            }
        })
        .unwrap_or_else(|| format!("glassbox {}", e.kind));
    let severity = match e.severity.as_str() {
        "critical" => 10,
        "high" => 8,
        "medium" => 5,
        "low" => 3,
        _ => 1,
    };
    let mut ext = vec![
        format!("rt={}", e.time),
        format!("externalId={}", cef_value(&e.id)),
        format!("cat={}", cef_value(&e.kind)),
        format!("act={}", outcome_word(e)),
        format!("suser={}", cef_value(&e.agent)),
        format!("cs2Label=session cs2={}", cef_value(&e.session_id)),
    ];
    if let Some(a) = &e.action
        && !a.summary.is_empty()
    {
        ext.push(format!(
            "cs1Label=command cs1={}",
            cef_value(&cap(&a.summary))
        ));
    }
    if !e.why.is_empty() {
        ext.push(format!("msg={}", cef_value(&cap(&e.why))));
    }
    format!(
        "CEF:0|glassbox|glassbox|{}|{}|{}|{severity}|{}",
        cef_header(&e.product_version),
        cef_header(&sig),
        cef_header(&name),
        ext.join(" ")
    )
}

/// SD-PARAM-VALUE escaping (RFC 5424): `"`, `\` and `]`.
fn sd_value(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
}

/// An RFC 5424 message (without transport framing): the registered
/// `origin` and `meta` elements, and the canonical JSON (or CEF) as MSG.
pub fn syslog_5424(
    e: &SecurityEvent,
    facility: u8,
    hostname: &str,
    sequence: u64,
    as_cef: bool,
) -> String {
    let severity: u8 = match e.severity.as_str() {
        "critical" => 2,
        "high" => 3,
        "medium" => 4,
        "low" => 5,
        _ => 6,
    };
    let pri = u16::from(facility.min(23)) * 8 + u16::from(severity);
    let host: String = hostname
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect();
    let msg = if as_cef {
        cef(e)
    } else {
        serde_json::to_string(e).unwrap_or_default()
    };
    format!(
        "<{pri}>1 {} {} glassbox - {} [origin software=\"glassbox\" swVersion=\"{}\"][meta sequenceId=\"{}\"] {msg}",
        crate::time::format_rfc3339_utc(e.time),
        if host.is_empty() { "-".into() } else { host },
        if as_cef { "cef" } else { &e.kind },
        sd_value(&e.product_version),
        sequence % 2_147_483_647 + 1,
    )
}

/// Octet-counting framing (RFC 6587/5425): `<length> <message>`.
pub fn octet_frame(msg: &str) -> String {
    format!("{} {msg}", msg.len())
}

#[cfg(test)]
mod destination_tests {
    use super::*;

    fn ev(kind: &str) -> SecurityEvent {
        SecurityEvent {
            id: "gbf_1".into(),
            kind: kind.into(),
            time: 1_790_000_000_000,
            severity: "high".into(),
            agent: "codex".into(),
            session_id: "s".into(),
            rules: vec![RuleRef {
                id: "rce.pipe-to-shell".into(),
                title: "Remote script | piped".into(),
                controls: vec![],
            }],
            decision: Some("block".into()),
            enforced: Some(true),
            action: Some(ActionRef {
                kind: "shell_command".into(),
                tool: Some("Bash".into()),
                summary: "curl a=b | sh\nx".into(),
                event_id: None,
            }),
            why: "Runs = a script\\".into(),
            product_version: "0.2.0".into(),
            ..SecurityEvent::default()
        }
    }

    #[test]
    fn splunk_elastic_datadog_and_sentinel_shapes() -> Result<(), serde_json::Error> {
        let hec: Value = serde_json::from_str(
            splunk_hec(&[ev("decision")], Some("sec"))
                .lines()
                .next()
                .unwrap_or(""),
        )?;
        assert_eq!(hec["sourcetype"], "glassbox:agent:audit");
        assert_eq!(hec["index"], "sec");
        assert_eq!(hec["event"]["action"], "blocked");
        assert_eq!(hec["time"], 1_790_000_000.0);

        let bulk = elastic_bulk(&[ev("finding")], "default");
        let mut lines = bulk.lines();
        let head: Value = serde_json::from_str(lines.next().unwrap_or(""))?;
        assert_eq!(head["create"]["_index"], "logs-glassbox.finding-default");
        assert_eq!(head["create"]["_id"], "gbf_1");
        let doc: Value = serde_json::from_str(lines.next().unwrap_or(""))?;
        assert_eq!(doc["event"]["kind"], "alert");
        assert_eq!(doc["rule"]["id"], "rce.pipe-to-shell");
        assert_eq!(doc["process"]["command_line"], "curl a=b | sh\nx");

        let now = 1_790_000_000_000 + 19 * 3_600_000;
        let dd: Value = serde_json::from_str(&datadog(&[ev("decision")], "glassbox", now))?;
        assert_eq!(
            dd[0]["timestamp"], now,
            "older than 18 h: sent with the arrival time"
        );
        assert_eq!(dd[0]["original_time"], 1_790_000_000_000_i64);
        assert_eq!(dd[0]["status"], "error");

        let a = asim(&ev("decision"));
        assert_eq!(a["EventSchema"], "AuditEvent");
        assert_eq!(a["EventResult"], "Failure");
        assert_eq!(a["EventOriginalUid"], "gbf_1");
        Ok(())
    }

    #[test]
    fn cef_and_syslog_escape_what_they_must() {
        let c = cef(&ev("decision"));
        assert!(
            c.starts_with(
                "CEF:0|glassbox|glassbox|0.2.0|rce.pipe-to-shell|Remote script \\| piped|8|"
            ),
            "{c}"
        );
        assert!(c.contains("cs1=curl a\\=b | sh\\nx"), "{c}");
        assert!(c.contains("msg=Runs \\= a script\\\\"), "{c}");
        assert!(!c.contains('\n'));
        let s = syslog_5424(&ev("decision"), 16, "host one", 0, true);
        assert!(s.starts_with("<131>1 2026-"), "{s}");
        assert!(s.contains(" hostone glassbox - cef [origin software=\"glassbox\" swVersion=\"0.2.0\"][meta sequenceId=\"1\"] CEF:0|"), "{s}");
        assert_eq!(octet_frame("abc"), "3 abc");
    }
}
