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
