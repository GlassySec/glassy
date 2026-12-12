//! SIEM export from the store (Phase C, C7): new rows of each table, as
//! canonical security events. A sink's dispatcher keeps one cursor (the
//! table's rowid) per event type and advances it only after the
//! destination accepted the batch. Nothing here is on the hook path.

use helmlock_core::siem::{ActionRef, ApprovalRef, EventType, RuleRef, SecurityEvent};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::Error;

fn severity_name(rank: i64) -> String {
    match rank {
        5 => "critical",
        4 => "high",
        3 => "medium",
        2 => "low",
        _ => "info",
    }
    .to_owned()
}

fn decision_severity(decision: &str) -> &'static str {
    match decision {
        "block" => "high",
        "ask" => "medium",
        "warn" | "guide" => "low",
        _ => "info",
    }
}

fn integrity_severity(kind: &str) -> &'static str {
    match kind {
        "pause" | "resume" | "hook_installed" | "hook_uninstalled" | "hook_restored" => "info",
        "policy_fallback" => "medium",
        _ => "high",
    }
}

fn summary_of(input: Option<&str>, file: Option<&str>) -> String {
    let text = file.or(input).unwrap_or("");
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s: String = one.chars().take(300).collect();
    if s.len() < one.len() {
        s.push('…');
    }
    s
}

fn base(id: String, kind: EventType, time: i64) -> SecurityEvent {
    SecurityEvent {
        id,
        kind: kind.as_str().to_owned(),
        time,
        product_version: helmlock_core::product::VERSION.to_owned(),
        ..SecurityEvent::default()
    }
}

/// Up to `limit` events of `ty` after `after` (a rowid), oldest first,
/// with their rowids.
pub fn fetch(
    conn: &Connection,
    ty: EventType,
    after: i64,
    limit: usize,
) -> Result<Vec<(i64, SecurityEvent)>, Error> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    match ty {
        EventType::Finding => {
            let mut s = conn.prepare(
                "SELECT t.rowid, t.event_id, t.rule_id, t.severity, t.title, t.explanation, t.controls,
                        e.ts, e.session_id, e.kind, e.tool_name, e.input_preview, e.file_path,
                        e.trace_id, e.span_id, s.agent, s.project_path
                 FROM risk_tags t JOIN events e ON e.id = t.event_id JOIN sessions s ON s.id = e.session_id
                 WHERE t.rowid > ?1 ORDER BY t.rowid LIMIT ?2",
            )?;
            let rows = s.query_map(params![after, limit], |r| {
                let rowid: i64 = r.get(0)?;
                let event_id: String = r.get(1)?;
                let rule_id: String = r.get(2)?;
                let controls: String = r.get(6)?;
                let input: Option<String> = r.get(11)?;
                let file: Option<String> = r.get(12)?;
                let mut e = base(
                    format!(
                        "gbf_{}",
                        &helmlock_core::ids::sha256_hex(
                            format!("{event_id}\0{rule_id}").as_bytes()
                        )[..32]
                    ),
                    EventType::Finding,
                    r.get(7)?,
                );
                e.severity = severity_name(r.get(3)?);
                e.rules = vec![RuleRef {
                    id: rule_id,
                    title: r.get(4)?,
                    controls: serde_json::from_str(&controls).unwrap_or_default(),
                }];
                e.why = r.get(5)?;
                e.session_id = r.get(8)?;
                e.action = Some(ActionRef {
                    kind: r.get(9)?,
                    tool: r.get(10)?,
                    summary: summary_of(input.as_deref(), file.as_deref()),
                    event_id: Some(event_id),
                });
                e.trace_id = r.get(13)?;
                e.span_id = r.get(14)?;
                e.agent = r.get(15)?;
                e.project = r.get(16)?;
                Ok((rowid, e))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        EventType::Decision => {
            let mut s = conn.prepare(
                "SELECT d.rowid, d.id, d.event_id, d.session_id, d.agent, d.ts, d.phase, d.decision,
                        d.enforced, d.kind, d.tool_name, d.summary, d.rules, d.message,
                        e.trace_id, e.span_id
                 FROM decisions d LEFT JOIN events e ON e.id = d.event_id
                 WHERE d.rowid > ?1 ORDER BY d.rowid LIMIT ?2",
            )?;
            let rows = s.query_map(params![after, limit], |r| {
                let rowid: i64 = r.get(0)?;
                let decision: String = r.get(7)?;
                let rules: String = r.get(12)?;
                let mut e = base(r.get(1)?, EventType::Decision, r.get(5)?);
                e.severity = decision_severity(&decision).to_owned();
                e.session_id = r.get(3)?;
                e.agent = r.get(4)?;
                e.phase = Some(r.get(6)?);
                e.decision = Some(decision);
                e.enforced = Some(r.get(8)?);
                e.action = Some(ActionRef {
                    kind: r.get(9)?,
                    tool: r.get(10)?,
                    summary: r.get(11)?,
                    event_id: r.get(2)?,
                });
                e.rules = serde_json::from_str::<Vec<Value>>(&rules)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.get("id").and_then(Value::as_str))
                    .map(|id| RuleRef {
                        id: id.to_owned(),
                        ..RuleRef::default()
                    })
                    .collect();
                e.why = r.get::<_, Option<String>>(13)?.unwrap_or_default();
                e.trace_id = r.get(14)?;
                e.span_id = r.get(15)?;
                Ok((rowid, e))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        EventType::Approval => {
            let mut s = conn.prepare(
                "SELECT rowid, id, approval_id, ts, step, agent, session_id, summary, why, verdict,
                        scope, channel, answer_ms, suspicious
                 FROM approvals WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
            )?;
            let rows = s.query_map(params![after, limit], |r| {
                let rowid: i64 = r.get(0)?;
                let suspicious: bool = r.get(13)?;
                let mut e = base(r.get(1)?, EventType::Approval, r.get(3)?);
                e.severity = if suspicious { "medium" } else { "info" }.to_owned();
                e.agent = r.get(5)?;
                e.session_id = r.get(6)?;
                e.action = Some(ActionRef {
                    kind: String::new(),
                    tool: None,
                    summary: r.get(7)?,
                    event_id: None,
                });
                e.why = r.get::<_, Option<String>>(8)?.unwrap_or_default();
                e.approval = Some(ApprovalRef {
                    id: r.get(2)?,
                    step: r.get(4)?,
                    verdict: r.get(9)?,
                    scope: r.get(10)?,
                    channel: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
                    answer_ms: r.get(12)?,
                    suspicious,
                });
                Ok((rowid, e))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        EventType::Integrity => {
            let mut s = conn.prepare(
                "SELECT rowid, id, ts, kind, agent, session_id, detail
                 FROM integrity_events WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
            )?;
            let rows = s.query_map(params![after, limit], |r| {
                let rowid: i64 = r.get(0)?;
                let kind: String = r.get(3)?;
                let mut e = base(r.get(1)?, EventType::Integrity, r.get(2)?);
                e.severity = integrity_severity(&kind).to_owned();
                e.agent = r.get::<_, Option<String>>(4)?.unwrap_or_default();
                e.session_id = r.get::<_, Option<String>>(5)?.unwrap_or_default();
                e.why = r.get(6)?;
                e.integrity_kind = Some(kind);
                Ok((rowid, e))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        EventType::Action => {
            let kinds = crate::ingest::ACTION_KINDS
                .iter()
                .map(|k| format!("'{}'", k.as_str()))
                .collect::<Vec<_>>()
                .join(",");
            let mut s = conn.prepare(&format!(
                "SELECT e.rowid, e.id, e.ts, e.session_id, e.kind, e.tool_name, e.input_preview,
                        e.file_path, e.trace_id, e.span_id, e.risk_max, s.agent, s.project_path
                 FROM events e JOIN sessions s ON s.id = e.session_id
                 WHERE e.rowid > ?1 AND e.kind IN ({kinds}) ORDER BY e.rowid LIMIT ?2"
            ))?;
            let rows = s.query_map(params![after, limit], |r| {
                let rowid: i64 = r.get(0)?;
                let id: String = r.get(1)?;
                let input: Option<String> = r.get(6)?;
                let file: Option<String> = r.get(7)?;
                let mut e = base(format!("gba_{id}"), EventType::Action, r.get(2)?);
                e.session_id = r.get(3)?;
                e.action = Some(ActionRef {
                    kind: r.get(4)?,
                    tool: r.get(5)?,
                    summary: summary_of(input.as_deref(), file.as_deref()),
                    event_id: Some(id),
                });
                e.trace_id = r.get(8)?;
                e.span_id = r.get(9)?;
                e.severity = severity_name(r.get(10)?);
                e.agent = r.get(11)?;
                e.project = r.get(12)?;
                Ok((rowid, e))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
    }
    Ok(out)
}

/// How many rows of `ty` wait after `after`, and the oldest one's time.
pub fn backlog(conn: &Connection, ty: EventType, after: i64) -> Result<(i64, Option<i64>), Error> {
    let (table, ts) = match ty {
        EventType::Finding => ("risk_tags t JOIN events e ON e.id = t.event_id", "e.ts"),
        EventType::Decision => ("decisions t", "t.ts"),
        EventType::Approval => ("approvals t", "t.ts"),
        EventType::Integrity => ("integrity_events t", "t.ts"),
        EventType::Action => ("events t", "t.ts"),
    };
    let sql = format!("SELECT count(*), min({ts}) FROM {table} WHERE t.rowid > ?1");
    Ok(conn
        .query_row(&sql, [after], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .unwrap_or((0, None)))
}

/// The rowid of the newest row of `ty` at or before `ts` (to skip a
/// backlog past its age limit).
pub fn rowid_before(conn: &Connection, ty: EventType, ts: i64) -> Result<i64, Error> {
    let (table, col) = match ty {
        EventType::Finding => ("risk_tags t JOIN events e ON e.id = t.event_id", "e.ts"),
        EventType::Decision => ("decisions t", "t.ts"),
        EventType::Approval => ("approvals t", "t.ts"),
        EventType::Integrity => ("integrity_events t", "t.ts"),
        EventType::Action => ("events t", "t.ts"),
    };
    let sql = format!("SELECT COALESCE(max(t.rowid), 0) FROM {table} WHERE {col} <= ?1");
    Ok(conn.query_row(&sql, [ts], |r| r.get(0))?)
}

/// The newest rowid of `ty` (a new sink can start from now).
pub fn head(conn: &Connection, ty: EventType) -> Result<i64, Error> {
    rowid_before(conn, ty, i64::MAX)
}

/// The rowid `n` rows of `ty` after `after` (to drop the oldest of a
/// backlog that's too long).
pub fn skip(conn: &Connection, ty: EventType, after: i64, n: i64) -> Result<i64, Error> {
    let table = match ty {
        EventType::Finding => "risk_tags",
        EventType::Decision => "decisions",
        EventType::Approval => "approvals",
        EventType::Integrity => "integrity_events",
        EventType::Action => "events",
    };
    let sql =
        format!("SELECT rowid FROM {table} WHERE rowid > ?1 ORDER BY rowid LIMIT 1 OFFSET ?2");
    Ok(conn
        .query_row(&sql, params![after, n.saturating_sub(1).max(0)], |r| {
            r.get(0)
        })
        .optional()?
        .unwrap_or(after))
}
