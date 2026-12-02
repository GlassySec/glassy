//! Read queries for the API. Everything returned here comes from preview
//! columns, which hold redacted content only; raw bytes stay in blobs.

use blackbox_core::{Severity, TokenUsage};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use crate::Error;

#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub id: String,
    pub agent: String,
    pub project_path: Option<String>,
    pub git_branch: Option<String>,
    pub title: Option<String>,
    pub started_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub models: Vec<String>,
    pub tokens: TokenUsage,
    pub cost_usd: Option<f64>,
    pub action_count: i64,
    pub files_changed: i64,
    pub event_count: i64,
    pub risk_max: Severity,
    pub risk_counts: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputView {
    pub preview: String,
    pub bytes: Option<i64>,
    pub truncated: bool,
    /// The full output is available in the blob store ("reveal").
    pub has_full: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RawView {
    pub origin: Option<String>,
    pub line: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventView {
    pub id: String,
    pub parent_id: Option<String>,
    pub agent_id: Option<String>,
    pub seq: i64,
    pub ts: i64,
    pub kind: String,
    pub tool_name: Option<String>,
    pub tool_use_id: Option<String>,
    pub prompt_id: Option<String>,
    pub text: Option<String>,
    /// Parsed JSON when the stored preview is complete JSON; otherwise the
    /// (cut) preview as a string, with `input_truncated` set.
    pub input: Option<Value>,
    pub input_truncated: bool,
    pub output: Option<OutputView>,
    pub exit_code: Option<i64>,
    pub exit_code_origin: Option<String>,
    pub is_error: bool,
    pub duration_ms: Option<i64>,
    pub model: Option<String>,
    pub file: Option<Value>,
    pub sources: Value,
    pub risk_max: Severity,
    pub raw: Option<RawView>,
    /// Why the event is risky, highest severity first. The OWASP ids are
    /// not yet verified against the official list.
    pub risks: Vec<blackbox_core::RiskTag>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventPage {
    pub events: Vec<EventView>,
    pub total: i64,
    /// Offset of the next page, if there is one.
    pub next_offset: Option<i64>,
}

const SESSION_COLS: &str = "id, agent, project_path, git_branch, title, started_at, ended_at,
    models, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, cost_usd,
    action_count, files_changed, risk_max, risk_counts,
    (SELECT count(*) FROM events e WHERE e.session_id = sessions.id)";

fn json_col(row: &Row<'_>, idx: usize) -> rusqlite::Result<Value> {
    let s: Option<String> = row.get(idx)?;
    Ok(s.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null))
}

fn u(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn session_row(r: &Row<'_>) -> rusqlite::Result<SessionSummary> {
    let models = match json_col(r, 7)? {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    Ok(SessionSummary {
        id: r.get(0)?,
        agent: r.get(1)?,
        project_path: r.get(2)?,
        git_branch: r.get(3)?,
        title: r.get(4)?,
        started_at: r.get(5)?,
        ended_at: r.get(6)?,
        models,
        tokens: TokenUsage {
            input: u(r.get(8)?),
            output: u(r.get(9)?),
            cache_read: u(r.get(10)?),
            cache_creation: u(r.get(11)?),
        },
        cost_usd: r.get(12)?,
        action_count: r.get(13)?,
        files_changed: r.get(14)?,
        risk_max: Severity::from_rank(r.get(15)?),
        risk_counts: json_col(r, 16)?,
        event_count: r.get(17)?,
    })
}

/// Sessions, most recent first.
pub fn list_sessions(
    conn: &Connection,
    limit: i64,
    offset: i64,
) -> Result<Vec<SessionSummary>, Error> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {SESSION_COLS} FROM sessions
         ORDER BY COALESCE(started_at, updated_at) DESC, id
         LIMIT ?1 OFFSET ?2"
    ))?;
    let rows = stmt.query_map(params![limit, offset], session_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn get_session(conn: &Connection, id: &str) -> Result<Option<SessionSummary>, Error> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {SESSION_COLS} FROM sessions WHERE id = ?1"
        ))?
        .query_row([id], session_row)
        .optional()?)
}

fn event_row(r: &Row<'_>) -> rusqlite::Result<EventView> {
    let input_preview: Option<String> = r.get(10)?;
    let input_truncated = r.get::<_, Option<String>>(11)?.is_some();
    let input = input_preview.map(|p| {
        if input_truncated {
            Value::String(p)
        } else {
            serde_json::from_str(&p).unwrap_or(Value::String(p))
        }
    });
    let output = match r.get::<_, Option<String>>(12)? {
        None => None,
        Some(preview) => Some(OutputView {
            preview,
            has_full: r.get::<_, Option<String>>(13)?.is_some(),
            bytes: r.get(14)?,
            truncated: r.get(15)?,
        }),
    };
    let file_path: Option<String> = r.get(21)?;
    let file = match json_col(r, 22)? {
        Value::Null => file_path.map(|p| serde_json::json!({ "path": p })),
        v => Some(v),
    };
    let origin: Option<String> = r.get(24)?;
    let line: Option<i64> = r.get(25)?;
    Ok(EventView {
        id: r.get(0)?,
        parent_id: r.get(1)?,
        agent_id: r.get(2)?,
        seq: r.get(3)?,
        ts: r.get(4)?,
        kind: r.get(5)?,
        tool_name: r.get(6)?,
        tool_use_id: r.get(7)?,
        prompt_id: r.get(8)?,
        text: r.get(9)?,
        input,
        input_truncated,
        output,
        exit_code: r.get(16)?,
        exit_code_origin: r.get(17)?,
        is_error: r.get(18)?,
        duration_ms: r.get(19)?,
        model: r.get(20)?,
        file,
        sources: json_col(r, 23)?,
        risk_max: Severity::from_rank(r.get(26)?),
        raw: (origin.is_some() || line.is_some()).then_some(RawView { origin, line }),
        risks: Vec::new(),
    })
}

/// A page of a session's events in display order `(ts, seq)`. Returns `None`
/// if the session doesn't exist.
pub fn session_events(
    conn: &Connection,
    session_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Option<EventPage>, Error> {
    let total: Option<i64> = conn
        .prepare_cached(
            "SELECT (SELECT count(*) FROM events WHERE session_id = ?1) FROM sessions WHERE id = ?1",
        )?
        .query_row([session_id], |r| r.get(0))
        .optional()?;
    let Some(total) = total else {
        return Ok(None);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT id, parent_id, agent_id, seq, ts, kind, tool_name, tool_use_id, prompt_id,
                text_preview, input_preview, input_blob, output_preview, output_blob,
                output_bytes, output_truncated, exit_code, exit_code_origin, is_error,
                duration_ms, model, file_path, file_change, sources, raw_origin, raw_line,
                risk_max
         FROM events WHERE session_id = ?1
         ORDER BY ts, seq
         LIMIT ?2 OFFSET ?3",
    )?;
    let mut events: Vec<EventView> = stmt
        .query_map(params![session_id, limit, offset], event_row)?
        .collect::<Result<_, _>>()?;
    attach_risks(conn, session_id, &mut events)?;
    let end = offset + events.len() as i64;
    Ok(Some(EventPage {
        next_offset: (end < total).then_some(end),
        events,
        total,
    }))
}

/// Fill `risks` for a page of events (one query for the whole session).
fn attach_risks(
    conn: &Connection,
    session_id: &str,
    events: &mut [EventView],
) -> Result<(), Error> {
    if !events.iter().any(|e| e.risk_max != Severity::None) {
        return Ok(());
    }
    let mut by_event: std::collections::HashMap<String, Vec<blackbox_core::RiskTag>> =
        std::collections::HashMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT t.event_id, t.rule_id, t.severity, t.title, t.explanation, t.owasp_id, t.heuristic
         FROM risk_tags t JOIN events e ON e.id = t.event_id
         WHERE e.session_id = ?1
         ORDER BY t.severity DESC, t.rule_id",
    )?;
    let rows = stmt.query_map([session_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            blackbox_core::RiskTag {
                rule_id: r.get(1)?,
                severity: Severity::from_rank(r.get(2)?),
                title: r.get(3)?,
                explanation: r.get(4)?,
                owasp_id: r.get(5)?,
                heuristic: r.get(6)?,
            },
        ))
    })?;
    for row in rows {
        let (id, tag) = row?;
        by_event.entry(id).or_default().push(tag);
    }
    for e in events.iter_mut() {
        if let Some(tags) = by_event.remove(&e.id) {
            e.risks = tags;
        }
    }
    Ok(())
}
