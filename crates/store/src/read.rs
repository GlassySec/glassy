//! Read queries for the API. Everything returned here comes from preview
//! columns, which hold redacted content only; raw bytes stay in blobs.

use glassbox_core::{Severity, TokenUsage};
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
    pub risks: Vec<glassbox_core::RiskTag>,
    /// Event model v2 (see `docs/event-schema.md`).
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub surface: Option<String>,
    pub context: Option<Value>,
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

fn json_list(row: &Row<'_>, idx: usize) -> rusqlite::Result<Vec<String>> {
    let s: Option<String> = row.get(idx)?;
    Ok(s.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

fn confidence_col(
    row: &Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<glassbox_core::injection::Confidence>> {
    let s: Option<String> = row.get(idx)?;
    Ok(s.as_deref()
        .and_then(glassbox_core::injection::Confidence::parse))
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

/// Columns read by [`event_row`], in order.
const EVENT_COLS: &str =
    "id, parent_id, agent_id, seq, ts, kind, tool_name, tool_use_id, prompt_id,
    text_preview, input_preview, input_blob, output_preview, output_blob,
    output_bytes, output_truncated, exit_code, exit_code_origin, is_error,
    duration_ms, model, file_path, file_change, sources, raw_origin, raw_line,
    risk_max, trace_id, span_id, parent_span_id, surface, context";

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
        trace_id: r.get(27)?,
        span_id: r.get(28)?,
        parent_span_id: r.get(29)?,
        surface: r.get(30)?,
        context: match json_col(r, 31)? {
            Value::Null => None,
            v => Some(v),
        },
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
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {EVENT_COLS} FROM events WHERE session_id = ?1
         ORDER BY ts, seq
         LIMIT ?2 OFFSET ?3"
    ))?;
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
    let mut by_event: std::collections::HashMap<String, Vec<glassbox_core::RiskTag>> =
        std::collections::HashMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT t.event_id, t.rule_id, t.severity, t.title, t.explanation, t.owasp_id, t.heuristic, t.controls, t.confidence
         FROM risk_tags t JOIN events e ON e.id = t.event_id
         WHERE e.session_id = ?1
         ORDER BY t.severity DESC, t.rule_id",
    )?;
    let rows = stmt.query_map([session_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            glassbox_core::RiskTag {
                rule_id: r.get(1)?,
                severity: Severity::from_rank(r.get(2)?),
                title: r.get(3)?,
                explanation: r.get(4)?,
                owasp_id: r.get(5)?,
                heuristic: r.get(6)?,
                controls: json_list(r, 7)?,
                confidence: confidence_col(r, 8)?,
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

/// One rule in the risk feed's summary.
#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub count: i64,
    pub last_ts: i64,
    pub owasp_id: Option<String>,
    pub heuristic: bool,
    pub controls: Vec<String>,
}

/// Every rule that fired, most severe and most frequent first.
pub fn risk_summary(conn: &Connection) -> Result<Vec<RuleSummary>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.rule_id, MAX(t.title), MAX(t.severity), count(*), MAX(e.ts), MAX(t.owasp_id), MAX(t.heuristic), MAX(t.controls)
         FROM risk_tags t JOIN events e ON e.id = t.event_id
         GROUP BY t.rule_id
         ORDER BY MAX(t.severity) DESC, count(*) DESC, t.rule_id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(RuleSummary {
            rule_id: r.get(0)?,
            title: r.get(1)?,
            severity: Severity::from_rank(r.get(2)?),
            count: r.get(3)?,
            last_ts: r.get(4)?,
            owasp_id: r.get(5)?,
            heuristic: r.get(6)?,
            controls: json_list(r, 7)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Findings per control reference (one row per control, most findings
/// first). Controls from the catalog with no findings are not listed; the
/// server adds catalog titles.
#[derive(Debug, Clone, Serialize)]
pub struct ControlSummary {
    pub control: String,
    pub findings: i64,
    pub events: i64,
    pub rules: Vec<String>,
    pub max_severity: Severity,
    pub last_ts: i64,
}

pub fn control_summary(conn: &Connection) -> Result<Vec<ControlSummary>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT c.value, count(*), count(DISTINCT t.event_id),
                json_group_array(DISTINCT t.rule_id), MAX(t.severity), MAX(e.ts)
         FROM risk_tags t
         JOIN json_each(t.controls) c
         JOIN events e ON e.id = t.event_id
         GROUP BY c.value
         ORDER BY count(*) DESC, c.value",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ControlSummary {
            control: r.get(0)?,
            findings: r.get(1)?,
            events: r.get(2)?,
            rules: json_list(r, 3)?,
            max_severity: Severity::from_rank(r.get(4)?),
            last_ts: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// One finding in the risk feed.
#[derive(Debug, Clone, Serialize)]
pub struct RiskItem {
    pub event_id: String,
    pub session_id: String,
    pub session_title: Option<String>,
    pub project_path: Option<String>,
    pub ts: i64,
    pub kind: String,
    pub tool_name: Option<String>,
    /// What the event was, in one line (redacted preview).
    pub summary: String,
    pub risk: glassbox_core::RiskTag,
}

/// Findings, newest first. `rule` matches a rule id prefix; `control` a
/// control reference (`SOC2:CC8.1`) or a whole framework (`SOC2`).
pub fn risk_feed(
    conn: &Connection,
    rule: Option<&str>,
    min_severity: Option<Severity>,
    control: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<RiskItem>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.id, e.session_id, s.title, s.project_path, e.ts, e.kind, e.tool_name,
                substr(COALESCE(e.file_path, e.input_preview, e.text_preview, e.output_preview, ''), 1, 200),
                t.rule_id, t.severity, t.title, t.explanation, t.owasp_id, t.heuristic, t.controls, t.confidence
         FROM risk_tags t
         JOIN events e ON e.id = t.event_id
         JOIN sessions s ON s.id = e.session_id
         WHERE (?1 IS NULL OR t.rule_id LIKE ?1 || '%') AND t.severity >= ?2
           AND (?5 IS NULL OR EXISTS (SELECT 1 FROM json_each(t.controls) c
                                      WHERE c.value = ?5 OR c.value LIKE ?5 || ':%'))
         ORDER BY e.ts DESC, e.seq DESC, t.severity DESC
         LIMIT ?3 OFFSET ?4",
    )?;
    let rows = stmt.query_map(
        params![
            rule,
            min_severity.unwrap_or(Severity::Info).rank(),
            limit,
            offset,
            control
        ],
        |r| {
            Ok(RiskItem {
                event_id: r.get(0)?,
                session_id: r.get(1)?,
                session_title: r.get(2)?,
                project_path: r.get(3)?,
                ts: r.get(4)?,
                kind: r.get(5)?,
                tool_name: r.get(6)?,
                summary: one_line(&r.get::<_, String>(7)?),
                risk: glassbox_core::RiskTag {
                    rule_id: r.get(8)?,
                    severity: Severity::from_rank(r.get(9)?),
                    title: r.get(10)?,
                    explanation: r.get(11)?,
                    owasp_id: r.get(12)?,
                    heuristic: r.get(13)?,
                    controls: json_list(r, 14)?,
                    confidence: confidence_col(r, 15)?,
                },
            })
        },
    )?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A shell command's JSON input shows as its command; otherwise the text,
/// on one line.
fn one_line(s: &str) -> String {
    let text = serde_json::from_str::<Value>(s)
        .ok()
        .and_then(|v| v.get("command").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| s.to_owned());
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A file and how agents touched it.
#[derive(Debug, Clone, Serialize)]
pub struct FileSummary {
    pub path: String,
    pub touches: i64,
    pub edits: i64,
    pub reads: i64,
    pub sessions: i64,
    pub last_ts: i64,
}

/// Files by most touches (or most recent with `recent`), optionally filtered
/// by a path substring.
pub fn files(
    conn: &Connection,
    filter: Option<&str>,
    recent: bool,
    limit: i64,
    offset: i64,
) -> Result<Vec<FileSummary>, Error> {
    let order = if recent {
        "MAX(ts) DESC"
    } else {
        "count(*) DESC, MAX(ts) DESC"
    };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT path, count(*), sum(op <> 'read'), sum(op = 'read'), count(DISTINCT session_id), MAX(ts)
         FROM file_touches
         WHERE ?1 IS NULL OR instr(lower(path), lower(?1)) > 0
         GROUP BY path ORDER BY {order}, path LIMIT ?2 OFFSET ?3"
    ))?;
    let rows = stmt.query_map(params![filter, limit, offset], |r| {
        Ok(FileSummary {
            path: r.get(0)?,
            touches: r.get(1)?,
            edits: r.get(2)?,
            reads: r.get(3)?,
            sessions: r.get(4)?,
            last_ts: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct FileTouch {
    pub event_id: String,
    pub session_id: String,
    pub session_title: Option<String>,
    pub ts: i64,
    pub op: String,
}

/// Every touch of one path, newest first.
pub fn file_touches(conn: &Connection, path: &str, limit: i64) -> Result<Vec<FileTouch>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT f.event_id, f.session_id, s.title, f.ts, f.op
         FROM file_touches f JOIN sessions s ON s.id = f.session_id
         WHERE f.path = ?1 ORDER BY f.ts DESC LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![path, limit], |r| {
        Ok(FileTouch {
            event_id: r.get(0)?,
            session_id: r.get(1)?,
            session_title: r.get(2)?,
            ts: r.get(3)?,
            op: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Changes whenever anything visible changes (new events, new tags, new
/// sessions). Cheap: three indexed aggregates.
pub fn change_token(conn: &Connection) -> Result<String, Error> {
    Ok(conn.query_row(
        "SELECT (SELECT COALESCE(max(rowid), 0) FROM events) || ':' ||
                (SELECT count(*) FROM risk_tags) || ':' ||
                (SELECT COALESCE(max(updated_at), 0) FROM sessions)",
        [],
        |r| r.get(0),
    )?)
}

// ---- Security overview (V1 A3) ---------------------------------------------

/// Something seen for the first time (a network domain or an MCP server).
#[derive(Debug, Clone, Serialize)]
pub struct FirstSeen {
    pub kind: String,
    pub value: String,
    pub first_seen: i64,
    pub event_id: Option<String>,
    pub session_id: Option<String>,
    pub session_title: Option<String>,
}

/// Cheap ledger statistics (no hashing; `glassbox verify` does that).
#[derive(Debug, Clone, Serialize)]
pub struct LedgerStats {
    pub records: i64,
    pub checkpoints: i64,
    pub last_checkpoint_at: Option<i64>,
    /// Records after the last checkpoint (not yet covered by a signature).
    pub uncovered: i64,
}

/// Findings of one kind for the overview: how many, and the latest few.
#[derive(Debug, Clone, Serialize)]
pub struct FindingGroup {
    pub count: i64,
    pub sessions: i64,
    pub latest: Vec<RiskItem>,
}

/// The security overview: what was risky, exposed or new since `since`.
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub since: i64,
    pub sessions: i64,
    pub sessions_with_findings: i64,
    pub events: i64,
    /// Findings per severity (`{"critical": 2, …}`).
    pub by_severity: Value,
    /// High and critical findings.
    pub risky: FindingGroup,
    /// Secret reads (`secret-read.*`).
    pub secrets: FindingGroup,
    /// Secrets the agent saw and then sent out or wrote (`secret-exposure.*`).
    pub secret_exposures: FindingGroup,
    /// Prompt-injection findings (`injection.*`, heuristic).
    pub injection: FindingGroup,
    pub new_domains: Vec<FirstSeen>,
    pub new_mcp_servers: Vec<FirstSeen>,
    pub ledger: LedgerStats,
}

const LATEST: i64 = 6;

fn finding_group(
    conn: &Connection,
    since: i64,
    rule_prefix: Option<&str>,
    min: Severity,
) -> Result<FindingGroup, Error> {
    let (count, sessions): (i64, i64) = conn
        .prepare_cached(
            "SELECT count(*), count(DISTINCT e.session_id)
             FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE e.ts >= ?1 AND t.severity >= ?2 AND (?3 IS NULL OR t.rule_id LIKE ?3 || '%')",
        )?
        .query_row(params![since, min.rank(), rule_prefix], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let latest: Vec<RiskItem> = risk_feed(conn, rule_prefix, Some(min), None, LATEST * 4, 0)?
        .into_iter()
        .filter(|i| i.ts >= since)
        .take(usize::try_from(LATEST).unwrap_or(6))
        .collect();
    Ok(FindingGroup {
        count,
        sessions,
        latest,
    })
}

fn first_seen(conn: &Connection, kind: &str, since: i64) -> Result<Vec<FirstSeen>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT x.kind, x.value, x.first_seen, x.first_event_id, e.session_id, s.title
         FROM seen_entities x
         LEFT JOIN events e ON e.id = x.first_event_id
         LEFT JOIN sessions s ON s.id = e.session_id
         WHERE x.kind = ?1 AND x.first_seen >= ?2
         ORDER BY x.first_seen DESC
         LIMIT 20",
    )?;
    let rows = stmt.query_map(params![kind, since], |r| {
        Ok(FirstSeen {
            kind: r.get(0)?,
            value: r.get(1)?,
            first_seen: r.get(2)?,
            event_id: r.get(3)?,
            session_id: r.get(4)?,
            session_title: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn ledger_stats(conn: &Connection) -> Result<LedgerStats, Error> {
    let (records, head): (i64, i64) = conn.query_row(
        "SELECT count(*), COALESCE(MAX(seq), 0) FROM ledger",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (checkpoints, last_seq, last_at): (i64, i64, Option<i64>) = conn.query_row(
        "SELECT count(*), COALESCE(MAX(seq), 0), MAX(created_at) FROM checkpoints",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(LedgerStats {
        records,
        checkpoints,
        last_checkpoint_at: last_at,
        uncovered: (head - last_seq).max(0),
    })
}

/// Everything the security overview shows, since `since` (Unix ms).
pub fn overview(conn: &Connection, since: i64) -> Result<Overview, Error> {
    let (sessions, events): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let sessions_with_findings: i64 = conn.query_row(
        "SELECT count(DISTINCT e.session_id) FROM risk_tags t JOIN events e ON e.id = t.event_id WHERE e.ts >= ?1",
        [since],
        |r| r.get(0),
    )?;
    let mut by_severity = serde_json::Map::new();
    let mut stmt = conn.prepare_cached(
        "SELECT t.severity, count(*) FROM risk_tags t JOIN events e ON e.id = t.event_id
         WHERE e.ts >= ?1 GROUP BY t.severity",
    )?;
    for row in stmt.query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
        let (sev, n) = row?;
        by_severity.insert(Severity::from_rank(sev).as_str().to_owned(), n.into());
    }
    Ok(Overview {
        since,
        sessions,
        sessions_with_findings,
        events,
        by_severity: Value::Object(by_severity),
        risky: finding_group(conn, since, None, Severity::High)?,
        secrets: finding_group(conn, since, Some("secret-read."), Severity::Info)?,
        secret_exposures: finding_group(conn, since, Some("secret-exposure."), Severity::Info)?,
        injection: finding_group(conn, since, Some("injection."), Severity::Info)?,
        new_domains: first_seen(conn, "domain", since)?,
        new_mcp_servers: first_seen(conn, "mcp_server", since)?,
        ledger: ledger_stats(conn)?,
    })
}

// ---- Causal chain (V1 A4) --------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ChainStep {
    pub relation: glassbox_core::chain::Relation,
    pub why: String,
    pub event: EventView,
}

#[derive(Debug, Clone, Serialize)]
pub struct Chain {
    pub session_id: String,
    pub event_id: String,
    /// Oldest first; the last step is the event itself.
    pub steps: Vec<ChainStep>,
    /// Always shown with the chain: it is what the agent could have acted
    /// on, not proof of what caused the decision.
    pub note: &'static str,
}

/// The causal chain of one event, or `None` if the event doesn't exist.
pub fn event_chain(conn: &Connection, event_id: &str) -> Result<Option<Chain>, Error> {
    use glassbox_core::chain::{Node, build};
    let Some(session_id): Option<String> = conn
        .prepare_cached("SELECT session_id FROM events WHERE id = ?1")?
        .query_row([event_id], |r| r.get(0))
        .optional()?
    else {
        return Ok(None);
    };
    let nodes: Vec<Node> = conn
        .prepare_cached(
            "SELECT e.id, e.kind, e.parent_id, e.agent_id,
                    (SELECT json_group_array(t.rule_id) FROM risk_tags t WHERE t.event_id = e.id)
             FROM events e WHERE e.session_id = ?1 ORDER BY e.ts, e.seq",
        )?
        .query_map([&session_id], |r| {
            let kind: String = r.get(1)?;
            Ok(Node {
                id: r.get(0)?,
                kind: glassbox_core::EventKind::parse(&kind)
                    .unwrap_or(glassbox_core::EventKind::System),
                parent_id: r.get(2)?,
                agent_id: r.get(3)?,
                rules: json_list(r, 4)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    let Some(target) = nodes.iter().position(|n| n.id == event_id) else {
        return Ok(None);
    };
    let mut steps = build(&nodes, target);
    // Where secrets this event sent were first seen (possibly in another
    // session), oldest first, before everything else.
    if let Some(flow) = crate::secrets::flow(conn, event_id)? {
        let mut extra: Vec<glassbox_core::chain::Step> = Vec::new();
        for s in flow.sources {
            let why = format!(
                "Where the agent first saw the {} secret this event sends.",
                s.kind
            );
            if let Some(x) = steps.iter_mut().find(|x| x.event_id == s.event_id) {
                x.relation = glassbox_core::chain::Relation::SecretSource;
                x.why = why;
                continue;
            }
            if extra.iter().any(|x| x.event_id == s.event_id) {
                continue;
            }
            extra.push(glassbox_core::chain::Step {
                event_id: s.event_id,
                relation: glassbox_core::chain::Relation::SecretSource,
                why,
            });
        }
        extra.append(&mut steps);
        steps = extra;
    }
    let ids: Vec<&str> = steps.iter().map(|s| s.event_id.as_str()).collect();
    let placeholders = vec!["?"; ids.len()].join(",");
    let mut events: Vec<EventView> = conn
        .prepare(&format!(
            "SELECT {EVENT_COLS} FROM events WHERE id IN ({placeholders})"
        ))?
        .query_map(rusqlite::params_from_iter(ids.iter()), event_row)?
        .collect::<Result<_, _>>()?;
    attach_risks(conn, &session_id, &mut events)?;
    let mut by_id: std::collections::HashMap<String, EventView> =
        events.into_iter().map(|e| (e.id.clone(), e)).collect();
    let steps = steps
        .into_iter()
        .filter_map(|s| {
            by_id.remove(&s.event_id).map(|event| ChainStep {
                relation: s.relation,
                why: s.why,
                event,
            })
        })
        .collect();
    Ok(Some(Chain {
        session_id,
        event_id: event_id.to_owned(),
        steps,
        note: "The chain shows what the agent had read or reasoned before this event, from the recorded links and order. It shows what the agent could have acted on; it can't prove which input caused the decision.",
    }))
}

// ---- Tool and MCP server inventory (V1 A7) --------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ToolEntry {
    pub agent: String,
    /// MCP server, or `""` for built-in tools.
    pub server: String,
    pub name: String,
    pub uses: i64,
    /// Redacted and truncated; hostile content, render as text.
    pub description: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub changed_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerEntry {
    pub agent: String,
    pub server: String,
    pub version: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub first_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InventoryChangeEntry {
    pub ts: i64,
    pub agent: String,
    pub server: String,
    pub tool: Option<String>,
    pub change: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub event_id: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    pub servers: Vec<ServerEntry>,
    pub tools: Vec<ToolEntry>,
    pub changes: Vec<InventoryChangeEntry>,
}

pub fn inventory(conn: &Connection) -> Result<Inventory, Error> {
    let servers = conn
        .prepare_cached(
            "SELECT agent, server, version, first_seen, last_seen, first_event_id FROM mcp_servers
             ORDER BY first_seen DESC",
        )?
        .query_map([], |r| {
            Ok(ServerEntry {
                agent: r.get(0)?,
                server: r.get(1)?,
                version: r.get(2)?,
                first_seen: r.get(3)?,
                last_seen: r.get(4)?,
                first_event_id: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    let tools = conn
        .prepare_cached(
            "SELECT agent, server, name, uses, description, first_seen, last_seen, changed_at FROM tools
             ORDER BY server = '', server, uses DESC, name",
        )?
        .query_map([], |r| {
            Ok(ToolEntry {
                agent: r.get(0)?,
                server: r.get(1)?,
                name: r.get(2)?,
                uses: r.get(3)?,
                description: r.get(4)?,
                first_seen: r.get(5)?,
                last_seen: r.get(6)?,
                changed_at: r.get(7)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    let changes = conn
        .prepare_cached(
            "SELECT c.ts, c.agent, c.server, c.tool, c.change, c.old_value, c.new_value, c.event_id, e.session_id
             FROM inventory_changes c LEFT JOIN events e ON e.id = c.event_id
             ORDER BY c.ts DESC LIMIT 200",
        )?
        .query_map([], |r| {
            Ok(InventoryChangeEntry {
                ts: r.get(0)?,
                agent: r.get(1)?,
                server: r.get(2)?,
                tool: r.get(3)?,
                change: r.get(4)?,
                old_value: r.get(5)?,
                new_value: r.get(6)?,
                event_id: r.get(7)?,
                session_id: r.get(8)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(Inventory {
        servers,
        tools,
        changes,
    })
}

/// `(event id, raw record blob hash)` for one session's events (raw exports
/// on the local machine only).
pub fn raw_record_blobs(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<(String, String)>, Error> {
    Ok(conn
        .prepare_cached(
            "SELECT id, raw_blob FROM events WHERE session_id = ?1 AND raw_blob IS NOT NULL",
        )?
        .query_map([session_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?)
}
