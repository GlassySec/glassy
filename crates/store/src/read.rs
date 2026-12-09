//! Read queries for the API. Everything returned here comes from preview
//! columns, which hold redacted content only; raw bytes stay in blobs.
//!
//! Every query runs through [`Db`], so the SQLite and Postgres backends
//! share this code (V1 B1b).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use glassbox_core::{Severity, TokenUsage};
use serde::Serialize;
use serde_json::Value;

use crate::Error;
use crate::db::{Db, Row, Value as DbValue};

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
    /// Team server: who synced the session (absent locally).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// The git repository, when recorded (projects match on it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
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

/// A file and how agents touched it.
#[derive(Debug, Clone, Serialize)]
pub struct FileSummary {
    pub path: String,
    pub touches: i64,
    pub edits: i64,
    pub reads: i64,
    pub sessions: i64,
    pub last_ts: i64,
    /// The most severe finding on any event that touched this file.
    pub risk_max: Severity,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileTouch {
    pub event_id: String,
    pub session_id: String,
    pub session_title: Option<String>,
    pub ts: i64,
    pub op: String,
}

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

// ---- Queries ----------------------------------------------------------------
//
// Written once against `Db` (SQLite dialect, `?N` placeholders); the
// Postgres backend translates. Optional text parameters are wrapped in
// `CAST(? AS TEXT)` so Postgres can type them.

const SESSION_COLS: &str = "id, agent, project_path, git_branch, title, started_at, ended_at,
    models, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, cost_usd,
    action_count, files_changed, risk_max, risk_counts,
    (SELECT count(*) FROM events e WHERE e.session_id = sessions.id), user_id, git_repo";

fn u(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn confidence(r: &Row, i: usize) -> Result<Option<glassbox_core::injection::Confidence>, Error> {
    Ok(r.opt_text(i)?
        .as_deref()
        .and_then(glassbox_core::injection::Confidence::parse))
}

fn session_row(r: &Row) -> Result<SessionSummary, Error> {
    Ok(SessionSummary {
        id: r.text(0)?,
        agent: r.text(1)?,
        project_path: r.opt_text(2)?,
        git_branch: r.opt_text(3)?,
        title: r.opt_text(4)?,
        started_at: r.opt_int(5)?,
        ended_at: r.opt_int(6)?,
        models: r.json_list(7)?,
        tokens: TokenUsage {
            input: u(r.int(8)?),
            output: u(r.int(9)?),
            cache_read: u(r.int(10)?),
            cache_creation: u(r.int(11)?),
        },
        cost_usd: r.opt_real(12)?,
        action_count: r.int(13)?,
        files_changed: r.int(14)?,
        risk_max: Severity::from_rank(r.int(15)?),
        risk_counts: r.json(16)?,
        event_count: r.int(17)?,
        user_id: r.opt_text(18)?,
        git_repo: r.opt_text(19)?,
    })
}

fn rows<T>(
    db: &dyn Db,
    sql: &str,
    params: &[DbValue],
    f: fn(&Row) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    db.query(sql, params)?.iter().map(f).collect()
}

/// Sessions, most recent first.
pub fn list_sessions(db: &dyn Db, limit: i64, offset: i64) -> Result<Vec<SessionSummary>, Error> {
    rows(
        db,
        &format!(
            "SELECT {SESSION_COLS} FROM sessions
             ORDER BY COALESCE(started_at, updated_at) DESC, id
             LIMIT ?1 OFFSET ?2"
        ),
        &[limit.into(), offset.into()],
        session_row,
    )
}

pub fn get_session(db: &dyn Db, id: &str) -> Result<Option<SessionSummary>, Error> {
    db.query_one(
        &format!("SELECT {SESSION_COLS} FROM sessions WHERE id = ?1"),
        &[id.into()],
    )?
    .as_ref()
    .map(session_row)
    .transpose()
}

/// Columns read by [`event_row`], in order.
pub(crate) const EVENT_COLS: &str =
    "id, parent_id, agent_id, seq, ts, kind, tool_name, tool_use_id, prompt_id,
    text_preview, input_preview, input_blob, output_preview, output_blob,
    output_bytes, output_truncated, exit_code, exit_code_origin, is_error,
    duration_ms, model, file_path, file_change, sources, raw_origin, raw_line,
    risk_max, trace_id, span_id, parent_span_id, surface, context";

fn event_row(r: &Row) -> Result<EventView, Error> {
    let input_preview = r.opt_text(10)?;
    let input_truncated = r.opt_text(11)?.is_some();
    let input = input_preview.map(|p| {
        if input_truncated {
            Value::String(p)
        } else {
            serde_json::from_str(&p).unwrap_or(Value::String(p))
        }
    });
    let output = match r.opt_text(12)? {
        None => None,
        Some(preview) => Some(OutputView {
            preview,
            has_full: r.opt_text(13)?.is_some(),
            bytes: r.opt_int(14)?,
            truncated: r.flag(15)?,
        }),
    };
    let file_path = r.opt_text(21)?;
    let file = match r.json(22)? {
        Value::Null => file_path.map(|p| serde_json::json!({ "path": p })),
        v => Some(v),
    };
    let origin = r.opt_text(24)?;
    let line = r.opt_int(25)?;
    Ok(EventView {
        id: r.text(0)?,
        parent_id: r.opt_text(1)?,
        agent_id: r.opt_text(2)?,
        seq: r.int(3)?,
        ts: r.int(4)?,
        kind: r.text(5)?,
        tool_name: r.opt_text(6)?,
        tool_use_id: r.opt_text(7)?,
        prompt_id: r.opt_text(8)?,
        text: r.opt_text(9)?,
        input,
        input_truncated,
        output,
        exit_code: r.opt_int(16)?,
        exit_code_origin: r.opt_text(17)?,
        is_error: r.flag(18)?,
        duration_ms: r.opt_int(19)?,
        model: r.opt_text(20)?,
        file,
        sources: r.json(23)?,
        risk_max: Severity::from_rank(r.int(26)?),
        raw: (origin.is_some() || line.is_some()).then_some(RawView { origin, line }),
        risks: Vec::new(),
        trace_id: r.opt_text(27)?,
        span_id: r.opt_text(28)?,
        parent_span_id: r.opt_text(29)?,
        surface: r.opt_text(30)?,
        context: match r.json(31)? {
            Value::Null => None,
            v => Some(v),
        },
    })
}

/// A page of a session's events in display order `(ts, seq)`. Returns `None`
/// if the session doesn't exist.
pub fn session_events(
    db: &dyn Db,
    session_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Option<EventPage>, Error> {
    let Some(total) = db
        .query_one(
            "SELECT (SELECT count(*) FROM events WHERE session_id = ?1) FROM sessions WHERE id = ?1",
            &[session_id.into()],
        )?
        .map(|r| r.int(0))
        .transpose()?
    else {
        return Ok(None);
    };
    let mut events = rows(
        db,
        &format!(
            "SELECT {EVENT_COLS} FROM events WHERE session_id = ?1
             ORDER BY ts, seq
             LIMIT ?2 OFFSET ?3"
        ),
        &[session_id.into(), limit.into(), offset.into()],
        event_row,
    )?;
    attach_risks(db, session_id, &mut events)?;
    let end = offset + events.len() as i64;
    Ok(Some(EventPage {
        next_offset: (end < total).then_some(end),
        events,
        total,
    }))
}

fn tag_row(r: &Row, at: usize) -> Result<glassbox_core::RiskTag, Error> {
    Ok(glassbox_core::RiskTag {
        rule_id: r.text(at)?,
        severity: Severity::from_rank(r.int(at + 1)?),
        title: r.text(at + 2)?,
        explanation: r.text(at + 3)?,
        owasp_id: r.opt_text(at + 4)?,
        heuristic: r.flag(at + 5)?,
        controls: r.json_list(at + 6)?,
        confidence: confidence(r, at + 7)?,
    })
}

const TAG_COLS: &str = "t.rule_id, t.severity, t.title, t.explanation, t.owasp_id, t.heuristic, t.controls, t.confidence";

/// Fill `risks` for a page of events (one query for the whole session).
fn attach_risks(db: &dyn Db, session_id: &str, events: &mut [EventView]) -> Result<(), Error> {
    if !events.iter().any(|e| e.risk_max != Severity::None) {
        return Ok(());
    }
    let mut by_event: HashMap<String, Vec<glassbox_core::RiskTag>> = HashMap::new();
    for r in db.query(
        &format!(
            "SELECT t.event_id, {TAG_COLS}
             FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE e.session_id = ?1
             ORDER BY t.severity DESC, t.rule_id"
        ),
        &[session_id.into()],
    )? {
        by_event
            .entry(r.text(0)?)
            .or_default()
            .push(tag_row(&r, 1)?);
    }
    for e in events.iter_mut() {
        if let Some(tags) = by_event.remove(&e.id) {
            e.risks = tags;
        }
    }
    Ok(())
}

/// Every rule that fired, most severe and most frequent first.
pub fn risk_summary(db: &dyn Db) -> Result<Vec<RuleSummary>, Error> {
    rows(
        db,
        "SELECT t.rule_id, MAX(t.title), MAX(t.severity), count(*), MAX(e.ts), MAX(t.owasp_id), MAX(t.heuristic), MAX(t.controls)
         FROM risk_tags t JOIN events e ON e.id = t.event_id
         GROUP BY t.rule_id
         ORDER BY MAX(t.severity) DESC, count(*) DESC, t.rule_id",
        &[],
        |r| {
            Ok(RuleSummary {
                rule_id: r.text(0)?,
                title: r.text(1)?,
                severity: Severity::from_rank(r.int(2)?),
                count: r.int(3)?,
                last_ts: r.int(4)?,
                owasp_id: r.opt_text(5)?,
                heuristic: r.flag(6)?,
                controls: r.json_list(7)?,
            })
        },
    )
}

/// Findings per control reference, most findings first.
pub fn control_summary(db: &dyn Db) -> Result<Vec<ControlSummary>, Error> {
    // One row per (control, finding); aggregated here so the SQL stays
    // portable.
    /// findings, events, rules, max severity, last ts
    type Acc = (i64, BTreeSet<String>, BTreeSet<String>, i64, i64);
    let mut by: BTreeMap<String, Acc> = BTreeMap::new();
    for r in db.query(
        "SELECT c.value, t.event_id, t.rule_id, t.severity, e.ts
         FROM risk_tags t, json_each(t.controls) c, events e
         WHERE e.id = t.event_id",
        &[],
    )? {
        let entry = by.entry(r.text(0)?).or_default();
        entry.0 += 1;
        entry.1.insert(r.text(1)?);
        entry.2.insert(r.text(2)?);
        entry.3 = entry.3.max(r.int(3)?);
        entry.4 = entry.4.max(r.int(4)?);
    }
    let mut out: Vec<ControlSummary> = by
        .into_iter()
        .map(
            |(control, (findings, events, rules, sev, ts))| ControlSummary {
                control,
                findings,
                events: events.len() as i64,
                rules: rules.into_iter().collect(),
                max_severity: Severity::from_rank(sev),
                last_ts: ts,
            },
        )
        .collect();
    out.sort_by(|a, b| {
        b.findings
            .cmp(&a.findings)
            .then_with(|| a.control.cmp(&b.control))
    });
    Ok(out)
}

fn risk_item_row(r: &Row) -> Result<RiskItem, Error> {
    Ok(RiskItem {
        event_id: r.text(0)?,
        session_id: r.text(1)?,
        session_title: r.opt_text(2)?,
        project_path: r.opt_text(3)?,
        ts: r.int(4)?,
        kind: r.text(5)?,
        tool_name: r.opt_text(6)?,
        summary: one_line(&r.text(7)?),
        risk: tag_row(r, 8)?,
    })
}

/// Findings, newest first. `rule` matches a rule id prefix; `control` a
/// control reference (`SOC2:CC8.1`) or a whole framework (`SOC2`).
pub fn risk_feed(
    db: &dyn Db,
    rule: Option<&str>,
    min_severity: Option<Severity>,
    control: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<RiskItem>, Error> {
    rows(
        db,
        &format!(
            "SELECT e.id, e.session_id, s.title, s.project_path, e.ts, e.kind, e.tool_name,
                    substr(COALESCE(e.file_path, e.input_preview, e.text_preview, e.output_preview, ''), 1, 200),
                    {TAG_COLS}
             FROM risk_tags t
             JOIN events e ON e.id = t.event_id
             JOIN sessions s ON s.id = e.session_id
             WHERE (CAST(?1 AS TEXT) IS NULL OR t.rule_id LIKE CAST(?1 AS TEXT) || '%') AND t.severity >= ?2
               AND (CAST(?5 AS TEXT) IS NULL OR EXISTS (SELECT 1 FROM json_each(t.controls) c
                    WHERE c.value = CAST(?5 AS TEXT) OR c.value LIKE CAST(?5 AS TEXT) || ':%'))
             ORDER BY e.ts DESC, e.seq DESC, t.severity DESC, t.rule_id
             LIMIT ?3 OFFSET ?4"
        ),
        &[
            rule.into(),
            min_severity.unwrap_or(Severity::Info).rank().into(),
            limit.into(),
            offset.into(),
            control.into(),
        ],
        risk_item_row,
    )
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

/// Files by most touches (or most recent with `recent`), optionally filtered
/// by a path substring.
pub fn files(
    db: &dyn Db,
    filter: Option<&str>,
    recent: bool,
    limit: i64,
    offset: i64,
) -> Result<Vec<FileSummary>, Error> {
    let order = if recent {
        "MAX(f.ts) DESC"
    } else {
        "count(*) DESC, MAX(f.ts) DESC"
    };
    rows(
        db,
        &format!(
            // Risk tags are folded to one row per event first, so an event with
            // several findings still counts as one touch.
            "SELECT f.path, count(*), sum(CASE WHEN f.op <> 'read' THEN 1 ELSE 0 END),
                    sum(CASE WHEN f.op = 'read' THEN 1 ELSE 0 END), count(DISTINCT f.session_id), MAX(f.ts),
                    COALESCE(MAX(r.severity), 0)
             FROM file_touches f
             LEFT JOIN (SELECT event_id, MAX(severity) AS severity FROM risk_tags GROUP BY event_id) r
               ON r.event_id = f.event_id
             WHERE CAST(?1 AS TEXT) IS NULL OR instr(lower(f.path), lower(CAST(?1 AS TEXT))) > 0
             GROUP BY f.path ORDER BY {order}, f.path LIMIT ?2 OFFSET ?3"
        ),
        &[filter.into(), limit.into(), offset.into()],
        |r| {
            Ok(FileSummary {
                path: r.text(0)?,
                touches: r.int(1)?,
                edits: r.int(2)?,
                reads: r.int(3)?,
                sessions: r.int(4)?,
                last_ts: r.int(5)?,
                risk_max: Severity::from_rank(r.int(6)?),
            })
        },
    )
}

/// Every touch of one path, newest first.
pub fn file_touches(db: &dyn Db, path: &str, limit: i64) -> Result<Vec<FileTouch>, Error> {
    rows(
        db,
        "SELECT f.event_id, f.session_id, s.title, f.ts, f.op
         FROM file_touches f JOIN sessions s ON s.id = f.session_id
         WHERE f.path = ?1 ORDER BY f.ts DESC, f.event_id LIMIT ?2",
        &[path.into(), limit.into()],
        |r| {
            Ok(FileTouch {
                event_id: r.text(0)?,
                session_id: r.text(1)?,
                session_title: r.opt_text(2)?,
                ts: r.int(3)?,
                op: r.text(4)?,
            })
        },
    )
}

/// Changes whenever anything visible changes (new events, new tags, new or
/// updated sessions). Cheap: three aggregates.
pub fn change_token(db: &dyn Db) -> Result<String, Error> {
    let r = db
        .query_one(
            "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM risk_tags),
                    (SELECT COALESCE(max(updated_at), 0) FROM sessions)",
            &[],
        )?
        .unwrap_or_default();
    Ok(format!("{}:{}:{}", r.int(0)?, r.int(1)?, r.int(2)?))
}

// ---- Security overview (V1 A3) ---------------------------------------------

const LATEST: i64 = 6;

fn finding_group(
    db: &dyn Db,
    since: i64,
    rule_prefix: Option<&str>,
    min: Severity,
) -> Result<FindingGroup, Error> {
    let r = db
        .query_one(
            "SELECT count(*), count(DISTINCT e.session_id)
             FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE e.ts >= ?1 AND t.severity >= ?2
               AND (CAST(?3 AS TEXT) IS NULL OR t.rule_id LIKE CAST(?3 AS TEXT) || '%')",
            &[since.into(), min.rank().into(), rule_prefix.into()],
        )?
        .unwrap_or_default();
    let latest: Vec<RiskItem> = risk_feed(db, rule_prefix, Some(min), None, LATEST * 4, 0)?
        .into_iter()
        .filter(|i| i.ts >= since)
        .take(usize::try_from(LATEST).unwrap_or(6))
        .collect();
    Ok(FindingGroup {
        count: r.int(0)?,
        sessions: r.int(1)?,
        latest,
    })
}

fn first_seen(db: &dyn Db, kind: &str, since: i64) -> Result<Vec<FirstSeen>, Error> {
    rows(
        db,
        "SELECT x.kind, x.value, x.first_seen, x.first_event_id, e.session_id, s.title
         FROM seen_entities x
         LEFT JOIN events e ON e.id = x.first_event_id
         LEFT JOIN sessions s ON s.id = e.session_id
         WHERE x.kind = ?1 AND x.first_seen >= ?2
         ORDER BY x.first_seen DESC, x.value
         LIMIT 20",
        &[kind.into(), since.into()],
        |r| {
            Ok(FirstSeen {
                kind: r.text(0)?,
                value: r.text(1)?,
                first_seen: r.int(2)?,
                event_id: r.opt_text(3)?,
                session_id: r.opt_text(4)?,
                session_title: r.opt_text(5)?,
            })
        },
    )
}

pub fn ledger_stats(db: &dyn Db) -> Result<LedgerStats, Error> {
    let l = db
        .query_one("SELECT count(*), COALESCE(MAX(seq), 0) FROM ledger", &[])?
        .unwrap_or_default();
    let c = db
        .query_one(
            "SELECT count(*), COALESCE(MAX(seq), 0), MAX(created_at) FROM checkpoints",
            &[],
        )?
        .unwrap_or_default();
    Ok(LedgerStats {
        records: l.int(0)?,
        checkpoints: c.int(0)?,
        last_checkpoint_at: c.opt_int(2)?,
        uncovered: (l.int(1)? - c.int(1)?).max(0),
    })
}

/// Everything the security overview shows, since `since` (Unix ms).
pub fn overview(db: &dyn Db, since: i64) -> Result<Overview, Error> {
    let totals = db
        .query_one(
            "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)",
            &[],
        )?
        .unwrap_or_default();
    let with_findings = db
        .query_one(
            "SELECT count(DISTINCT e.session_id) FROM risk_tags t JOIN events e ON e.id = t.event_id WHERE e.ts >= ?1",
            &[since.into()],
        )?
        .unwrap_or_default();
    let mut by_severity = serde_json::Map::new();
    for r in db.query(
        "SELECT t.severity, count(*) FROM risk_tags t JOIN events e ON e.id = t.event_id
         WHERE e.ts >= ?1 GROUP BY t.severity",
        &[since.into()],
    )? {
        by_severity.insert(
            Severity::from_rank(r.int(0)?).as_str().to_owned(),
            r.int(1)?.into(),
        );
    }
    Ok(Overview {
        since,
        sessions: totals.int(0)?,
        sessions_with_findings: with_findings.int(0)?,
        events: totals.int(1)?,
        by_severity: Value::Object(by_severity),
        risky: finding_group(db, since, None, Severity::High)?,
        secrets: finding_group(db, since, Some("secret-read."), Severity::Info)?,
        secret_exposures: finding_group(db, since, Some("secret-exposure."), Severity::Info)?,
        injection: finding_group(db, since, Some("injection."), Severity::Info)?,
        new_domains: first_seen(db, "domain", since)?,
        new_mcp_servers: first_seen(db, "mcp_server", since)?,
        ledger: ledger_stats(db)?,
    })
}

// ---- Causal chain (V1 A4) --------------------------------------------------

/// The causal chain of one event, or `None` if the event doesn't exist.
pub fn event_chain(db: &dyn Db, event_id: &str) -> Result<Option<Chain>, Error> {
    use glassbox_core::chain::{Node, Relation, Step, build};
    let Some(session_id) = db
        .query_one(
            "SELECT session_id FROM events WHERE id = ?1",
            &[event_id.into()],
        )?
        .map(|r| r.text(0))
        .transpose()?
    else {
        return Ok(None);
    };
    let mut rules: HashMap<String, Vec<String>> = HashMap::new();
    for r in db.query(
        "SELECT t.event_id, t.rule_id FROM risk_tags t JOIN events e ON e.id = t.event_id
         WHERE e.session_id = ?1 ORDER BY t.rule_id",
        &[session_id.as_str().into()],
    )? {
        rules.entry(r.text(0)?).or_default().push(r.text(1)?);
    }
    let nodes: Vec<Node> = db
        .query(
            "SELECT id, kind, parent_id, agent_id FROM events WHERE session_id = ?1 ORDER BY ts, seq",
            &[session_id.as_str().into()],
        )?
        .iter()
        .map(|r| {
            let id = r.text(0)?;
            Ok(Node {
                kind: glassbox_core::EventKind::parse(&r.text(1)?).unwrap_or(glassbox_core::EventKind::System),
                parent_id: r.opt_text(2)?,
                agent_id: r.opt_text(3)?,
                rules: rules.remove(&id).unwrap_or_default(),
                id,
            })
        })
        .collect::<Result<_, Error>>()?;
    let Some(target) = nodes.iter().position(|n| n.id == event_id) else {
        return Ok(None);
    };
    let mut steps = build(&nodes, target);
    // Where secrets this event sent were first seen (possibly in another
    // session), oldest first, before everything else.
    if let Some(flow) = crate::secrets::flow(db, event_id)? {
        let mut extra: Vec<Step> = Vec::new();
        for s in flow.sources {
            let why = format!(
                "Where the agent first saw the {} secret this event sends.",
                s.kind
            );
            if let Some(x) = steps.iter_mut().find(|x| x.event_id == s.event_id) {
                x.relation = Relation::SecretSource;
                x.why = why;
                continue;
            }
            if extra.iter().any(|x| x.event_id == s.event_id) {
                continue;
            }
            extra.push(Step {
                event_id: s.event_id,
                relation: Relation::SecretSource,
                why,
            });
        }
        extra.append(&mut steps);
        steps = extra;
    }
    let ids: Vec<DbValue> = steps.iter().map(|s| s.event_id.as_str().into()).collect();
    let mut events = rows(
        db,
        &format!(
            "SELECT {EVENT_COLS} FROM events WHERE id IN ({})",
            crate::db::placeholders(1, ids.len())
        ),
        &ids,
        event_row,
    )?;
    attach_risks(db, &session_id, &mut events)?;
    let mut by_id: HashMap<String, EventView> =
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

pub fn inventory(db: &dyn Db) -> Result<Inventory, Error> {
    let servers = rows(
        db,
        "SELECT agent, server, version, first_seen, last_seen, first_event_id FROM mcp_servers
         ORDER BY first_seen DESC, server",
        &[],
        |r| {
            Ok(ServerEntry {
                agent: r.text(0)?,
                server: r.text(1)?,
                version: r.opt_text(2)?,
                first_seen: r.int(3)?,
                last_seen: r.int(4)?,
                first_event_id: r.opt_text(5)?,
            })
        },
    )?;
    let tools = rows(
        db,
        "SELECT agent, server, name, uses, description, first_seen, last_seen, changed_at FROM tools
         ORDER BY CASE WHEN server = '' THEN 1 ELSE 0 END, server, uses DESC, name",
        &[],
        |r| {
            Ok(ToolEntry {
                agent: r.text(0)?,
                server: r.text(1)?,
                name: r.text(2)?,
                uses: r.int(3)?,
                description: r.opt_text(4)?,
                first_seen: r.int(5)?,
                last_seen: r.int(6)?,
                changed_at: r.opt_int(7)?,
            })
        },
    )?;
    let changes = rows(
        db,
        "SELECT c.ts, c.agent, c.server, c.tool, c.change, c.old_value, c.new_value, c.event_id, e.session_id
         FROM inventory_changes c LEFT JOIN events e ON e.id = c.event_id
         ORDER BY c.ts DESC, c.id DESC LIMIT 200",
        &[],
        |r| {
            Ok(InventoryChangeEntry {
                ts: r.int(0)?,
                agent: r.text(1)?,
                server: r.text(2)?,
                tool: r.opt_text(3)?,
                change: r.text(4)?,
                old_value: r.opt_text(5)?,
                new_value: r.opt_text(6)?,
                event_id: r.opt_text(7)?,
                session_id: r.opt_text(8)?,
            })
        },
    )?;
    Ok(Inventory {
        servers,
        tools,
        changes,
    })
}

/// `(event id, raw record blob hash)` for one session's events (raw exports
/// on the local machine only).
pub fn raw_record_blobs(db: &dyn Db, session_id: &str) -> Result<Vec<(String, String)>, Error> {
    rows(
        db,
        "SELECT id, raw_blob FROM events WHERE session_id = ?1 AND raw_blob IS NOT NULL ORDER BY id",
        &[session_id.into()],
        |r| Ok((r.text(0)?, r.text(1)?)),
    )
}
