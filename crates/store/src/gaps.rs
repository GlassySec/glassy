//! Enforcement gaps (Phase C, C4b): tool calls that ran without a
//! pre-execution decision while glassbox's hooks were installed.
//!
//! glassbox reads the agent's transcript anyway, so it can check, per tool
//! call, that the hook saw the call before it ran. While Claude Code's hooks
//! are installed (`hook_installed` until `hook_uninstalled` integrity
//! events, written by `glassbox install` and `setup`), every transcript
//! tool call that ran should have a `hooked_calls` row. One without is an
//! `integrity.enforcement_gap` finding on that exact event; a session where
//! the hook saw nothing at all gets one `integrity.unhooked_session` finding
//! (on its first such call) instead of one per call.
//!
//! Only Claude Code for now: the other agents' hook payloads aren't yet
//! confirmed to carry the transcript's call ids.
//!
//! Calls that failed (an error result) never ran, so they aren't gaps.
//! Calls younger than the grace period wait for the hook's spool line.

use rusqlite::{Connection, params};

use crate::Error;
use crate::risk::{SESSION_RISK_SQL, meta, set_meta};

pub const GAP_RULE: &str = "integrity.enforcement_gap";
pub const UNHOOKED_RULE: &str = "integrity.unhooked_session";
/// Events (by rowid) up to here have been judged.
pub(crate) const META_GAPS: &str = "gaps_checked_rowid";
/// How long a call waits for its hook line before it can be a gap.
pub const GRACE_MS: i64 = 60_000;

const AGENT: &str = "claude-code";

/// Install intervals `[from, to)` for an agent's hooks.
fn intervals(conn: &Connection, agent: &str) -> Result<Vec<(i64, i64)>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT ts, kind FROM integrity_events
         WHERE agent = ?1 AND kind IN ('hook_installed', 'hook_uninstalled') ORDER BY ts, rowid",
    )?;
    let rows = stmt
        .query_map([agent], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    let mut open: Option<i64> = None;
    for (ts, kind) in rows {
        match (kind.as_str(), open) {
            ("hook_installed", None) => open = Some(ts),
            ("hook_uninstalled", Some(from)) => {
                out.push((from, ts));
                open = None;
            }
            _ => {}
        }
    }
    if let Some(from) = open {
        out.push((from, i64::MAX));
    }
    Ok(out)
}

fn tag(
    conn: &Connection,
    event_id: &str,
    rule: &str,
    severity: glassbox_core::Severity,
    title: &str,
    explanation: &str,
) -> Result<(), Error> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO risk_tags (event_id, rule_id, severity, title, explanation, heuristic, controls)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, '[]')",
    )?
    .execute(params![event_id, rule, severity.rank(), title, explanation])?;
    conn.prepare_cached("UPDATE events SET risk_max = max(risk_max, ?2) WHERE id = ?1")?
        .execute(params![event_id, severity.rank()])?;
    Ok(())
}

/// Judge the tool calls imported since the last check. Returns the number
/// of new findings.
pub(crate) fn check(conn: &Connection, now: i64, grace_ms: i64) -> Result<u64, Error> {
    let since: i64 = meta(conn, META_GAPS)?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let max_rowid: i64 = conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM events", [], |r| {
        r.get(0)
    })?;
    if max_rowid <= since {
        return Ok(0);
    }
    let until = now.saturating_sub(grace_ms);
    let installed = intervals(conn, AGENT)?;
    let kinds = crate::ingest::ACTION_KINDS
        .iter()
        .map(|k| format!("'{}'", k.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    type Row = (i64, String, String, i64, bool);
    let rows: Vec<Row> = conn
        .prepare(&format!(
            "SELECT e.rowid, e.id, e.session_id, e.ts,
                    EXISTS (SELECT 1 FROM hooked_calls h
                            WHERE h.session_id = e.session_id AND h.tool_use_id = e.tool_use_id)
             FROM events e JOIN sessions s ON s.id = e.session_id
             WHERE e.rowid > ?1 AND s.agent = ?2 AND e.tool_use_id IS NOT NULL
               AND e.kind IN ({kinds})
               AND NOT EXISTS (SELECT 1 FROM events r
                               WHERE r.session_id = e.session_id AND r.tool_use_id = e.tool_use_id
                                 AND r.kind = 'tool_result' AND r.is_error = 1)
             ORDER BY e.rowid"
        ))?
        .query_map(params![since, AGENT], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;
    // Calls still inside the grace period hold the watermark back.
    let mut watermark = max_rowid;
    let mut found = 0u64;
    let mut sessions = std::collections::BTreeSet::new();
    for (rowid, id, session, ts, hooked) in rows {
        if ts > until && ts <= now.saturating_add(3_600_000) {
            watermark = watermark.min(rowid - 1);
            continue;
        }
        if hooked || !installed.iter().any(|(a, b)| (*a..*b).contains(&ts)) {
            continue;
        }
        let any_hooked: bool = conn
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM hooked_calls WHERE session_id = ?1)")?
            .query_row([&session], |r| r.get(0))?;
        if any_hooked {
            tag(
                conn,
                &id,
                GAP_RULE,
                glassbox_core::Severity::High,
                "Tool call ran without a glassbox decision",
                "glassbox's hooks were installed, but the hook never saw this call before it ran, so no policy decided it. The hook may have been removed, switched off or bypassed for this call; run `glassbox doctor`.",
            )?;
        } else {
            let already: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM risk_tags t JOIN events e ON e.id = t.event_id
                                    WHERE e.session_id = ?1 AND t.rule_id = ?2)",
                )?
                .query_row(params![session, UNHOOKED_RULE], |r| r.get(0))?;
            if already {
                continue;
            }
            tag(
                conn,
                &id,
                UNHOOKED_RULE,
                glassbox_core::Severity::Medium,
                "Session ran without glassbox's hooks",
                "glassbox's hooks were installed, but they saw nothing from this session, so no policy decided its tool calls. The session may have started before the install (agents load hooks at startup), or the hooks were switched off; run `glassbox doctor`.",
            )?;
        }
        found += 1;
        sessions.insert(session);
    }
    for s in sessions {
        conn.prepare_cached(SESSION_RISK_SQL)?.execute([&s])?;
    }
    set_meta(conn, META_GAPS, &watermark.to_string())?;
    Ok(found)
}
