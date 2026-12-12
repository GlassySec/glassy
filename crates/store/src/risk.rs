//! Applying the risk engine at write time, and keeping stored data in step
//! with the current rules and redaction patterns.

use helmlock_core::preview::{make_preview, redact};
use helmlock_core::redact::REDACTION_VERSION;
use helmlock_core::risk::{RiskInput, RuleSet, Seen};
use helmlock_core::{EventKind, Severity};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::Error;

const META_RULES: &str = "risk_rules_fingerprint";
const META_REDACTION: &str = "redaction_version";
const META_FTS: &str = "fts_version";

/// `seen_entities`-backed state for "first time" rules.
pub(crate) struct StoreSeen<'c> {
    pub conn: &'c Connection,
    pub ts: i64,
    pub event_id: String,
}

impl Seen for StoreSeen<'_> {
    fn first_sighting(&mut self, kind: &str, value: &str) -> bool {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO seen_entities (kind, value, first_seen, first_event_id)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .and_then(|mut s| s.execute(params![kind, value, self.ts, self.event_id]))
            .map(|n| n == 1)
            .unwrap_or(false)
    }
}

/// Evaluate the rules for one stored event and write its tags and
/// `risk_max`. Returns the highest severity.
pub(crate) fn tag_event(
    conn: &Connection,
    rules: &RuleSet,
    input: &RiskInput<'_>,
    event_id: &str,
    ts: i64,
) -> Result<Severity, Error> {
    // Provenance rules (C2): build the session's context only when one of
    // them matches on its other conditions.
    let view = if input.context.is_none() && rules.wants_context(input) {
        Some(crate::context::view(conn, event_id, ts, input)?)
    } else {
        None
    };
    let input = &RiskInput {
        context: view.as_ref().or(input.context),
        ..*input
    };
    let mut seen = StoreSeen {
        conn,
        ts,
        event_id: event_id.to_owned(),
    };
    let tags = rules.evaluate(input, &mut seen);
    let max = tags.iter().map(|t| t.severity).max().unwrap_or_default();
    for t in &tags {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO risk_tags (event_id, rule_id, severity, title, explanation, owasp_id, heuristic, controls, confidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?
        .execute(params![
            event_id,
            t.rule_id,
            t.severity.rank(),
            t.title,
            t.explanation,
            t.owasp_id,
            t.heuristic,
            serde_json::to_string(&t.controls)?,
            t.confidence.map(|c| c.as_str())
        ])?;
    }
    if max != Severity::None {
        conn.prepare_cached("UPDATE events SET risk_max = max(risk_max, ?2) WHERE id = ?1")?
            .execute(params![event_id, max.rank()])?;
    }
    Ok(max)
}

/// SQL refreshing a session's `risk_max` and `risk_counts` (events per
/// highest severity, e.g. `{"high": 2, "low": 5}`).
pub(crate) const SESSION_RISK_SQL: &str = "UPDATE sessions SET
    risk_max = (SELECT COALESCE(MAX(risk_max), 0) FROM events WHERE session_id = ?1),
    risk_counts = (SELECT COALESCE(json_group_object(sev, n), '{}') FROM (
        SELECT CASE risk_max WHEN 1 THEN 'info' WHEN 2 THEN 'low' WHEN 3 THEN 'medium'
                             WHEN 4 THEN 'high' WHEN 5 THEN 'critical' END AS sev, count(*) AS n
        FROM events WHERE session_id = ?1 AND risk_max > 0 GROUP BY risk_max))
    WHERE id = ?1";

pub(crate) fn meta(conn: &Connection, key: &str) -> Result<Option<String>, Error> {
    Ok(conn
        .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
        .query_row([key], |r| r.get(0))
        .optional()?)
}

pub(crate) fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<(), Error> {
    conn.prepare_cached("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value")?
        .execute([key, value])?;
    Ok(())
}

/// What [`refresh`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Refresh {
    pub reredacted: bool,
    pub reindexed: bool,
    pub retagged: Option<u64>,
}

/// Bring stored previews and risk tags up to date with the current redaction
/// patterns and rules. Cheap when nothing changed (two meta reads).
pub(crate) fn refresh(conn: &Connection, rules: &RuleSet) -> Result<Refresh, Error> {
    let mut done = Refresh::default();
    let want_redaction = REDACTION_VERSION.to_string();
    if meta(conn, META_REDACTION)?.as_deref() != Some(want_redaction.as_str()) {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let r = reredact_all(conn).and_then(|_| set_meta(conn, META_REDACTION, &want_redaction));
        finish(conn, r)?;
        done.reredacted = true;
    }
    let want_fts = crate::search::FTS_VERSION.to_string();
    if done.reredacted || meta(conn, META_FTS)?.as_deref() != Some(want_fts.as_str()) {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let r = crate::search::rebuild(conn).and_then(|_| set_meta(conn, META_FTS, &want_fts));
        finish(conn, r)?;
        done.reindexed = true;
    }
    if meta(conn, META_RULES)?.as_deref() != Some(rules.fingerprint()) {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let r = retag_all(conn, rules).and_then(|n| {
            set_meta(conn, META_RULES, rules.fingerprint())?;
            Ok(n)
        });
        done.retagged = Some(finish(conn, r)?);
    }
    Ok(done)
}

fn finish<T>(conn: &Connection, r: Result<T, Error>) -> Result<T, Error> {
    match r {
        Ok(v) => {
            conn.execute_batch("COMMIT")?;
            Ok(v)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Re-run redaction over stored previews (it's idempotent). Truncated
/// previews are re-made from their full blob so redaction still runs before
/// truncation.
fn reredact_all(conn: &Connection) -> Result<(), Error> {
    // id, text, input, output, output_blob, file_change
    type Row = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = conn
        .prepare("SELECT id, text_preview, input_preview, output_preview, output_blob, file_change FROM events")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
        .collect::<Result<_, _>>()?;
    for (id, text, input, output, output_blob, file_change) in rows {
        let red = |s: Option<String>| s.map(|s| redact(&s).into_owned());
        let output = match output_blob
            .as_deref()
            .map(|h| crate::ingest::read_blob(conn, h))
            .transpose()?
        {
            Some(Some(full)) => Some(make_preview(&String::from_utf8_lossy(&full)).0),
            _ => red(output),
        };
        conn.prepare_cached(
            "UPDATE events SET text_preview = ?2, input_preview = ?3, output_preview = ?4, file_change = ?5 WHERE id = ?1",
        )?
        .execute(params![id, red(text), red(input), output, red(file_change)])?;
    }
    Ok(())
}

/// Drop all tags and "first seen" state and evaluate every event again, in
/// time order. Returns the number of events that carry a tag.
fn retag_all(conn: &Connection, rules: &RuleSet) -> Result<u64, Error> {
    conn.execute_batch(
        "DELETE FROM risk_tags; DELETE FROM seen_entities; UPDATE events SET risk_max = 0 WHERE risk_max <> 0;
         DELETE FROM meta WHERE key = 'gaps_checked_rowid';",
    )?;
    type Row = (
        String,
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = conn
        .prepare(
            "SELECT e.id, e.ts, e.kind, e.tool_name, e.input_preview, e.input_blob, e.file_path,
                    e.output_preview, s.project_path
             FROM events e JOIN sessions s ON s.id = e.session_id
             ORDER BY e.ts, e.seq",
        )?
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    let mut tagged = 0;
    for (id, ts, kind, tool, input_preview, input_blob, file_path, output, project) in rows {
        let Some(kind) = EventKind::parse(&kind) else {
            continue;
        };
        // Prefer the full input when the preview was cut.
        let input_text = match input_blob.as_deref() {
            Some(h) => {
                crate::ingest::read_blob(conn, h)?.map(|b| String::from_utf8_lossy(&b).into_owned())
            }
            None => input_preview,
        };
        let flow = crate::secrets::flow(conn, &id)?;
        let changes = crate::inventory::changes_for(conn, &id)?;
        let input: Option<Value> =
            input_text.map(|t| serde_json::from_str(&t).unwrap_or(Value::String(t)));
        let ri = RiskInput {
            kind,
            tool_name: tool.as_deref(),
            input: input.as_ref(),
            file_path: file_path.as_deref(),
            output: output.as_deref(),
            project_path: project.as_deref(),
            secret_flow: flow.as_ref(),
            inventory_changes: &changes,
            context: None,
        };
        if tag_event(conn, rules, &ri, &id, ts)? != Severity::None {
            tagged += 1;
        }
    }
    let sessions: Vec<String> = conn
        .prepare("SELECT id FROM sessions")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for s in sessions {
        conn.prepare_cached(SESSION_RISK_SQL)?.execute([s])?;
    }
    Ok(tagged)
}

/// Evaluate the rules for one stored event, from its stored columns (used
/// after a merge, when the row knows more than either source alone). Tags
/// accumulate; nothing is removed.
pub(crate) fn tag_stored(
    conn: &Connection,
    rules: &RuleSet,
    event_id: &str,
) -> Result<Severity, Error> {
    type Row = (
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT e.ts, e.kind, e.tool_name, e.input_preview, e.input_blob, e.file_path, e.output_preview, s.project_path
             FROM events e JOIN sessions s ON s.id = e.session_id WHERE e.id = ?1",
        )?
        .query_row([event_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })
        .optional()?;
    let Some((ts, kind, tool, input_preview, input_blob, file_path, output, project)) = row else {
        return Ok(Severity::None);
    };
    let Some(kind) = EventKind::parse(&kind) else {
        return Ok(Severity::None);
    };
    let input_text = match input_blob.as_deref() {
        Some(h) => {
            crate::ingest::read_blob(conn, h)?.map(|b| String::from_utf8_lossy(&b).into_owned())
        }
        None => input_preview,
    };
    let flow = crate::secrets::flow(conn, event_id)?;
    let changes = crate::inventory::changes_for(conn, event_id)?;
    let input: Option<Value> =
        input_text.map(|t| serde_json::from_str(&t).unwrap_or(Value::String(t)));
    let ri = RiskInput {
        kind,
        tool_name: tool.as_deref(),
        input: input.as_ref(),
        file_path: file_path.as_deref(),
        output: output.as_deref(),
        project_path: project.as_deref(),
        secret_flow: flow.as_ref(),
        inventory_changes: &changes,
        context: None,
    };
    tag_event(conn, rules, &ri, event_id, ts)
}
