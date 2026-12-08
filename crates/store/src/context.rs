//! Session context at import (Phase C, C2): the same view the hook builds,
//! from stored events, so provenance rules flag in imported history too
//! (and the simulator can replay them later).
//!
//! The session's earlier events are folded with the hook's own fold
//! (`core::context`), from their stored previews. Secrets come from the
//! store's sightings (the event's secret flow), not from the fold, since
//! stored previews are redacted. Built only for events where a provenance
//! rule's other conditions already match ([`RuleSet::wants_context`]).

use glassbox_core::context::{ContactKind, ContextEvent, ContextView, SentSecret, SessionContext};
use glassbox_core::model::EventKind;
use glassbox_core::risk::RiskInput;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::Error;

/// Events of a session before `ts`, in order: prompts and tool calls (with
/// their results' output).
type Row = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn parse_input(preview: Option<String>) -> Option<Value> {
    preview.map(|t| serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// The view for the stored event `event_id` (at `ts`), whose rule input is
/// `input`.
pub(crate) fn view(
    conn: &Connection,
    event_id: &str,
    ts: i64,
    input: &RiskInput<'_>,
) -> Result<ContextView, Error> {
    let Some((session, project, seq)): Option<(String, Option<String>, i64)> = conn
        .prepare_cached(
            "SELECT e.session_id, s.project_path, e.seq FROM events e JOIN sessions s ON s.id = e.session_id
             WHERE e.id = ?1",
        )?
        .query_row([event_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?
    else {
        return Ok(ContextView::default());
    };
    let rows: Vec<Row> = conn
        .prepare_cached(
            "SELECT c.kind, c.tool_name, c.input_preview, c.text_preview, c.file_path,
                    (SELECT r.output_preview FROM events r
                     WHERE r.session_id = c.session_id AND r.tool_use_id = c.tool_use_id
                       AND r.kind = 'tool_result' AND r.is_error = 0 LIMIT 1)
             FROM events c
             WHERE c.session_id = ?1 AND c.kind <> 'tool_result' AND c.id <> ?2
               AND (c.ts < ?3 OR (c.ts = ?3 AND c.seq < ?4))
             ORDER BY c.ts, c.seq",
        )?
        .query_map(params![session, event_id, ts, seq], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    let mut ctx = SessionContext::default();
    for (kind, tool, input_preview, text, file, output) in rows {
        let Some(kind) = EventKind::parse(&kind) else {
            continue;
        };
        if !(kind == EventKind::UserPrompt || kind.is_tool_call()) {
            continue;
        }
        let input = parse_input(input_preview);
        ctx.fold(
            &ContextEvent {
                kind: Some(kind),
                tool_name: tool.as_deref(),
                input: input.as_ref(),
                output: output.as_deref(),
                prompt: text.as_deref(),
                file_path: file.as_deref(),
                project: project.as_deref(),
            },
            None,
        );
    }
    let action = ContextEvent {
        kind: Some(input.kind),
        tool_name: input.tool_name,
        input: input.input,
        file_path: input.file_path,
        project: input.project_path,
        ..ContextEvent::default()
    };
    let contacted_ever = |kind: ContactKind, value: &str| -> bool {
        let kind = match kind {
            ContactKind::Domain => "domain",
            ContactKind::McpServer => "mcp_server",
        };
        conn.prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM seen_entities
                            WHERE kind = ?1 AND value = ?2 AND first_seen < ?3)",
        )
        .and_then(|mut s| s.query_row(params![kind, value, ts], |r| r.get::<_, bool>(0)))
        .unwrap_or(true)
    };
    let mut view = ContextView::build(&ctx, &action, None, &[], &|_| None, &contacted_ever);
    // Secrets: the store's own sightings (fingerprinted under its key).
    if let Some(flow) = input.secret_flow {
        view.sent = flow
            .sources
            .iter()
            .map(|s| SentSecret {
                kind: s.kind.clone(),
                fingerprint: String::new(),
                seen: Some(s.event_kind.replace('_', " ")),
            })
            .collect();
    }
    Ok(view)
}
