//! Backfill of the event model v2 fields (trace/span ids, surface, context)
//! for events stored before migration 0005.
//!
//! Every field is derived deterministically from stored columns, so this is
//! idempotent. It runs once per database: completion is recorded in `meta`
//! (`event_model` = 2), so later opens cost one primary-key lookup.

use helmlock_core::EventKind;
use helmlock_core::trace;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::Error;

const BATCH: i64 = 5_000;
/// Marker stored in `meta.event_model` once the backfill completed.
const MODEL: &str = "2";

/// Fill in missing v2 fields. Returns how many events were updated.
pub(crate) fn backfill(conn: &Connection) -> Result<u64, Error> {
    let done: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'event_model'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if done.as_deref() == Some(MODEL) {
        return Ok(0);
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let r = run(conn).and_then(|n| {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('event_model', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [MODEL],
        )?;
        Ok(n)
    });
    match r {
        Ok(n) => {
            conn.execute_batch("COMMIT")?;
            Ok(n)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

type Row = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn run(conn: &Connection) -> Result<u64, Error> {
    let mut total = 0u64;
    loop {
        let rows: Vec<Row> = conn
            .prepare_cached(
                "SELECT id, session_id, kind, parent_id, prompt_id, input_preview, output_preview
                 FROM events WHERE span_id IS NULL LIMIT ?1",
            )?
            .query_map([BATCH], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        if rows.is_empty() {
            return Ok(total);
        }
        for (id, session_id, kind, parent_id, prompt_id, input, output) in rows {
            // Unknown kinds can't come from this version; treat as system.
            let kind = EventKind::parse(&kind).unwrap_or(EventKind::System);
            let input: Option<Value> = input.and_then(|p| serde_json::from_str(&p).ok());
            let context = trace::context_of(kind, input.as_ref(), output.as_deref())
                .map(|c| crate::ingest::make_preview_json(&c.to_string()));
            conn.prepare_cached(
                "UPDATE events SET trace_id = ?2, span_id = ?3, parent_span_id = ?4,
                   surface = ?5, context = COALESCE(context, ?6)
                 WHERE id = ?1",
            )?
            .execute(params![
                id,
                trace::trace_id(&session_id),
                trace::span_id(&id),
                trace::parent_span_id(
                    &session_id,
                    kind,
                    parent_id.as_deref(),
                    prompt_id.as_deref()
                ),
                trace::surface_of(kind).as_str(),
                context,
            ])?;
            total += 1;
        }
    }
}
