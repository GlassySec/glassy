//! Sync from a laptop to a team server (V1 B4).
//!
//! **Client** ([`collect`]): reads the local SQLite store from a saved
//! [`Cursor`] and builds a [`Batch`]. Being offline loses nothing: the next
//! run continues from the cursor.
//! - Raw records never leave the laptop (DECISIONS #104).
//! - Previews are already redacted.
//! - Full tool outputs are redacted here, re-addressed by the hash of the
//!   redacted text, and sent as text. Binary outputs aren't sent.
//!
//! **Server** ([`ingest`]): validates every table and column against an
//! allowlist and the org schema, stamps sessions with the uploading user,
//! and refuses rows aimed at another user's sessions. It checks each blob's
//! hash, encrypts blobs with the org key, and upserts idempotently, so
//! resending a batch is harmless (at-least-once delivery).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use glassbox_core::ids::sha256_hex;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::db::{Db, Value};
use crate::pg::{ENC_PREFIX, PgDb};
use crate::{Error, search};

/// Events per batch.
pub const BATCH_EVENTS: i64 = 500;
/// Largest full output sent (after redaction); larger ones keep only the
/// preview.
pub const MAX_SYNC_BLOB: usize = 4 * 1024 * 1024;
/// Rows a server accepts in one batch.
pub const MAX_BATCH_ROWS: usize = 20_000;

/// Where the last sync stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// Highest local `events.rowid` sent.
    pub events_rowid: i64,
    /// Highest `sessions.updated_at` sent.
    pub sessions_updated_at: i64,
    /// Highest first/last-seen time of inventory rows sent.
    pub inventory_ts: i64,
    /// Highest local ledger `seq` sent.
    #[serde(default)]
    pub ledger_seq: i64,
    /// Highest local `rowid` sent, per receipt table (C8a).
    #[serde(default)]
    pub decisions_rowid: i64,
    #[serde(default)]
    pub approvals_rowid: i64,
    #[serde(default)]
    pub integrity_rowid: i64,
    /// Highest checkpoint `seq` sent (C8a).
    #[serde(default)]
    pub checkpoint_seq: i64,
}

/// One upload: rows per table, and redacted full outputs by hash.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Batch {
    pub tables: BTreeMap<String, Vec<Map<String, Json>>>,
    pub blobs: BTreeMap<String, String>,
    /// This device's ledger records, in order (hashes and ids, no content).
    #[serde(default)]
    pub ledger: Vec<LedgerRow>,
    /// Enforcement receipts (decisions, approvals, integrity events), as
    /// the laptop's views of them (C8a). Text fields are redacted summaries.
    #[serde(default)]
    pub receipts: Vec<ReceiptRow>,
    /// The device's checkpoint key (hex Ed25519), pinned by the server on
    /// first sight (C8a).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Signed checkpoint bodies covering records already sent (C8a).
    #[serde(default)]
    pub checkpoints: Vec<String>,
}

/// One receipt row: its table and its allowlisted columns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceiptRow {
    pub kind: String,
    pub row: Map<String, Json>,
}

/// Receipt tables a laptop may send, and their columns.
const RECEIPT_COLUMNS: &[(&str, &[&str])] = &[
    (
        "decisions",
        &[
            "id",
            "tool_use_id",
            "session_id",
            "agent",
            "ts",
            "phase",
            "decision",
            "enforced",
            "kind",
            "tool_name",
            "summary",
            "rules",
            "message",
            "policy_fingerprint",
            "policy_source",
            "paused",
            "fail_mode",
            "fail_reason",
            "latency_us",
            "signed",
            "receipt_hash",
        ],
    ),
    (
        "approvals",
        &[
            "id",
            "approval_id",
            "ts",
            "step",
            "agent",
            "session_id",
            "decision_id",
            "summary",
            "verdict",
            "scope",
            "channel",
            "answer_ms",
            "suspicious",
            "signed",
            "receipt_hash",
        ],
    ),
    (
        "integrity_events",
        &[
            "id",
            "ts",
            "kind",
            "agent",
            "session_id",
            "detail",
            "receipt_hash",
        ],
    ),
];

/// Receipts per batch, per table.
const BATCH_RECEIPTS: i64 = 2000;
/// Largest receipt row or checkpoint body accepted.
const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// One ledger record as the laptop chained it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRow {
    pub seq: i64,
    pub ts: i64,
    pub source: String,
    /// The canonical (JCS) record text that was hashed.
    pub record: String,
    pub prev_hash: String,
    pub hash: String,
}

impl Batch {
    pub fn rows(&self) -> usize {
        self.tables.values().map(Vec::len).sum::<usize>()
            + self.ledger.len()
            + self.receipts.len()
            + self.checkpoints.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows() == 0
    }
}

/// Columns a laptop may send, per table (anything else is refused).
const COLUMNS: &[(&str, &[&str])] = &[
    (
        "sessions",
        &[
            "id",
            "agent",
            "project_path",
            "git_repo",
            "git_branch",
            "title",
            "started_at",
            "ended_at",
            "models",
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
            "cost_usd",
            "action_count",
            "files_changed",
            "risk_max",
            "risk_counts",
            "updated_at",
        ],
    ),
    (
        "events",
        &[
            "id",
            "dedupe_key",
            "session_id",
            "parent_id",
            "agent_id",
            "seq",
            "ts",
            "kind",
            "tool_name",
            "tool_use_id",
            "prompt_id",
            "text_preview",
            "input_preview",
            "input_blob",
            "output_preview",
            "output_blob",
            "output_bytes",
            "output_truncated",
            "exit_code",
            "exit_code_origin",
            "is_error",
            "duration_ms",
            "model",
            "file_path",
            "file_change",
            "sources",
            "risk_max",
            "trace_id",
            "span_id",
            "parent_span_id",
            "surface",
            "context",
        ],
    ),
    (
        "risk_tags",
        &[
            "event_id",
            "rule_id",
            "severity",
            "title",
            "explanation",
            "owasp_id",
            "heuristic",
            "controls",
            "confidence",
        ],
    ),
    (
        "file_touches",
        &["session_id", "event_id", "path", "op", "ts"],
    ),
    (
        "message_usage",
        &[
            "session_id",
            "message_id",
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
        ],
    ),
    (
        "secret_sightings",
        &[
            "fingerprint",
            "kind",
            "event_id",
            "session_id",
            "direction",
            "channel",
            "ts",
        ],
    ),
    (
        "seen_entities",
        &["kind", "value", "first_seen", "first_event_id"],
    ),
    (
        "mcp_servers",
        &[
            "agent",
            "server",
            "version",
            "first_seen",
            "last_seen",
            "first_event_id",
        ],
    ),
    (
        "tools",
        &[
            "agent",
            "server",
            "name",
            "uses",
            "description",
            "description_hash",
            "first_seen",
            "last_seen",
            "changed_at",
            "first_event_id",
        ],
    ),
    (
        "inventory_changes",
        &[
            "ts",
            "agent",
            "server",
            "tool",
            "change",
            "old_value",
            "new_value",
            "event_id",
        ],
    ),
];

fn columns(table: &str) -> Option<&'static [&'static str]> {
    COLUMNS.iter().find(|(t, _)| *t == table).map(|(_, c)| *c)
}

fn to_json(v: &Value) -> Json {
    match v {
        Value::Null | Value::Blob(_) => Json::Null,
        Value::Int(n) => Json::from(*n),
        Value::Real(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        Value::Text(s) => Json::String(s.clone()),
    }
}

fn from_json(v: &Json) -> Result<Value, Error> {
    Ok(match v {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Int(i64::from(*b)),
        Json::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Real(n.as_f64().unwrap_or(0.0)),
        },
        Json::String(s) => Value::Text(s.clone()),
        _ => return Err(Error::Db("sync: nested values are not allowed".into())),
    })
}

/// Rows of `table` (allowlisted columns) matching `where_sql`.
fn rows(
    conn: &Connection,
    table: &str,
    where_sql: &str,
    params: &[Value],
) -> Result<Vec<Map<String, Json>>, Error> {
    let cols = columns(table).ok_or_else(|| Error::Db(format!("sync: unknown table {table}")))?;
    let sql = format!("SELECT {} FROM {table} {where_sql}", cols.join(", "));
    Ok(Db::query(conn, &sql, params)?
        .into_iter()
        .map(|r| {
            cols.iter()
                .zip(r.0.iter())
                .map(|(c, v)| ((*c).to_owned(), to_json(v)))
                .collect()
        })
        .collect())
}

/// Redact a full output for upload: `Some((hash, text))`, or `None` if it's
/// binary, too large, or missing.
fn redacted_blob(conn: &Connection, hash: &str) -> Result<Option<(String, String)>, Error> {
    let Some(bytes) = crate::ingest::read_blob(conn, hash)? else {
        return Ok(None);
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(None);
    };
    let red = glassbox_core::redact::redact(&text).into_owned();
    if red.len() > MAX_SYNC_BLOB {
        return Ok(None);
    }
    Ok(Some((sha256_hex(red.as_bytes()), red)))
}

/// The next batch after `cursor`, and the cursor to save once the server
/// has accepted it.
pub fn collect(conn: &Connection, cursor: &Cursor) -> Result<(Batch, Cursor), Error> {
    let mut b = Batch::default();
    let mut next = cursor.clone();

    // Events, in local insertion order.
    let ev_rows: Vec<(i64, String)> = Db::query(
        conn,
        "SELECT rowid, id FROM events WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        &[cursor.events_rowid.into(), BATCH_EVENTS.into()],
    )?
    .into_iter()
    .map(|r| Ok((r.int(0)?, r.text(1)?)))
    .collect::<Result<_, Error>>()?;
    if let Some((last, _)) = ev_rows.last() {
        next.events_rowid = *last;
    }
    let ids: Vec<Value> = ev_rows.iter().map(|(_, id)| id.clone().into()).collect();
    let mut sessions: BTreeSet<String> = BTreeSet::new();
    if !ids.is_empty() {
        let inl = crate::db::placeholders(1, ids.len());
        let mut events = rows(conn, "events", &format!("WHERE id IN ({inl})"), &ids)?;
        for e in &mut events {
            if let Some(s) = e.get("session_id").and_then(Json::as_str) {
                sessions.insert(s.to_owned());
            }
            for col in ["input_blob", "output_blob"] {
                let new = match e.get(col).and_then(Json::as_str) {
                    Some(h) => match redacted_blob(conn, h)? {
                        Some((hash, text)) => {
                            b.blobs.insert(hash.clone(), text);
                            Json::String(hash)
                        }
                        None => Json::Null,
                    },
                    None => Json::Null,
                };
                e.insert(col.to_owned(), new);
            }
        }
        b.tables.insert("events".into(), events);
        for t in ["risk_tags", "file_touches", "secret_sightings"] {
            b.tables.insert(
                t.into(),
                rows(conn, t, &format!("WHERE event_id IN ({inl})"), &ids)?,
            );
        }
    }

    // Sessions: those the events belong to, and any updated since.
    let updated: Vec<(String, i64)> = Db::query(
        conn,
        "SELECT id, updated_at FROM sessions WHERE updated_at > ?1 ORDER BY updated_at LIMIT 5000",
        &[cursor.sessions_updated_at.into()],
    )?
    .into_iter()
    .map(|r| Ok((r.text(0)?, r.int(1)?)))
    .collect::<Result<_, Error>>()?;
    if let Some(max) = updated.iter().map(|(_, t)| *t).max() {
        next.sessions_updated_at = max;
    }
    sessions.extend(updated.into_iter().map(|(id, _)| id));
    if !sessions.is_empty() {
        let sids: Vec<Value> = sessions.iter().map(|s| s.clone().into()).collect();
        let inl = crate::db::placeholders(1, sids.len());
        b.tables.insert(
            "sessions".into(),
            rows(conn, "sessions", &format!("WHERE id IN ({inl})"), &sids)?,
        );
        b.tables.insert(
            "message_usage".into(),
            rows(
                conn,
                "message_usage",
                &format!("WHERE session_id IN ({inl})"),
                &sids,
            )?,
        );
    }

    // Inventory seen or changed since the last sync.
    let since: Value = cursor.inventory_ts.into();
    for (t, col) in [
        ("seen_entities", "first_seen"),
        ("mcp_servers", "last_seen"),
        ("tools", "last_seen"),
        ("inventory_changes", "ts"),
    ] {
        let r = rows(
            conn,
            t,
            &format!("WHERE {col} > ?1 ORDER BY {col} LIMIT 5000"),
            std::slice::from_ref(&since),
        )?;
        for row in &r {
            if let Some(ts) = row.get(col).and_then(Json::as_i64) {
                next.inventory_ts = next.inventory_ts.max(ts);
            }
        }
        b.tables.insert(t.into(), r);
    }
    b.tables.retain(|_, v| !v.is_empty());

    // The device's ledger, in order (verified by the server per device).
    for r in Db::query(
        conn,
        "SELECT seq, ts, source, record, prev_hash, hash FROM ledger WHERE seq > ?1 ORDER BY seq LIMIT 2000",
        &[cursor.ledger_seq.into()],
    )? {
        let row = LedgerRow {
            seq: r.int(0)?,
            ts: r.int(1)?,
            source: r.text(2)?,
            record: r.text(3)?,
            prev_hash: r.text(4)?,
            hash: r.text(5)?,
        };
        next.ledger_seq = next.ledger_seq.max(row.seq);
        b.ledger.push(row);
    }

    // Receipts (C8a).
    for (table, cols) in RECEIPT_COLUMNS {
        let from = match *table {
            "decisions" => &mut next.decisions_rowid,
            "approvals" => &mut next.approvals_rowid,
            _ => &mut next.integrity_rowid,
        };
        let sql = format!(
            "SELECT rowid, {} FROM {table} WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
            cols.join(", ")
        );
        for r in Db::query(conn, &sql, &[(*from).into(), BATCH_RECEIPTS.into()])? {
            *from = (*from).max(r.int(0)?);
            b.receipts.push(ReceiptRow {
                kind: (*table).to_owned(),
                row: cols
                    .iter()
                    .zip(r.0.iter().skip(1))
                    .map(|(c, v)| ((*c).to_owned(), to_json(v)))
                    .collect(),
            });
        }
    }

    // Signed checkpoints over records the server already has or gets in
    // this batch, and the key that signed them (anchoring, C8a).
    for r in Db::query(
        conn,
        "SELECT seq, body FROM checkpoints WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT 500",
        &[cursor.checkpoint_seq.into(), next.ledger_seq.into()],
    )? {
        next.checkpoint_seq = next.checkpoint_seq.max(r.int(0)?);
        b.checkpoints.push(r.text(1)?);
    }
    if !b.checkpoints.is_empty() {
        b.public_key = Db::query(
            conn,
            "SELECT value FROM meta WHERE key = 'checkpoint_public_key'",
            &[],
        )?
        .first()
        .map(|r| r.text(0))
        .transpose()?;
    }
    Ok((b, next))
}

/// What a server ingest stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestStats {
    pub rows: u64,
    pub blobs: u64,
    /// Rows refused because they referred to another user's sessions.
    pub refused: u64,
    /// Ledger records received.
    pub ledger: u64,
    /// Gaps, breaks or rewrites found in this device's chain.
    pub chain_problems: u64,
    /// Receipts stored for the first time (C8a).
    pub receipts: u64,
    /// Findings stored for the first time (for alerts and exports).
    #[serde(skip)]
    pub new_findings: Vec<NewFinding>,
}

/// Conflict handling per table: key columns and whether a resend updates
/// the row (sessions and events change as an agent keeps working).
fn conflict(table: &str) -> (&'static str, bool) {
    match table {
        "sessions" => ("id", true),
        "events" => ("id", true),
        "risk_tags" => ("event_id, rule_id", true),
        _ => ("", false),
    }
}

/// Store a batch from `user_id`'s device in `db` (an org schema, opened with
/// the org's key so blobs are encrypted). One transaction.
pub fn ingest(
    db: &PgDb,
    batch: &Batch,
    user_id: &str,
    device_id: &str,
) -> Result<IngestStats, Error> {
    if batch.rows() > MAX_BATCH_ROWS {
        return Err(Error::Db("sync: batch too large".into()));
    }
    for (t, rows) in &batch.tables {
        let cols = columns(t).ok_or_else(|| Error::Db(format!("sync: unknown table {t:?}")))?;
        for r in rows {
            if let Some(k) = r.keys().find(|k| !cols.contains(&k.as_str())) {
                return Err(Error::Db(format!("sync: unknown column {t}.{k}")));
            }
        }
    }
    for r in &batch.receipts {
        let cols = RECEIPT_COLUMNS
            .iter()
            .find(|(t, _)| *t == r.kind)
            .map(|(_, c)| *c)
            .ok_or_else(|| Error::Db(format!("sync: unknown receipt table {:?}", r.kind)))?;
        if let Some(k) = r.row.keys().find(|k| !cols.contains(&k.as_str())) {
            return Err(Error::Db(format!("sync: unknown column {}.{k}", r.kind)));
        }
        if r.row.values().any(|v| v.is_array() || v.is_object())
            || r.row.get("id").and_then(Json::as_str).is_none()
            || serde_json::to_string(&r.row).map_or(usize::MAX, |s| s.len()) > MAX_RECEIPT_BYTES
        {
            return Err(Error::Db(format!("sync: invalid {} receipt", r.kind)));
        }
    }
    if batch
        .checkpoints
        .iter()
        .any(|c| c.len() > MAX_RECEIPT_BYTES)
    {
        return Err(Error::Db("sync: checkpoint too large".into()));
    }
    let mut stats = IngestStats::default();
    db.batch("BEGIN")?;
    let result = (|| -> Result<(), Error> {
        // Blobs: content-addressed (checked), encrypted with the org key.
        for (hash, text) in &batch.blobs {
            if !crate::blobs::valid_hash(hash) || sha256_hex(text.as_bytes()) != *hash {
                return Err(Error::Db("sync: a blob doesn't match its address".into()));
            }
            if text.len() > MAX_SYNC_BLOB {
                return Err(Error::Db("sync: blob too large".into()));
            }
            let sealed = db.seal_blob(hash, text.as_bytes())?;
            let inserted = db.query(
                "INSERT INTO blobs (hash, codec, size, data) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO NOTHING RETURNING 1",
                &[
                    hash.into(),
                    format!("{ENC_PREFIX}raw").into(),
                    (text.len() as i64).into(),
                    Value::Blob(sealed),
                ],
            )?;
            stats.blobs += inserted.len() as u64;
        }

        // Sessions: stamped with the uploader; never overwrite someone else's.
        let mut owned: BTreeSet<String> = BTreeSet::new();
        for r in batch.tables.get("sessions").into_iter().flatten() {
            let mut r = r.clone();
            r.insert("user_id".into(), Json::String(user_id.to_owned()));
            upsert(
                db,
                "sessions",
                &r,
                Some("sessions.user_id = EXCLUDED.user_id"),
            )?;
        }
        let wanted: BTreeSet<String> = batch
            .tables
            .iter()
            .filter(|(t, _)| *t != "sessions")
            .flat_map(|(_, rows)| rows.iter())
            .filter_map(|r| {
                r.get("session_id")
                    .and_then(Json::as_str)
                    .map(str::to_owned)
            })
            .chain(
                batch
                    .tables
                    .get("sessions")
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r.get("id").and_then(Json::as_str).map(str::to_owned)),
            )
            .collect();
        if !wanted.is_empty() {
            let ids: Vec<Value> = wanted.iter().map(|s| s.clone().into()).collect();
            let mut params = vec![Value::from(user_id)];
            params.extend(ids);
            let inl = crate::db::placeholders(2, wanted.len());
            for r in db.query(
                &format!("SELECT id FROM sessions WHERE user_id = ?1 AND id IN ({inl})"),
                &params,
            )? {
                owned.insert(r.text(0)?);
            }
        }
        stats.rows += batch.tables.get("sessions").map_or(0, Vec::len) as u64;

        // Events in owned sessions only; remember which events are ours.
        let mut our_events: BTreeSet<String> = BTreeSet::new();
        for r in batch.tables.get("events").into_iter().flatten() {
            let sid = r
                .get("session_id")
                .and_then(Json::as_str)
                .unwrap_or_default();
            let id = r.get("id").and_then(Json::as_str).unwrap_or_default();
            if !owned.contains(sid) {
                stats.refused += 1;
                continue;
            }
            for col in ["input_blob", "output_blob"] {
                if let Some(h) = r.get(col).and_then(Json::as_str)
                    && !batch.blobs.contains_key(h)
                    && db
                        .query_one("SELECT 1 FROM blobs WHERE hash = ?1", &[h.into()])?
                        .is_none()
                {
                    return Err(Error::Db(format!(
                        "sync: event {id} refers to a missing blob"
                    )));
                }
            }
            let mut r = r.clone();
            let get = |k: &str| r.get(k).and_then(Json::as_str).map(str::to_owned);
            let body = search::search_body(&[
                get("tool_name").as_deref(),
                get("file_path").as_deref(),
                get("text_preview").as_deref(),
                get("input_preview").as_deref(),
                get("output_preview").as_deref(),
            ]);
            r.insert("search_body".into(), Json::String(body));
            upsert(
                db,
                "events",
                &r,
                Some("events.session_id = EXCLUDED.session_id"),
            )?;
            our_events.insert(id.to_owned());
            stats.rows += 1;
        }
        // Events already stored in owned sessions (findings for older events).
        let tag_events: BTreeSet<String> = batch
            .tables
            .get("risk_tags")
            .into_iter()
            .flatten()
            .filter_map(|r| r.get("event_id").and_then(Json::as_str).map(str::to_owned))
            .filter(|e| !our_events.contains(e))
            .collect();
        for e in tag_events {
            if let Some(r) = db.query_one(
                "SELECT session_id FROM events WHERE id = ?1",
                &[e.clone().into()],
            )? && owned.contains(&r.text(0)?)
            {
                our_events.insert(e);
            }
        }

        for (t, rows) in &batch.tables {
            if matches!(t.as_str(), "sessions" | "events") {
                continue;
            }
            for r in rows {
                let session_ok = r
                    .get("session_id")
                    .and_then(Json::as_str)
                    .is_none_or(|s| owned.contains(s));
                let event_ok = t == "inventory_changes"
                    || t == "seen_entities"
                    || t == "mcp_servers"
                    || t == "tools"
                    || r.get("event_id")
                        .and_then(Json::as_str)
                        .is_none_or(|e| our_events.contains(e));
                if !(session_ok && event_ok) {
                    stats.refused += 1;
                    continue;
                }
                let mut r = r.clone();
                if t == "inventory_changes" {
                    // Local ids collide across devices; derive one from the
                    // row's natural key instead.
                    let key: Vec<String> = ["agent", "server", "tool", "change", "new_value"]
                        .iter()
                        .map(|k| r.get(*k).map(Json::to_string).unwrap_or_default())
                        .collect();
                    let h = sha256_hex(key.join("\u{1f}").as_bytes());
                    let id = i64::from_str_radix(&h[..15], 16).unwrap_or(0);
                    r.insert("id".into(), Json::from(id));
                }
                let inserted = upsert(db, t, &r, None)?;
                if t == "risk_tags" && inserted {
                    stats.new_findings.push(new_finding(db, &r)?);
                }
                stats.rows += 1;
            }
        }
        stats.chain_problems += ingest_ledger(db, &batch.ledger, user_id, device_id)?;
        stats.ledger += batch.ledger.len() as u64;
        stats.chain_problems += anchor(
            db,
            batch.public_key.as_deref(),
            &batch.checkpoints,
            user_id,
            device_id,
        )?;
        for r in &batch.receipts {
            let text = |k: &str| r.row.get(k).and_then(Json::as_str).map(str::to_owned);
            let inserted = db.query(
                "INSERT INTO team_receipts (device_id, user_id, kind, id, ts, session_id, body, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT DO NOTHING RETURNING 1",
                &[
                    device_id.into(),
                    user_id.into(),
                    r.kind.clone().into(),
                    text("id").unwrap_or_default().into(),
                    r.row.get("ts").and_then(Json::as_i64).unwrap_or(0).into(),
                    text("session_id").map_or(Value::Null, Value::from),
                    serde_json::to_string(&r.row)?.into(),
                    now_ms().into(),
                ],
            )?;
            stats.receipts += inserted.len() as u64;
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            db.batch("COMMIT")?;
            Ok(stats)
        }
        Err(e) => {
            let _ = db.batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Insert one row; on conflict update (sessions, events, findings, when
/// `guard` holds) or keep the existing row.
fn upsert(
    db: &PgDb,
    table: &str,
    row: &Map<String, Json>,
    guard: Option<&str>,
) -> Result<bool, Error> {
    let names: Vec<&String> = row.keys().collect();
    let values = row.values().map(from_json).collect::<Result<Vec<_>, _>>()?;
    let (key, update) = conflict(table);
    let on_conflict = if update {
        let keys: HashMap<&str, ()> = key.split(", ").map(|k| (k, ())).collect();
        let sets: Vec<String> = names
            .iter()
            .filter(|n| !keys.contains_key(n.as_str()))
            .map(|n| format!("{n} = EXCLUDED.{n}"))
            .collect();
        format!(
            "ON CONFLICT ({key}) DO UPDATE SET {}{}",
            sets.join(", "),
            guard.map(|g| format!(" WHERE {g}")).unwrap_or_default()
        )
    } else {
        "ON CONFLICT DO NOTHING".to_owned()
    };
    let rows = db.query(
        &format!(
            "INSERT INTO {table} ({}) VALUES ({}) {on_conflict} RETURNING (xmax = 0)",
            names
                .iter()
                .map(|n| n.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            crate::db::placeholders(1, names.len())
        ),
        &values,
    )?;
    // True only when the row was inserted (not updated or skipped).
    Ok(match rows.first() {
        Some(r) => r.flag(0)?,
        None => false,
    })
}

/// Check and store a device's ledger records. Each record must hash to its
/// `hash` and link to the device's previous record (or start the chain).
/// Problems are recorded, never silently fixed; the first copy of a record
/// is kept. Returns the number of problems found.
fn ingest_ledger(
    db: &PgDb,
    rows: &[LedgerRow],
    user_id: &str,
    device_id: &str,
) -> Result<u64, Error> {
    use glassbox_core::ledger::{GENESIS, chain_hash};
    let now = now_ms();
    let mut problems = 0;
    let mut problem = |seq: i64, kind: &str, detail: String| -> Result<(), Error> {
        problems += 1;
        record_problem(db, device_id, user_id, seq, kind, detail)
    };
    // The newest head this device signed and the server verified.
    let anchored: Option<i64> = db
        .query_one(
            "SELECT MAX(seq) FROM device_checkpoints WHERE device_id = ?1",
            &[device_id.into()],
        )?
        .and_then(|r| r.int(0).ok());
    let mut sorted: Vec<&LedgerRow> = rows.iter().collect();
    sorted.sort_by_key(|r| r.seq);
    for r in sorted {
        if r.seq < 1 || !crate::blobs::valid_hash(&r.hash) || r.record.len() > 1024 * 1024 {
            return Err(Error::Db("sync: invalid ledger record".into()));
        }
        if chain_hash(&r.record, &r.prev_hash) != r.hash {
            problem(
                r.seq,
                "bad_hash",
                "the record doesn't hash to its stored hash".into(),
            )?;
            continue;
        }
        if let Some(existing) = db.query_one(
            "SELECT hash FROM device_ledger WHERE device_id = ?1 AND seq = ?2",
            &[device_id.into(), r.seq.into()],
        )? {
            if existing.text(0)? != r.hash {
                problem(
                    r.seq,
                    "rewritten",
                    "a record the server already has was sent with different content".into(),
                )?;
                if let Some(head) = anchored.filter(|h| *h >= r.seq) {
                    problem(
                        r.seq,
                        "truncated",
                        format!(
                            "the device's chain was cut back and rewritten below its signed head (seq {head})"
                        ),
                    )?;
                }
            }
            continue;
        }
        if let Some(cp) = db.query_one(
            "SELECT head_hash FROM device_checkpoints WHERE device_id = ?1 AND seq = ?2",
            &[device_id.into(), r.seq.into()],
        )? && cp.text(0)? != r.hash
        {
            problem(
                r.seq,
                "checkpoint_mismatch",
                "the record doesn't match the device's signed checkpoint".into(),
            )?;
        }
        let expected_prev = if r.seq == 1 {
            Some(GENESIS.to_owned())
        } else {
            db.query_one(
                "SELECT hash FROM device_ledger WHERE device_id = ?1 AND seq = ?2",
                &[device_id.into(), (r.seq - 1).into()],
            )?
            .map(|x| x.text(0))
            .transpose()?
        };
        match expected_prev {
            None => problem(
                r.seq,
                "gap",
                format!("records before {} were never received", r.seq),
            )?,
            Some(p) if p != r.prev_hash => problem(
                r.seq,
                "break",
                "the record doesn't link to the previous one".into(),
            )?,
            Some(_) => {}
        }
        db.query(
            "INSERT INTO device_ledger (device_id, user_id, seq, ts, source, record, prev_hash, hash, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT DO NOTHING RETURNING 1",
            &[
                device_id.into(),
                user_id.into(),
                r.seq.into(),
                r.ts.into(),
                r.source.clone().into(),
                r.record.clone().into(),
                r.prev_hash.clone().into(),
                r.hash.clone().into(),
                now.into(),
            ],
        )?;
    }
    Ok(problems)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn record_problem(
    db: &PgDb,
    device_id: &str,
    user_id: &str,
    seq: i64,
    kind: &str,
    detail: String,
) -> Result<(), Error> {
    db.query(
        "INSERT INTO device_chain_problems (device_id, user_id, seq, kind, detail, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING RETURNING 1",
        &[
            device_id.into(),
            user_id.into(),
            seq.into(),
            kind.into(),
            detail.into(),
            now_ms().into(),
        ],
    )?;
    Ok(())
}

/// Checkpoint anchoring (C8a): pin the device's key on first sight, verify
/// each signed checkpoint against it, and compare its head with the records
/// the server holds. Verified heads are kept; a later rewrite below one is
/// reported as truncation. Returns the number of problems found.
fn anchor(
    db: &PgDb,
    public_key: Option<&str>,
    checkpoints: &[String],
    user_id: &str,
    device_id: &str,
) -> Result<u64, Error> {
    use glassbox_core::ledger::{Checkpoint, key_id, verifying_key_from_hex};
    let mut problems = 0u64;
    let pinned: Option<String> = db
        .query_one(
            "SELECT public_key FROM device_keys WHERE device_id = ?1",
            &[device_id.into()],
        )?
        .map(|r| r.text(0))
        .transpose()?;
    let pinned = match (pinned, public_key) {
        (Some(p), Some(k)) if p != k => {
            problems += 1;
            record_problem(
                db,
                device_id,
                user_id,
                0,
                "key_changed",
                "the device presented a different checkpoint key than the one pinned".into(),
            )?;
            Some(p)
        }
        (Some(p), _) => Some(p),
        (None, Some(k)) => {
            let key = verifying_key_from_hex(k)
                .ok_or_else(|| Error::Db("sync: invalid device key".into()))?;
            db.query(
                "INSERT INTO device_keys (device_id, user_id, public_key, key_id, first_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING RETURNING 1",
                &[
                    device_id.into(),
                    user_id.into(),
                    k.into(),
                    key_id(&key).into(),
                    now_ms().into(),
                ],
            )?;
            Some(k.to_owned())
        }
        (None, None) => None,
    };
    if checkpoints.is_empty() {
        return Ok(problems);
    }
    let key = pinned
        .as_deref()
        .and_then(verifying_key_from_hex)
        .ok_or_else(|| Error::Db("sync: checkpoints without a device key".into()))?;
    for body in checkpoints {
        let cp: Checkpoint =
            serde_json::from_str(body).map_err(|_| Error::Db("sync: invalid checkpoint".into()))?;
        let seq =
            i64::try_from(cp.seq).map_err(|_| Error::Db("sync: invalid checkpoint".into()))?;
        let mut problem = |kind: &str, detail: &str| {
            problems += 1;
            record_problem(db, device_id, user_id, seq, kind, detail.into())
        };
        if !cp.verify_signature(&key) || cp.key_id != key_id(&key) {
            problem(
                "bad_checkpoint",
                "a checkpoint isn't signed by the device's pinned key",
            )?;
            continue;
        }
        let held = db
            .query_one(
                "SELECT hash FROM device_ledger WHERE device_id = ?1 AND seq = ?2",
                &[device_id.into(), seq.into()],
            )?
            .map(|r| r.text(0))
            .transpose()?;
        if held.is_some_and(|h| h != cp.head_hash) {
            problem(
                "checkpoint_mismatch",
                "a signed checkpoint doesn't match the record the server holds",
            )?;
            continue;
        }
        let stored = db
            .query_one(
                "SELECT head_hash FROM device_checkpoints WHERE device_id = ?1 AND seq = ?2",
                &[device_id.into(), seq.into()],
            )?
            .map(|r| r.text(0))
            .transpose()?;
        match stored {
            Some(h) if h != cp.head_hash => problem(
                "checkpoint_mismatch",
                "two signed checkpoints disagree about the same record",
            )?,
            Some(_) => {}
            None => {
                db.query(
                    "INSERT INTO device_checkpoints (device_id, user_id, seq, head_hash, body, received_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING RETURNING 1",
                    &[
                        device_id.into(),
                        user_id.into(),
                        seq.into(),
                        cp.head_hash.clone().into(),
                        body.clone().into(),
                        now_ms().into(),
                    ],
                )?;
            }
        }
    }
    Ok(problems)
}

/// A finding stored for the first time, with what alerts and exports need.
/// Text fields are the redacted previews' text, still untrusted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NewFinding {
    pub event_id: String,
    pub session_id: String,
    pub rule_id: String,
    pub severity: i64,
    pub title: String,
    pub explanation: String,
    pub controls: Vec<String>,
    pub confidence: Option<String>,
    pub tool_name: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub ts: i64,
}

fn new_finding(db: &PgDb, tag: &Map<String, Json>) -> Result<NewFinding, Error> {
    let s = |k: &str| {
        tag.get(k)
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let event_id = s("event_id");
    let controls = serde_json::from_str::<Vec<String>>(&s("controls")).unwrap_or_default();
    let mut f = NewFinding {
        rule_id: s("rule_id"),
        severity: tag.get("severity").and_then(Json::as_i64).unwrap_or(0),
        title: s("title"),
        explanation: s("explanation"),
        controls,
        confidence: tag
            .get("confidence")
            .and_then(Json::as_str)
            .map(str::to_owned),
        ..Default::default()
    };
    if let Some(r) = db.query_one(
        "SELECT session_id, tool_name, trace_id, span_id, ts FROM events WHERE id = ?1",
        &[event_id.clone().into()],
    )? {
        f.session_id = r.text(0)?;
        f.tool_name = r.opt_text(1)?;
        f.trace_id = r.opt_text(2)?;
        f.span_id = r.opt_text(3)?;
        f.ts = r.int(4)?;
    }
    f.event_id = event_id;
    Ok(f)
}
