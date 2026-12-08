//! Writing ingested observations: the store's [`ObservationSink`].
//!
//! Observations are written inside one `BEGIN IMMEDIATE` transaction that is
//! committed together with the source file's cursor, so a crash never loses
//! accepted records or skips unread ones. Dropping the writer mid-batch rolls
//! back.
//!
//! Privacy: raw bytes go only to `blobs`. Text and input previews are made
//! with [`make_preview`] (redact, then truncate) before they are stored.

use std::collections::BTreeSet;

use glassbox_core::preview::make_preview;
use glassbox_core::{Event, EventKind, Session};
use glassbox_ingest::{Blob, FileCursor, IngestError, Observation, ObservationSink};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Error, Store, ledger, now_ms};
use glassbox_core::ledger::LedgerRecord;
use glassbox_core::risk::RiskInput;

/// Tool-call kinds counted as "actions" in the sessions list.
pub(crate) const ACTION_KINDS: [EventKind; 7] = [
    EventKind::ToolCall,
    EventKind::FileEdit,
    EventKind::FileRead,
    EventKind::ShellCommand,
    EventKind::McpCall,
    EventKind::WebFetch,
    EventKind::Subagent,
];

/// zstd level for blobs: fast, and good enough on JSON text.
const ZSTD_LEVEL: i32 = 3;

pub struct IngestWriter<'a> {
    conn: &'a Connection,
    identity: Option<&'a ledger::Identity>,
    rules: Option<&'a glassbox_core::risk::RuleSet>,
    secret_key: Option<&'a [u8]>,
    /// Project path per session, cached within a batch (for risk rules).
    projects: std::collections::HashMap<String, Option<String>>,
    in_tx: bool,
    touched: BTreeSet<String>,
    /// Ledger head within the open transaction (loaded on first append).
    head: Option<(u64, String)>,
}

impl<'a> IngestWriter<'a> {
    /// Takes the store mutably so nothing else writes during a batch.
    pub fn new(store: &'a mut Store) -> Self {
        let store: &'a Store = store;
        Self {
            conn: store.conn(),
            identity: store.identity(),
            rules: store.rules(),
            secret_key: store.secret_key(),
            projects: std::collections::HashMap::new(),
            in_tx: false,
            touched: BTreeSet::new(),
            head: None,
        }
    }

    /// Sign a checkpoint now if there are records no checkpoint covers yet
    /// (end of an import). Returns whether one was written.
    pub fn checkpoint(&mut self) -> Result<bool, Error> {
        let Some(id) = self.identity else {
            return Err(Error::Ledger("this store is read-only".into()));
        };
        self.begin()?;
        let wrote = ledger::maybe_checkpoint(self.conn, id, now_ms(), true)?;
        self.conn.execute_batch("COMMIT")?;
        self.in_tx = false;
        self.head = None;
        Ok(wrote)
    }

    /// Evaluate the risk rules for a newly inserted event.
    fn tag(
        &mut self,
        e: &Event,
        flow: Option<&glassbox_core::secrets::SecretFlow>,
        changes: &[glassbox_core::inventory::InventoryChange],
    ) -> Result<(), Error> {
        let Some(rules) = self.rules else {
            return Ok(());
        };
        if !self.projects.contains_key(&e.session_id) {
            let p: Option<String> = self
                .conn
                .prepare_cached("SELECT project_path FROM sessions WHERE id = ?1")?
                .query_row([&e.session_id], |r| r.get(0))
                .optional()?
                .flatten();
            self.projects.insert(e.session_id.clone(), p);
        }
        let project = self.projects.get(&e.session_id).cloned().flatten();
        let input = RiskInput {
            kind: e.kind,
            tool_name: e.tool_name.as_deref(),
            input: e.input.as_ref(),
            file_path: e.file.as_ref().map(|f| f.path.as_str()),
            output: e.output.as_ref().map(|o| o.preview.as_str()),
            project_path: project.as_deref(),
            secret_flow: flow,
            inventory_changes: changes,
            context: None,
        };
        crate::risk::tag_event(self.conn, rules, &input, e.id.as_str(), e.timestamp)?;
        Ok(())
    }

    /// Chain this observation unless its raw record is already in the ledger.
    fn chain(&mut self, obs: &Observation, raw_hash: &str) -> Result<(), Error> {
        if ledger::is_chained(self.conn, raw_hash)? {
            return Ok(());
        }
        let head = match self.head.take() {
            Some(h) => h,
            None => ledger::head(self.conn)?,
        };
        let session = obs
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| obs.events.first().map(|e| e.session_id.clone()));
        let record = LedgerRecord {
            v: 0,
            seq: 0,
            ts: now_ms(),
            source: obs.source.as_str().to_owned(),
            origin: obs.raw.origin.clone(),
            line: obs.raw.line,
            session,
            raw: raw_hash.to_owned(),
            blobs: obs.blobs.iter().map(|b| b.hash.clone()).collect(),
            events: obs
                .events
                .iter()
                .map(|e| e.id.as_str().to_owned())
                .collect(),
        };
        self.head = Some(ledger::append(self.conn, &head, record)?);
        Ok(())
    }

    fn begin(&mut self) -> Result<(), Error> {
        if !self.in_tx {
            self.conn.execute_batch("BEGIN IMMEDIATE")?;
            self.in_tx = true;
            self.head = None;
        }
        Ok(())
    }

    fn accept_inner(&mut self, mut obs: Observation) -> Result<(), Error> {
        if self.identity.is_none() {
            return Err(Error::Ledger("this store is read-only".into()));
        }
        self.begin()?;
        let raw_hash = glassbox_core::ids::sha256_hex(&obs.raw.bytes);
        put_blob(self.conn, &raw_hash, &obs.raw.bytes)?;
        // Event model v2: derive trace/span/surface/context, then validate
        // against the published schema. Invalid events are quarantined (the
        // raw record is still stored and chained), never stored as events.
        let mut rejected: Vec<(String, String, String)> = Vec::new();
        obs.events.retain_mut(|e| {
            glassbox_core::trace::enrich(e);
            match glassbox_core::schema::validate(e) {
                Ok(()) => true,
                Err(reason) => {
                    rejected.push((e.session_id.clone(), e.id.as_str().to_owned(), reason));
                    false
                }
            }
        });
        for (session_id, event_id, reason) in rejected {
            tracing::warn!(origin = %obs.raw.origin, line = ?obs.raw.line, %reason, "quarantined an invalid event");
            self.conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO quarantine (created_at, session_id, event_id, source,
                       raw_blob, raw_origin, raw_line, reason)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?
                .execute(params![
                    now_ms(),
                    session_id,
                    event_id,
                    obs.source.as_str(),
                    raw_hash,
                    obs.raw.origin,
                    obs.raw.line.map(to_i64),
                    reason,
                ])?;
        }
        for b in &obs.blobs {
            put_blob(self.conn, &b.hash, &b.bytes)?;
        }
        // Out-of-range timestamps (corrupt or hostile records) never move a
        // session's bounds.
        if let Some(s) = obs.session.as_mut() {
            let ok = |t: &i64| (0..=glassbox_core::schema::MAX_TIMESTAMP_MS).contains(t);
            s.started_at = s.started_at.filter(ok);
            s.ended_at = s.ended_at.filter(ok);
        }
        if let Some(s) = &obs.session {
            upsert_session(self.conn, s)?;
            self.touched.insert(s.id.clone());
        }
        // Tool and server metadata first: changes attach to their event's
        // findings (a changed tool description, a new server version).
        let mut tool_changes: std::collections::HashMap<
            String,
            Vec<glassbox_core::inventory::InventoryChange>,
        > = std::collections::HashMap::new();
        for info in &obs.tools {
            let changes = crate::inventory::record_info(self.conn, info)?;
            if let Some(id) = info.event_id.as_ref().filter(|_| !changes.is_empty()) {
                tool_changes
                    .entry(id.as_str().to_owned())
                    .or_default()
                    .extend(changes);
            }
        }
        for e in &obs.events {
            let upsert = insert_event(self.conn, e)?;
            // Secret sightings come from the unredacted event (values are
            // only ever fingerprinted), before the rules run.
            let flow = match (self.secret_key, &upsert) {
                (Some(key), Upsert::Inserted | Upsert::Merged) => {
                    // Previews are already redacted: scan the full output blob,
                    // else the raw source record (both unredacted).
                    let full = e
                        .output
                        .as_ref()
                        .and_then(|o| o.blob.as_deref())
                        .and_then(|h| obs.blobs.iter().find(|b| b.hash == h))
                        .and_then(|b| std::str::from_utf8(&b.bytes).ok())
                        .or_else(|| std::str::from_utf8(&obs.raw.bytes).ok());
                    crate::secrets::observe(self.conn, key, e, full)?
                }
                _ => None,
            };
            match upsert {
                Upsert::Inserted => {
                    crate::inventory::record_use(self.conn, e)?;
                    let changes = tool_changes.remove(e.id.as_str()).unwrap_or_default();
                    self.tag(e, flow.as_ref(), &changes)?;
                    crate::search::index_event(self.conn, e.id.as_str())?;
                }
                Upsert::Merged => {
                    // Another source filled fields: re-check rules on the
                    // merged row (tags only accumulate) and re-index it.
                    if let Some(rules) = self.rules {
                        crate::risk::tag_stored(self.conn, rules, e.id.as_str())?;
                    }
                    crate::search::index_event(self.conn, e.id.as_str())?;
                }
                Upsert::Unchanged => {}
            }
            self.touched.insert(e.session_id.clone());
        }
        // Changes reported for events stored earlier: re-evaluate those.
        if let Some(rules) = self.rules {
            for id in tool_changes.into_keys() {
                crate::risk::tag_stored(self.conn, rules, &id)?;
            }
        }
        if let Some(u) = &obs.usage {
            self.conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO message_usage (session_id, message_id, input_tokens,
                       output_tokens, cache_read_tokens, cache_creation_tokens)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?
                .execute(params![
                    u.session_id,
                    u.message_id,
                    to_i64(u.usage.input),
                    to_i64(u.usage.output),
                    to_i64(u.usage.cache_read),
                    to_i64(u.usage.cache_creation),
                ])?;
        }
        let mut must_checkpoint = false;
        for r in &obs.receipts {
            must_checkpoint |= record_receipt(self.conn, r, &raw_hash)?;
        }
        for (session, call) in &obs.hooked_calls {
            self.conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO hooked_calls (session_id, tool_use_id) VALUES (?1, ?2)",
                )?
                .execute(params![session, call])?;
        }
        // Last, so the record lists exactly what was stored above.
        self.chain(&obs, &raw_hash)?;
        // Sign a checkpoint right after a block: the records that matter
        // most are never in the "newer than the last checkpoint" gap.
        if must_checkpoint && let Some(id) = self.identity {
            ledger::maybe_checkpoint(self.conn, id, now_ms(), true)?;
        }
        Ok(())
    }

    fn commit_inner(&mut self, cur: &FileCursor) -> Result<(), Error> {
        self.begin()?;
        let now = now_ms();
        self.conn
            .prepare_cached(
                "INSERT INTO ingest_cursors (path, size, mtime_ms, byte_offset, line_no, head_hash, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (path) DO UPDATE SET size = excluded.size, mtime_ms = excluded.mtime_ms,
                   byte_offset = excluded.byte_offset, line_no = excluded.line_no,
                   head_hash = excluded.head_hash, updated_at = excluded.updated_at",
            )?
            .execute(params![
                cur.path,
                to_i64(cur.size),
                cur.mtime_ms,
                to_i64(cur.byte_offset),
                to_i64(cur.line_no),
                cur.head_hash,
                now
            ])?;
        for sid in std::mem::take(&mut self.touched) {
            refresh_session_aggregates(self.conn, &sid, now)?;
        }
        if let Some(id) = self.identity {
            ledger::maybe_checkpoint(self.conn, id, now, false)?;
        }
        self.conn.execute_batch("COMMIT")?;
        self.in_tx = false;
        self.head = None;
        Ok(())
    }
}

impl Drop for IngestWriter<'_> {
    fn drop(&mut self) {
        if self.in_tx {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

fn sink_err(e: Error) -> IngestError {
    IngestError::Sink(e.to_string())
}

impl ObservationSink for IngestWriter<'_> {
    fn cursor(&mut self, path: &str) -> Result<Option<FileCursor>, IngestError> {
        get_cursor(self.conn, path).map_err(sink_err)
    }

    fn accept(&mut self, obs: Observation) -> Result<(), IngestError> {
        self.accept_inner(obs).map_err(sink_err)
    }

    fn commit(&mut self, cursor: &FileCursor) -> Result<(), IngestError> {
        self.commit_inner(cursor).map_err(sink_err)
    }
}

fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

pub(crate) fn get_cursor(conn: &Connection, path: &str) -> Result<Option<FileCursor>, Error> {
    Ok(conn
        .prepare_cached(
            "SELECT size, mtime_ms, byte_offset, line_no, head_hash FROM ingest_cursors WHERE path = ?1",
        )?
        .query_row([path], |r| {
            Ok(FileCursor {
                path: path.to_owned(),
                size: r.get::<_, i64>(0)?.max(0) as u64,
                mtime_ms: r.get(1)?,
                byte_offset: r.get::<_, i64>(2)?.max(0) as u64,
                line_no: r.get::<_, i64>(3)?.max(0) as u64,
                head_hash: r.get(4)?,
            })
        })
        .optional()?)
}

/// Store `bytes` under `hash` (zstd unless that doesn't help). Idempotent.
fn put_blob(conn: &Connection, hash: &str, bytes: &[u8]) -> Result<(), Error> {
    let exists = conn
        .prepare_cached("SELECT 1 FROM blobs WHERE hash = ?1")?
        .exists([hash])?;
    if exists {
        return Ok(());
    }
    let compressed = zstd::bulk::compress(bytes, ZSTD_LEVEL)?;
    let (codec, data) = if compressed.len() < bytes.len() {
        ("zstd", compressed.as_slice())
    } else {
        ("raw", bytes)
    };
    conn.prepare_cached("INSERT INTO blobs (hash, codec, size, data) VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![hash, codec, bytes.len() as i64, data])?;
    Ok(())
}

/// Insert a standalone blob for content that is not already addressed.
fn put_text_blob(conn: &Connection, text: &str) -> Result<String, Error> {
    let b = Blob::new(text.as_bytes().to_vec());
    put_blob(conn, &b.hash, &b.bytes)?;
    Ok(b.hash)
}

pub(crate) fn read_blob(db: &dyn crate::db::Db, hash: &str) -> Result<Option<Vec<u8>>, Error> {
    let row: Option<(String, i64, Vec<u8>)> = match db.query_one(
        "SELECT codec, size, data FROM blobs WHERE hash = ?1",
        &[hash.into()],
    )? {
        Some(r) => {
            let (codec, size, data) = (r.text(0)?, r.int(1)?, r.opt_blob(2)?.unwrap_or_default());
            match codec.strip_prefix(crate::pg::ENC_PREFIX) {
                Some(inner) => Some((inner.to_owned(), size, db.unseal_blob(hash, &data)?)),
                None => Some((codec, size, data)),
            }
        }
        None => None,
    };
    Ok(match row {
        None => None,
        Some((codec, _, data)) if codec == "raw" => Some(data),
        Some((_, size, data)) => Some(zstd::bulk::decompress(
            &data,
            usize::try_from(size).unwrap_or(0),
        )?),
    })
}

fn upsert_session(conn: &Connection, s: &Session) -> Result<(), Error> {
    // project_path: first wins (sessions can `cd`; the start is the project).
    // git_branch/title/cost: latest non-null wins. Bounds: min/max ignoring NULL.
    conn.prepare_cached(
        "INSERT INTO sessions (id, agent, project_path, git_branch, title, started_at, ended_at,
           cost_usd, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (id) DO UPDATE SET
           project_path = COALESCE(sessions.project_path, excluded.project_path),
           git_branch   = COALESCE(excluded.git_branch, sessions.git_branch),
           title        = COALESCE(excluded.title, sessions.title),
           started_at   = min(COALESCE(sessions.started_at, excluded.started_at),
                              COALESCE(excluded.started_at, sessions.started_at)),
           ended_at     = max(COALESCE(sessions.ended_at, excluded.ended_at),
                              COALESCE(excluded.ended_at, sessions.ended_at)),
           cost_usd     = COALESCE(excluded.cost_usd, sessions.cost_usd),
           updated_at   = excluded.updated_at",
    )?
    .execute(params![
        s.id,
        s.agent.as_str(),
        s.project_path,
        s.git_branch,
        s.title,
        s.started_at,
        s.ended_at,
        s.cost_usd,
        now_ms(),
    ])?;
    Ok(())
}

/// What [`insert_event`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Upsert {
    Inserted,
    /// A new source reported an existing event; empty fields were filled.
    Merged,
    /// Seen again from a source it already had (rescan): nothing to do.
    Unchanged,
}

/// Insert a new event, or merge another source's view of an existing one.
fn insert_event(conn: &Connection, e: &Event) -> Result<Upsert, Error> {
    let existing: Option<String> = conn
        .prepare_cached("SELECT sources FROM events WHERE id = ?1")?
        .query_row([e.id.as_str()], |r| r.get(0))
        .optional()?;
    if let Some(sources) = existing {
        let mut set: Vec<glassbox_core::Source> =
            serde_json::from_str(&sources).unwrap_or_default();
        let before = set.len();
        for s in &e.sources {
            if !set.contains(s) {
                set.push(*s);
            }
        }
        if set.len() == before {
            return Ok(Upsert::Unchanged);
        }
        set.sort();
        merge_event(conn, e, &serde_json::to_string(&set)?)?;
        return Ok(Upsert::Merged);
    }

    let text_preview = e.text.as_deref().map(make_preview).map(|(p, _)| p);
    let (input_preview, input_blob) = match &e.input {
        None => (None, None),
        Some(v) => {
            let full = v.to_string();
            let (p, truncated) = make_preview(&full);
            let blob = if truncated {
                Some(put_text_blob(conn, &full)?)
            } else {
                None
            };
            (Some(p), blob)
        }
    };
    let out = e.output.as_ref();
    let file_change = match &e.file {
        Some(f) => Some(make_preview_json(&serde_json::to_string(f)?)),
        None => None,
    };
    let sources = serde_json::to_string(&e.sources)?;
    let seq: i64 = conn
        .prepare_cached("SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE session_id = ?1")?
        .query_row([&e.session_id], |r| r.get(0))?;

    conn.prepare_cached(
        "INSERT INTO events (id, dedupe_key, session_id, parent_id, agent_id, seq, ts, kind,
           tool_name, tool_use_id, prompt_id, text_preview, input_preview, input_blob,
           output_preview, output_blob, output_bytes, output_truncated, exit_code,
           exit_code_origin, is_error, duration_ms, model, file_path, file_change, sources,
           raw_blob, raw_origin, raw_line, risk_max, trace_id, span_id, parent_span_id, surface, context)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
           COALESCE(?9, (SELECT tool_name FROM events WHERE id = ?4)),
           ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25,
           ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)",
    )?
    .execute(params![
        e.id.as_str(),
        dedupe_key_of(e),
        e.session_id,
        e.parent_id.as_ref().map(|p| p.as_str()),
        e.agent_id,
        seq,
        e.timestamp,
        e.kind.as_str(),
        e.tool_name,
        e.tool_use_id,
        e.prompt_id,
        text_preview,
        input_preview,
        input_blob,
        out.map(|o| o.preview.as_str()),
        out.and_then(|o| o.blob.as_deref()),
        out.map(|o| to_i64(o.total_bytes)),
        out.is_some_and(|o| o.truncated),
        e.exit_code,
        e.exit_code_origin.and_then(|o| {
            serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        }),
        e.is_error,
        e.duration_ms.map(to_i64),
        e.model,
        e.file.as_ref().map(|f| f.path.as_str()),
        file_change,
        sources,
        e.raw.as_ref().map(|r| r.blob.as_str()),
        e.raw.as_ref().map(|r| r.origin.as_str()),
        e.raw.as_ref().and_then(|r| r.line).map(to_i64),
        e.risk_max().rank(),
        e.trace_id,
        e.span_id,
        e.parent_span_id,
        e.surface.map(|s| s.as_str()),
        context_json(e),
    ])?;
    touch_file(conn, e)?;
    Ok(Upsert::Inserted)
}

/// Record the file an event touched (idempotent).
fn touch_file(conn: &Connection, e: &Event) -> Result<(), Error> {
    if let Some(f) = &e.file {
        conn.prepare_cached(
            "INSERT OR IGNORE INTO file_touches (session_id, event_id, path, op, ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(params![
            e.session_id,
            e.id.as_str(),
            f.path,
            f.op.as_str(),
            e.timestamp
        ])?;
    }
    Ok(())
}

/// Fill an existing event's empty fields from another source's view of the
/// same action, and record the source. Every expression in an UPDATE sees
/// the *old* row, so `COALESCE(old, new)` keeps what was there; output fields
/// move as a group, and so do exit code and origin. `seq`, `ts` and the raw
/// record stay those of the first observation (the ledger has both).
fn merge_event(conn: &Connection, e: &Event, sources: &str) -> Result<(), Error> {
    let text_preview = e.text.as_deref().map(make_preview).map(|(p, _)| p);
    let (input_preview, input_blob) = match &e.input {
        None => (None, None),
        Some(v) => {
            let full = v.to_string();
            let (p, truncated) = make_preview(&full);
            let blob = if truncated {
                Some(put_text_blob(conn, &full)?)
            } else {
                None
            };
            (Some(p), blob)
        }
    };
    let file_change = match &e.file {
        Some(f) => Some(make_preview_json(&serde_json::to_string(f)?)),
        None => None,
    };
    let out = e.output.as_ref();
    conn.prepare_cached(
        "UPDATE events SET
           parent_id = COALESCE(parent_id, ?2),
           agent_id = COALESCE(agent_id, ?3),
           tool_name = COALESCE(tool_name, ?4),
           tool_use_id = COALESCE(tool_use_id, ?5),
           prompt_id = COALESCE(prompt_id, ?6),
           text_preview = COALESCE(text_preview, ?7),
           input_blob = CASE WHEN input_preview IS NULL THEN ?9 ELSE input_blob END,
           input_preview = COALESCE(input_preview, ?8),
           output_blob = CASE WHEN output_preview IS NULL THEN ?11 ELSE output_blob END,
           output_bytes = CASE WHEN output_preview IS NULL THEN ?12 ELSE output_bytes END,
           output_truncated = CASE WHEN output_preview IS NULL THEN ?13 ELSE output_truncated END,
           output_preview = COALESCE(output_preview, ?10),
           exit_code_origin = CASE WHEN exit_code IS NULL THEN ?15 ELSE exit_code_origin END,
           exit_code = COALESCE(exit_code, ?14),
           is_error = max(is_error, ?16),
           duration_ms = COALESCE(duration_ms, ?17),
           model = COALESCE(model, ?18),
           file_path = COALESCE(file_path, ?19),
           file_change = COALESCE(file_change, ?20),
           sources = ?21,
           trace_id = COALESCE(trace_id, ?22),
           span_id = COALESCE(span_id, ?23),
           parent_span_id = COALESCE(parent_span_id, ?24),
           surface = COALESCE(surface, ?25),
           context = COALESCE(context, ?26)
         WHERE id = ?1",
    )?
    .execute(params![
        e.id.as_str(),
        e.parent_id.as_ref().map(|p| p.as_str()),
        e.agent_id,
        e.tool_name,
        e.tool_use_id,
        e.prompt_id,
        text_preview,
        input_preview,
        input_blob,
        out.map(|o| o.preview.as_str()),
        out.and_then(|o| o.blob.as_deref()),
        out.map(|o| to_i64(o.total_bytes)),
        out.is_some_and(|o| o.truncated),
        e.exit_code,
        e.exit_code_origin.and_then(|o| {
            serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        }),
        e.is_error,
        e.duration_ms.map(to_i64),
        e.model,
        e.file.as_ref().map(|f| f.path.as_str()),
        file_change,
        sources,
        e.trace_id,
        e.span_id,
        e.parent_span_id,
        e.surface.map(|s| s.as_str()),
        context_json(e),
    ])?;
    touch_file(conn, e)
}

/// The derived context, through the same redaction hook as other previews
/// (URLs can carry tokens in their query strings).
fn context_json(e: &Event) -> Option<String> {
    e.context
        .as_ref()
        .map(|c| make_preview_json(&c.to_string()))
}

/// File changes are stored as JSON; they go through the same redaction hook
/// as every other preview. They are not truncated, because a cut JSON
/// document would be unreadable; their size is bounded by the diff.
pub(crate) fn make_preview_json(json: &str) -> String {
    glassbox_core::preview::redact(json).into_owned()
}

/// The readable key, falling back to the id (which hashes the same key) for
/// events built without one.
fn dedupe_key_of(e: &Event) -> &str {
    if e.dedupe_key.is_empty() {
        e.id.as_str()
    } else {
        &e.dedupe_key
    }
}

fn refresh_session_aggregates(conn: &Connection, sid: &str, now: i64) -> Result<(), Error> {
    let kinds = ACTION_KINDS
        .iter()
        .map(|k| format!("'{}'", k.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    conn.prepare_cached(&format!(
        "UPDATE sessions SET
           input_tokens          = (SELECT COALESCE(SUM(input_tokens), 0) FROM message_usage WHERE session_id = ?1),
           output_tokens         = (SELECT COALESCE(SUM(output_tokens), 0) FROM message_usage WHERE session_id = ?1),
           cache_read_tokens     = (SELECT COALESCE(SUM(cache_read_tokens), 0) FROM message_usage WHERE session_id = ?1),
           cache_creation_tokens = (SELECT COALESCE(SUM(cache_creation_tokens), 0) FROM message_usage WHERE session_id = ?1),
           action_count  = (SELECT count(*) FROM events WHERE session_id = ?1 AND kind IN ({kinds})),
           files_changed = (SELECT count(DISTINCT path) FROM file_touches WHERE session_id = ?1 AND op <> 'read'),
           models = (SELECT COALESCE(json_group_array(model), '[]') FROM
                       (SELECT model, MIN(seq) AS first FROM events
                        WHERE session_id = ?1 AND model IS NOT NULL GROUP BY model ORDER BY first)),
           updated_at = ?2
         WHERE id = ?1"
    ))?
    .execute(params![sid, now])?;
    conn.prepare_cached(crate::risk::SESSION_RISK_SQL)?
        .execute([sid])?;
    Ok(())
}

/// Store one enforcement receipt (Phase C). Returns whether it calls for an
/// immediate checkpoint (an enforced block).
fn record_receipt(
    conn: &Connection,
    r: &glassbox_core::policy::Receipt,
    receipt_hash: &str,
) -> Result<bool, Error> {
    use glassbox_core::policy::{Decision, Receipt};
    match r {
        Receipt::Decision(d) => {
            // The call's event id is the transcript's and the hook's (same
            // dedupe key), so the link holds whichever is imported first.
            let event_id = (d.agent == glassbox_core::Agent::ClaudeCode.as_str())
                .then_some(d.call.tool_use_id.as_ref())
                .flatten()
                .map(|id| {
                    glassbox_core::ids::DedupeKey::Tool {
                        session_id: d.session.clone(),
                        tool_use_id: id.clone(),
                        phase: glassbox_core::ids::Phase::Call,
                    }
                    .event_id()
                    .as_str()
                    .to_owned()
                });
            conn.prepare_cached(
                "INSERT OR IGNORE INTO decisions (id, event_id, tool_use_id, session_id, agent, ts,
                   phase, decision, enforced, kind, tool_name, summary, rules, message, guidance,
                   policy_fingerprint, policy_source, paused, fail_mode, fail_reason, latency_us,
                   signed, receipt_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                   ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            )?
            .execute(params![
                d.id,
                event_id,
                d.call.tool_use_id,
                d.session,
                d.agent,
                d.time,
                d.phase.as_str(),
                d.decision.as_str(),
                d.enforced,
                d.call.kind,
                d.call.tool,
                glassbox_core::redact::redact(&d.call.summary),
                serde_json::to_string(&d.rules)?,
                (!d.message.is_empty()).then_some(&d.message),
                (!d.guidance.is_empty()).then_some(&d.guidance),
                d.policy.fingerprint,
                d.policy.source,
                d.policy.paused,
                d.fail.as_ref().map(|f| match f.mode {
                    glassbox_core::policy::FailMode::Open => "open",
                    glassbox_core::policy::FailMode::Closed => "closed",
                }),
                d.fail.as_ref().map(|f| f.reason.as_str()),
                i64::try_from(d.latency_us).unwrap_or(i64::MAX),
                d.sig.is_some(),
                receipt_hash,
            ])?;
            Ok(d.enforced && d.decision == Decision::Block)
        }
        Receipt::Integrity(i) => {
            conn.prepare_cached(
                "INSERT OR IGNORE INTO integrity_events (id, ts, kind, agent, session_id, detail, receipt_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                i.id,
                i.time,
                i.kind,
                i.agent,
                i.session,
                glassbox_core::redact::redact(&i.detail),
                receipt_hash
            ])?;
            Ok(false)
        }
        Receipt::Approval(a) => {
            conn.prepare_cached(
                "INSERT OR IGNORE INTO approvals (id, approval_id, ts, step, agent, session_id,
                   decision_id, summary, why, verdict, scope, channel, answerer, answer_ms,
                   suspicious, signed, receipt_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            )?
            .execute(params![
                a.id,
                a.approval,
                a.time,
                a.step,
                a.agent,
                a.session,
                (!a.decision.is_empty()).then_some(&a.decision),
                glassbox_core::redact::redact(&a.summary),
                (!a.why.is_empty()).then(|| glassbox_core::redact::redact(&a.why)),
                a.verdict.map(|v| v.as_str()),
                a.scope.map(|s| s.as_str()),
                (!a.channel.is_empty()).then_some(&a.channel),
                (!a.answerer.is_empty()).then_some(&a.answerer),
                a.answer_ms,
                a.suspicious,
                a.sig.is_some(),
                receipt_hash,
            ])?;
            // Answers are what matter most: sign the head right after one.
            Ok(a.step == "answered")
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_kinds_are_exactly_the_tool_calls() {
        assert!(ACTION_KINDS.iter().all(|k| k.is_tool_call()));
    }

    #[test]
    fn blobs_round_trip_both_codecs() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        let compressible = "abc".repeat(1000).into_bytes();
        let tiny = b"x".to_vec();
        for bytes in [compressible, tiny] {
            let b = Blob::new(bytes.clone());
            put_blob(s.conn(), &b.hash, &b.bytes)?;
            put_blob(s.conn(), &b.hash, &b.bytes)?; // idempotent
            assert_eq!(read_blob(s.conn(), &b.hash)?, Some(bytes));
        }
        let codecs: Vec<String> = s
            .conn()
            .prepare("SELECT codec FROM blobs ORDER BY size DESC")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        assert_eq!(codecs, ["zstd", "raw"]);
        Ok(())
    }
}
