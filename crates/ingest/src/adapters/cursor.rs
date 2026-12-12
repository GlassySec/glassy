//! Cursor adapter: the Cursor CLI's agent transcripts and the IDE's chat
//! history.
//!
//! - **CLI:** `${CURSOR_CONFIG_DIR:-~/.cursor}/projects/<project>/agent-transcripts/`
//!   holds one JSONL file per session (`<id>.jsonl` or `<id>/<id>.jsonl`;
//!   subagents in `<parent>/subagents/<child>.jsonl`). Lines are
//!   Anthropic-style `{role, message: {content: [text | tool_use]}}`. There
//!   are no ids and no per-line timestamps, and tool *results* aren't
//!   recorded, so keys come from the line position (the file is append-only)
//!   and times from the file's modification time.
//! - **IDE:** `<config dir>/Cursor/User/globalStorage/state.vscdb`, a SQLite
//!   database. Table `cursorDiskKV` holds `composerData:<composerId>` (a chat:
//!   name, times, an ordered header list of bubbles) and
//!   `bubbleId:<composerId>:<bubbleId>` (one message: `type` 1 = user,
//!   2 = assistant, `text`, `thinking`, `toolFormerData` for tool calls with
//!   their result). Older versions kept bubbles inline in
//!   `composerData.conversation`. The database is opened **read-only** and
//!   is never written.
//!
//! Neither format is documented by Cursor; parsing is tolerant.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use helmlock_core::{Agent, EventKind, Phase, Session, TimestampMs};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::Value;

use super::common::{self, Rec, str_field};
use crate::{
    Blob, FileCursor, IngestError, Observation, ObservationSink, PollStats, SourceAdapter, jsonl,
};

pub const CURSOR_CONFIG_ENV: &str = "CURSOR_CONFIG_DIR";
/// Override for the IDE's user data directory (`…/Cursor/User`).
pub const CURSOR_USER_DIR_ENV: &str = "HELMLOCK_CURSOR_USER_DIR";

/// The Cursor CLI's directory: `$CURSOR_CONFIG_DIR`, else `~/.cursor`.
pub fn cursor_config_dir() -> Option<PathBuf> {
    common::dir_from_env(CURSOR_CONFIG_ENV, || {
        common::home().map(|h| h.join(".cursor"))
    })
}

/// The IDE's user data directory (`Cursor/User` under the OS config dir).
pub fn cursor_user_dir() -> Option<PathBuf> {
    common::dir_from_env(CURSOR_USER_DIR_ENV, || {
        directories::BaseDirs::new().map(|b| b.config_dir().join("Cursor").join("User"))
    })
}

pub struct CursorAdapter {
    /// `~/.cursor/projects`
    projects: PathBuf,
    /// `…/Cursor/User/globalStorage/state.vscdb`
    ide_db: Option<PathBuf>,
    warned: HashSet<String>,
}

impl CursorAdapter {
    pub fn new(projects_dir: impl Into<PathBuf>, ide_db: Option<PathBuf>) -> Self {
        Self {
            projects: projects_dir.into(),
            ide_db,
            warned: HashSet::new(),
        }
    }

    pub fn from_env() -> Option<Self> {
        let cli = cursor_config_dir()?.join("projects");
        let ide = cursor_user_dir().map(|u| u.join("globalStorage").join("state.vscdb"));
        Some(Self::new(cli, ide))
    }

    pub fn roots(&self) -> Vec<PathBuf> {
        let mut v = vec![self.projects.clone()];
        if let Some(db) = self.ide_db.as_ref().and_then(|d| d.parent()) {
            v.push(db.to_path_buf());
        }
        v
    }

    /// CLI transcript files.
    pub fn transcript_files(&self) -> Vec<PathBuf> {
        common::walk(&self.projects, 5, &|p| {
            p.extension().is_some_and(|e| e == "jsonl")
                && p.components().any(|c| c.as_os_str() == "agent-transcripts")
        })
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        for f in self.transcript_files() {
            match self.poll_transcript(&f, sink) {
                Ok(s) => stats.add(s),
                Err(IngestError::Io { path, source }) => {
                    tracing::warn!(path = %path.display(), error = %source, "skipping unreadable Cursor transcript");
                    stats.files_failed += 1;
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(db) = self.ide_db.clone().filter(|d| d.is_file()) {
            match self.poll_ide(&db, sink) {
                Ok(s) => stats.add(s),
                Err(IngestError::Io { path, source }) => {
                    tracing::warn!(path = %path.display(), error = %source, "skipping unreadable Cursor IDE history");
                    stats.files_failed += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(stats)
    }

    // ---- CLI transcripts ---------------------------------------------------

    pub fn poll_transcript(
        &mut self,
        path: &Path,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        let rel = path.strip_prefix(&self.projects).unwrap_or(path);
        let origin = format!("cursor/{}", rel.to_string_lossy().replace('\\', "/"));
        let (session_id, agent_id) = transcript_ids(path);
        let ts = common::mtime_ms(path).unwrap_or(0);
        jsonl::poll_file(path, sink, |n, line, stats| {
            self.parse_transcript_line(
                &session_id,
                agent_id.as_deref(),
                ts,
                &origin,
                n,
                line,
                stats,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_transcript_line(
        &mut self,
        session_id: &str,
        agent_id: Option<&str>,
        ts: TimestampMs,
        origin: &str,
        line_no: u64,
        bytes: &[u8],
        stats: &mut PollStats,
    ) -> Option<Observation> {
        let v: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path = %origin, line = line_no, error = %e, "malformed Cursor transcript line");
                stats.malformed += 1;
                return None;
            }
        };
        let role = str_field(&v, "role")
            .or_else(|| v.get("message").and_then(|m| str_field(m, "role")))
            .or_else(|| str_field(&v, "type"))
            .unwrap_or("");
        let mut rec = Rec::new(session_id, ts, bytes, origin, Some(line_no));
        rec.agent_id = agent_id.map(str::to_owned);
        let mut session = Session::new(session_id, Agent::Cursor);
        session.started_at = Some(ts);
        session.ended_at = Some(ts);
        let content = v
            .get("message")
            .and_then(|m| m.get("content"))
            .or_else(|| v.get("content"))
            .cloned()
            .unwrap_or(Value::Null);
        let blocks: Vec<Value> = match content {
            Value::Array(a) => a,
            Value::String(s) => vec![serde_json::json!({"type": "text", "text": s})],
            _ => Vec::new(),
        };
        let mut events = Vec::new();
        match role {
            "user" => {
                let text = blocks
                    .iter()
                    .filter_map(|b| str_field(b, "text"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let text = strip_user_query(&text);
                if !text.trim().is_empty() {
                    let mut e = rec.event(rec.line_key(line_no, 0), EventKind::UserPrompt);
                    e.prompt_id = Some(format!("line:{line_no}"));
                    e.text = Some(text);
                    events.push(e);
                }
            }
            "assistant" => {
                for (i, b) in blocks.iter().enumerate() {
                    let block = u32::try_from(i).unwrap_or(u32::MAX);
                    match str_field(b, "type") {
                        Some("text") => {
                            if let Some(t) = str_field(b, "text").filter(|t| !t.trim().is_empty()) {
                                let mut e = rec.event(
                                    rec.line_key(line_no, block),
                                    EventKind::AssistantMessage,
                                );
                                e.text = Some(t.to_owned());
                                events.push(e);
                            }
                        }
                        Some("thinking") => {
                            if let Some(t) =
                                str_field(b, "thinking").or_else(|| str_field(b, "text"))
                            {
                                let mut e =
                                    rec.event(rec.line_key(line_no, block), EventKind::Thinking);
                                e.text = Some(t.to_owned());
                                events.push(e);
                            }
                        }
                        Some("tool_use") => {
                            let name = str_field(b, "name").unwrap_or("tool");
                            let kind = common::tool_kind(name);
                            let input = b.get("input").cloned().unwrap_or(Value::Null);
                            if session.project_path.is_none() {
                                session.project_path =
                                    str_field(&input, "working_directory").map(str::to_owned);
                            }
                            let key = match str_field(b, "id") {
                                Some(id) => rec.tool_key(id, Phase::Call),
                                None => rec.line_key(line_no, block),
                            };
                            let mut e = rec.event(key, kind);
                            e.tool_name = Some(name.to_owned());
                            e.tool_use_id = str_field(b, "id").map(str::to_owned);
                            e.file = common::file_change(kind, name, &input);
                            e.input = (!input.is_null()).then_some(input);
                            events.push(e);
                        }
                        _ => {}
                    }
                }
            }
            "turn_ended" | "system" => return None,
            other => {
                stats.unknown += 1;
                if self.warned.insert(other.to_owned()) {
                    tracing::warn!(path = %origin, record_type = other, "skipping unknown Cursor transcript line (warned once per type)");
                }
                return None;
            }
        }
        Some(common::observation(
            bytes,
            origin,
            Some(line_no),
            session,
            events,
            Vec::new(),
        ))
    }

    // ---- IDE history (state.vscdb) ----------------------------------------

    pub fn poll_ide(
        &mut self,
        db: &Path,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        let io_err = |source: std::io::Error| IngestError::Io {
            path: db.to_path_buf(),
            source,
        };
        let mut stats = PollStats {
            files_scanned: 1,
            ..PollStats::default()
        };
        let md = std::fs::metadata(db).map_err(io_err)?;
        let size = md.len();
        let mtime = common::mtime_ms(db).unwrap_or(0);
        let key = db.to_string_lossy().into_owned();
        // The WAL holds recent writes; include it in the change check.
        let wal_mtime = common::mtime_ms(&db.with_extension("vscdb-wal")).unwrap_or(0);
        let stamp = mtime.max(wal_mtime);
        if sink
            .cursor(&key)?
            .is_some_and(|c| c.size == size && c.mtime_ms == stamp)
        {
            return Ok(stats);
        }
        let conn = open_read_only(db).map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        let observations = read_ide(&conn, &mut stats)
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        for obs in observations {
            stats.records_read += 1;
            stats.events_emitted += obs.events.len() as u64;
            sink.accept(obs)?;
        }
        sink.commit(&FileCursor {
            path: key,
            size,
            mtime_ms: stamp,
            byte_offset: size,
            line_no: 0,
            head_hash: String::new(),
        })?;
        Ok(stats)
    }
}

/// `agent-transcripts/<id>.jsonl`, `<id>/<id>.jsonl`, or
/// `<parent>/subagents/<child>.jsonl` → (session, subagent).
fn transcript_ids(path: &Path) -> (String, Option<String>) {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path.parent();
    let parent_name = parent
        .and_then(Path::file_name)
        .map(|n| n.to_string_lossy().into_owned());
    if parent_name.as_deref() == Some("subagents")
        && let Some(owner) = parent.and_then(Path::parent).and_then(Path::file_name)
    {
        return (owner.to_string_lossy().into_owned(), Some(stem));
    }
    (stem, None)
}

/// Cursor wraps prompts in `<user_query>` tags.
fn strip_user_query(text: &str) -> String {
    match (text.find("<user_query>"), text.rfind("</user_query>")) {
        (Some(s), Some(e)) if e > s => text[s + "<user_query>".len()..e].trim().to_owned(),
        _ => text.trim().to_owned(),
    }
}

/// Open Cursor's database without ever writing to it. Falls back to
/// `immutable` (no locking) when a read-only open isn't possible (e.g. the
/// directory is read-only and the WAL index can't be created).
fn open_read_only(db: &Path) -> rusqlite::Result<Connection> {
    let uri = |extra: &str| {
        let p = db.to_string_lossy().replace('?', "%3f").replace('#', "%23");
        format!("file:{p}?mode=ro{extra}")
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags(uri(""), flags).and_then(|c| {
        c.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map(|_| c)
    }) {
        Ok(c) => c,
        Err(_) => Connection::open_with_flags(uri("&immutable=1"), flags)?,
    };
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    Ok(conn)
}

fn kv(conn: &Connection, key: &str) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.prepare_cached("SELECT value FROM cursorDiskKV WHERE key = ?1")?
        .query_row([key], |r| {
            // Values are TEXT or BLOB depending on the version.
            match r.get_ref(0)? {
                rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                    Ok(t.to_vec())
                }
                _ => Ok(Vec::new()),
            }
        })
        .optional()
}

fn read_ide(conn: &Connection, stats: &mut PollStats) -> rusqlite::Result<Vec<Observation>> {
    let has_table: bool = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'cursorDiskKV'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)?;
    if !has_table {
        return Ok(Vec::new());
    }
    let composers: Vec<(String, Vec<u8>)> = conn
        .prepare("SELECT key, value FROM cursorDiskKV WHERE key LIKE 'composerData:%'")?
        .query_map([], |r| {
            let v = match r.get_ref(1)? {
                rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                    t.to_vec()
                }
                _ => Vec::new(),
            };
            Ok((r.get::<_, String>(0)?, v))
        })?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (key, value) in composers {
        let Ok(c) = serde_json::from_slice::<Value>(&value) else {
            stats.malformed += 1;
            continue;
        };
        let Some(cid) = key.strip_prefix("composerData:").map(str::to_owned) else {
            continue;
        };
        let origin = format!("cursor-ide/{cid}");
        let created = common::timestamp(c.get("createdAt")).unwrap_or(0);
        let mut session = Session::new(&cid, Agent::Cursor);
        session.title = str_field(&c, "name")
            .filter(|n| !n.is_empty())
            .map(str::to_owned);
        session.started_at = (created > 0).then_some(created);
        session.ended_at = common::timestamp(c.get("lastUpdatedAt")).or(session.started_at);
        out.push(common::observation(
            &value,
            &origin,
            None,
            session.clone(),
            Vec::new(),
            Vec::new(),
        ));

        // Bubbles: separate rows (2026+), or inline in older versions.
        let mut bubbles: Vec<(Vec<u8>, Value)> = Vec::new();
        if let Some(headers) = c
            .get("fullConversationHeadersOnly")
            .and_then(Value::as_array)
        {
            for h in headers {
                let Some(bid) = str_field(h, "bubbleId") else {
                    continue;
                };
                if let Some(raw) = kv(conn, &format!("bubbleId:{cid}:{bid}"))? {
                    match serde_json::from_slice::<Value>(&raw) {
                        Ok(b) => bubbles.push((raw, b)),
                        Err(_) => stats.malformed += 1,
                    }
                }
            }
        } else if let Some(conv) = c.get("conversation").and_then(Value::as_array) {
            for b in conv {
                bubbles.push((serde_json::to_vec(b).unwrap_or_default(), b.clone()));
            }
        }
        for (i, (raw, b)) in bubbles.iter().enumerate() {
            let ts = common::timestamp(b.get("createdAt"))
                .or_else(|| {
                    b.get("timingInfo")
                        .and_then(|t| common::timestamp(t.get("clientStartTime")))
                })
                .unwrap_or(created + i as i64);
            if let Some(o) = bubble_obs(&cid, &session, &origin, i as u64 + 1, ts, raw, b) {
                out.push(o);
            }
        }
    }
    Ok(out)
}

fn bubble_obs(
    cid: &str,
    session: &Session,
    origin: &str,
    index: u64,
    ts: TimestampMs,
    raw: &[u8],
    b: &Value,
) -> Option<Observation> {
    let bid = str_field(b, "bubbleId")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("index:{index}"));
    let rec = Rec::new(cid, ts, raw, origin, Some(index));
    let key = |block: u32| helmlock_core::DedupeKey::Record {
        session_id: cid.to_owned(),
        record_uuid: bid.clone(),
        block,
    };
    let mut s = session.clone();
    s.started_at = Some(ts);
    s.ended_at = Some(ts);
    if s.project_path.is_none() {
        s.project_path = str_field(b, "workspaceProjectDir").map(str::to_owned);
    }
    let text = str_field(b, "text")
        .or_else(|| str_field(b, "rawText"))
        .filter(|t| !t.trim().is_empty())
        .map(str::to_owned);
    let mut events = Vec::new();
    let mut blobs: Vec<Blob> = Vec::new();
    match b.get("type").and_then(Value::as_i64) {
        Some(1) => {
            if let Some(t) = text {
                let mut e = rec.event(key(0), EventKind::UserPrompt);
                e.prompt_id = Some(bid.clone());
                e.text = Some(t);
                events.push(e);
            }
        }
        _ => {
            if let Some(t) = b
                .get("thinking")
                .and_then(|t| str_field(t, "text").or_else(|| t.as_str()))
                .filter(|t| !t.trim().is_empty())
            {
                let mut e = rec.event(key(1), EventKind::Thinking);
                e.text = Some(t.to_owned());
                events.push(e);
            }
            if let Some(t) = text {
                let mut e = rec.event(key(0), EventKind::AssistantMessage);
                e.text = Some(t);
                events.push(e);
            }
            if let Some(tf) = b.get("toolFormerData").filter(|t| t.is_object()) {
                let name = str_field(tf, "name").unwrap_or("tool");
                let kind = common::tool_kind(name);
                let parse_json = |v: Option<&Value>| match v {
                    Some(Value::String(s)) => {
                        serde_json::from_str::<Value>(s).unwrap_or(Value::String(s.clone()))
                    }
                    Some(v) => v.clone(),
                    None => Value::Null,
                };
                let input = parse_json(tf.get("rawArgs").or_else(|| tf.get("params")));
                let call_id = str_field(tf, "toolCallId")
                    .map(str::to_owned)
                    .unwrap_or_else(|| bid.clone());
                let mut call = rec.event(rec.tool_key(&call_id, Phase::Call), kind);
                call.tool_name = Some(name.to_owned());
                call.tool_use_id = Some(call_id.clone());
                call.file = common::file_change(kind, name, &input);
                call.input = (!input.is_null()).then_some(input);
                let result = match tf.get("result") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(v) => Some(v.to_string()),
                };
                let status = str_field(tf, "status").unwrap_or("");
                if result.is_some() || matches!(status, "completed" | "error" | "cancelled") {
                    let mut r =
                        rec.event(rec.tool_key(&call_id, Phase::Result), EventKind::ToolResult);
                    r.tool_name = Some(name.to_owned());
                    r.tool_use_id = Some(call_id.clone());
                    r.parent_id = Some(call.id.clone());
                    r.is_error = matches!(status, "error" | "cancelled");
                    r.output = Some(common::output(
                        result.as_deref().unwrap_or(status),
                        &mut blobs,
                    ));
                    events.push(call);
                    events.push(r);
                } else {
                    events.push(call);
                }
            }
        }
    }
    Some(common::observation(
        raw,
        origin,
        Some(index),
        s,
        events,
        blobs,
    ))
}

/// Parse one CLI transcript line and the same bytes as an IDE bubble
/// (fuzzing entry point).
#[doc(hidden)]
pub fn fuzz_line(bytes: &[u8]) -> Option<Observation> {
    if let Ok(b) = serde_json::from_slice::<Value>(bytes) {
        let _ = bubble_obs(
            "fuzz",
            &Session::new("fuzz", Agent::Cursor),
            "cursor-ide/fuzz",
            1,
            0,
            bytes,
            &b,
        );
    }
    CursorAdapter::new("/nonexistent-helmlock-fuzz", None).parse_transcript_line(
        "fuzz",
        Some("sub"),
        0,
        "cursor/fuzz.jsonl",
        1,
        bytes,
        &mut PollStats::default(),
    )
}

impl SourceAdapter for CursorAdapter {
    fn name(&self) -> &'static str {
        "cursor"
    }
    fn agent(&self) -> Agent {
        Agent::Cursor
    }
    fn discover(&self) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if self.projects.is_dir() {
            v.push(self.projects.clone());
        }
        if let Some(db) = self.ide_db.as_ref().filter(|d| d.is_file()) {
            v.push(db.clone());
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_prompts() {
        assert_eq!(
            transcript_ids(Path::new("/x/agent-transcripts/abc/abc.jsonl")),
            ("abc".into(), None)
        );
        assert_eq!(
            transcript_ids(Path::new("/x/agent-transcripts/abc/subagents/def.jsonl")),
            ("abc".into(), Some("def".into()))
        );
        assert_eq!(
            strip_user_query("Thu 7:13\n<user_query>\nfix it\n</user_query>"),
            "fix it"
        );
        assert_eq!(strip_user_query("plain"), "plain");
    }
}
