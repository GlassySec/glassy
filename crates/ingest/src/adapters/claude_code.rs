//! Claude Code transcript adapter (`claude_code_transcripts`).
//!
//! Reads `<claude dir>/projects/**`:
//!
//! ```text
//! <encoded-cwd>/<sessionId>.jsonl                       main transcript
//! <encoded-cwd>/<sessionId>/subagents/agent-<id>.jsonl  subagent transcript
//! <encoded-cwd>/<sessionId>/subagents/agent-<id>.meta.json
//! <encoded-cwd>/<sessionId>/tool-results/<name>.txt     spilled large outputs
//! ```
//!
//! The transcript format is not a stable API (see `docs/status.md` for what is
//! known). This adapter matches only the fields it needs and tolerates
//! everything else: malformed lines and unknown record types are counted,
//! logged and skipped. The project path comes from records' `cwd`, never from
//! decoding `<encoded-cwd>`.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use glassbox_core::ids::sha256_hex;
use glassbox_core::preview::make_preview;
use glassbox_core::product;
use glassbox_core::time::parse_rfc3339_ms;
use glassbox_core::{
    Agent, DedupeKey, DiffHunk, Event, EventId, EventKind, ExitCodeOrigin, FileChange, FileOp,
    Output, Phase, RawRef, Session, Source, TimestampMs, TokenUsage,
};
use serde_json::Value;

use crate::jsonl::{self, LineReader, Resume};
use crate::{
    Blob, IngestError, MessageUsage, Observation, ObservationSink, PollStats, RawRecord,
    SourceAdapter,
};

/// Record types that are known and deliberately ignored. They produce no
/// observation, so their (often large) raw bytes are not retained.
const SKIPPED_TYPES: &[&str] = &[
    "api-request",
    "api-request-blob",
    "api-request-shape",
    "data-flow-records",
    "atis-latch",
    "mode",
    "tools-used",
    "last-prompt",
    "agent-name",
    "queue-operation",
    "file-history-snapshot",
    "file-history-delta",
    "attachment",
    "session-owner",
    "permission-mode",
    "summary",
];

/// Commit (events + cursor) at least this often inside one huge file.
const COMMIT_EVERY_LINES: u64 = 10_000;

/// Spilled tool outputs larger than this are not copied into the store.
const MAX_SPILL_BYTES: u64 = 64 * 1024 * 1024;

/// Subagent `.meta.json` files larger than this are ignored.
const MAX_META_BYTES: u64 = 1024 * 1024;

/// The Claude Code directory: `GLASSBOX_CLAUDE_DIR` if set, otherwise
/// `~/.claude` (`%USERPROFILE%\.claude` on Windows).
pub fn claude_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(product::CLAUDE_DIR_ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    directories::BaseDirs::new().map(|b| b.home_dir().join(".claude"))
}

pub struct ClaudeCodeAdapter {
    root: PathBuf,
    warned_unknown: HashSet<String>,
}

impl ClaudeCodeAdapter {
    /// Read transcripts under `root`: a `projects` directory, a single
    /// project directory, or a single `.jsonl` file.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            warned_unknown: HashSet::new(),
        }
    }

    /// The adapter for this machine's Claude Code directory.
    pub fn from_env() -> Option<Self> {
        claude_dir().map(|d| Self::new(d.join("projects")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Every transcript file under the root, main transcripts before their
    /// subagents. Missing root → empty.
    pub fn transcript_files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if self.root.is_file() {
            out.push(self.root.clone());
        } else {
            walk(&self.root, 0, &mut out);
        }
        // `<sid>.jsonl` sorts before `<sid>/subagents/…` because '.' < '/'.
        out.sort_by(|a, b| {
            a.as_os_str()
                .as_encoded_bytes()
                .cmp(b.as_os_str().as_encoded_bytes())
        });
        out
    }

    /// Poll every transcript file once.
    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        for path in self.transcript_files() {
            stats.add(self.poll_file_logged(&path, sink)?);
        }
        Ok(stats)
    }

    /// Like [`poll_file`](Self::poll_file), but a file that can't be read is
    /// logged and counted instead of aborting. Sink errors still propagate.
    pub fn poll_file_logged(
        &mut self,
        path: &Path,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        match self.poll_file(path, sink) {
            Ok(s) => Ok(s),
            Err(IngestError::Io { path, source }) => {
                tracing::warn!(path = %path.display(), error = %source, "skipping unreadable transcript");
                Ok(PollStats {
                    files_failed: 1,
                    ..PollStats::default()
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Read whatever is new in one transcript file.
    pub fn poll_file(
        &mut self,
        path: &Path,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        let io_err = |source| IngestError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut stats = PollStats {
            files_scanned: 1,
            ..PollStats::default()
        };
        let mut file = File::open(path).map_err(io_err)?;
        let st = jsonl::stat(&file).map_err(io_err)?;
        let key = path.to_string_lossy();
        let prev = sink.cursor(&key)?;
        let (offset, line_no) =
            match jsonl::resume_point(&mut file, st, prev.as_ref()).map_err(io_err)? {
                Resume::Unchanged => return Ok(stats),
                Resume::At { offset, line_no } => (offset, line_no),
                Resume::FromStart => (0, 0),
            };

        let mut ctx = FileCtx::new(&self.root, path);
        let mut reader = LineReader::new(&mut file, offset, line_no).map_err(io_err)?;
        let mut batch_lines = 0u64;
        while let Some((n, line)) = reader.next_line().map_err(io_err)? {
            stats.bytes_read += line.len() as u64 + 1;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            stats.records_read += 1;
            if let Some(obs) = self.parse_line(&mut ctx, n, line, &mut stats) {
                stats.events_emitted += obs.events.len() as u64;
                sink.accept(obs)?;
            }
            batch_lines += 1;
            if batch_lines >= COMMIT_EVERY_LINES {
                let cur = reader.cursor(path, st, false).map_err(io_err)?;
                sink.commit(&cur)?;
                batch_lines = 0;
            }
        }
        let cur = reader.cursor(path, st, true).map_err(io_err)?;
        sink.commit(&cur)?;
        Ok(stats)
    }

    fn parse_line(
        &mut self,
        ctx: &mut FileCtx,
        line_no: u64,
        bytes: &[u8],
        stats: &mut PollStats,
    ) -> Option<Observation> {
        let v: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path = %ctx.origin, line = line_no, error = %e, "malformed transcript line");
                stats.malformed += 1;
                return None;
            }
        };
        let Some(ty) = v.get("type").and_then(Value::as_str) else {
            self.unknown(ctx, "<missing type>", stats);
            return None;
        };
        if SKIPPED_TYPES.contains(&ty) {
            return None;
        }
        if !matches!(
            ty,
            "user" | "assistant" | "system" | "ai-title" | "cost-state"
        ) {
            self.unknown(ctx, ty, stats);
            return None;
        }

        let ts = str_field(&v, "timestamp").and_then(parse_rfc3339_ms);
        if let Some(t) = ts {
            ctx.last_ts = t;
        }
        let session_id = str_field(&v, "sessionId")
            .or_else(|| str_field(&v, "session_id"))
            .unwrap_or(&ctx.session_id)
            .to_owned();
        let mut session = Session::new(&session_id, Agent::ClaudeCode);
        session.project_path = str_field(&v, "cwd").map(str::to_owned);
        session.git_branch = str_field(&v, "gitBranch")
            .filter(|b| !b.is_empty())
            .map(str::to_owned);
        session.started_at = ts;
        session.ended_at = ts;

        let raw_hash = sha256_hex(bytes);
        let rec = Rec {
            v: &v,
            session_id,
            ts: ts.unwrap_or(ctx.last_ts),
            agent_id: str_field(&v, "agentId")
                .map(str::to_owned)
                .or_else(|| ctx.agent_id.clone()),
            raw: RawRef {
                blob: raw_hash,
                origin: ctx.origin.clone(),
                line: Some(line_no),
            },
        };
        let mut out = Out::default();
        match ty {
            "user" => user(ctx, &rec, &mut out),
            "assistant" => assistant(ctx, &rec, &mut out, &mut session),
            "system" => system(ctx, &rec, &mut out),
            "ai-title" => {
                session.title = str_field(&v, "aiTitle")
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned);
            }
            "cost-state" => {
                session.cost_usd = v.get("totalCostUSD").and_then(Value::as_f64);
            }
            _ => {}
        }

        Some(Observation {
            source: Source::Transcript,
            raw: RawRecord {
                bytes: bytes.to_vec(),
                origin: ctx.origin.clone(),
                line: Some(line_no),
            },
            session: Some(session),
            events: out.events,
            usage: out.usage,
            blobs: out.blobs,
        })
    }

    fn unknown(&mut self, ctx: &FileCtx, ty: &str, stats: &mut PollStats) {
        stats.unknown += 1;
        if self.warned_unknown.insert(ty.to_owned()) {
            tracing::warn!(path = %ctx.origin, record_type = ty, "skipping unknown transcript record type (warned once per type)");
        }
    }
}

impl SourceAdapter for ClaudeCodeAdapter {
    fn name(&self) -> &'static str {
        "claude_code_transcripts"
    }
    fn agent(&self) -> Agent {
        Agent::ClaudeCode
    }
    fn discover(&self) -> Vec<PathBuf> {
        if self.root.exists() {
            vec![self.root.clone()]
        } else {
            Vec::new()
        }
    }
}

fn walk(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // file_type() doesn't follow symlinks, so symlinked dirs can't loop.
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            if name == "tool-results" || name == "memory" {
                continue;
            }
            walk(&path, depth + 1, out);
        } else if path.extension().is_some_and(|e| e == "jsonl") {
            out.push(path);
        }
    }
}

/// Per-file facts derived from the transcript layout.
struct FileCtx {
    /// Path relative to the adapter root, `/`-separated (display only).
    origin: String,
    /// Session id implied by the layout; records' `sessionId` wins.
    session_id: String,
    /// Subagent id for `subagents/agent-<id>.jsonl` files.
    agent_id: Option<String>,
    /// The parent's `Agent` tool call that launched this subagent.
    launch: Option<EventId>,
    /// `<encoded-cwd>/<sessionId>/`, which holds `tool-results/`.
    session_dir: PathBuf,
    last_ts: TimestampMs,
}

impl FileCtx {
    fn new(root: &Path, path: &Path) -> Self {
        let origin = path
            .strip_prefix(root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(path.file_name().unwrap_or_default()))
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent = path.parent().unwrap_or(Path::new(""));
        let is_subagent = parent.file_name().is_some_and(|n| n == "subagents");
        if is_subagent {
            let session_dir = parent.parent().unwrap_or(Path::new("")).to_path_buf();
            let session_id = session_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let agent_id = stem.strip_prefix("agent-").unwrap_or(&stem).to_owned();
            let launch =
                read_meta_tool_use_id(&path.with_extension("meta.json")).map(|tool_use_id| {
                    DedupeKey::Tool {
                        session_id: session_id.clone(),
                        tool_use_id,
                        phase: Phase::Call,
                    }
                    .event_id()
                });
            Self {
                origin,
                session_id,
                agent_id: Some(agent_id),
                launch,
                session_dir,
                last_ts: 0,
            }
        } else {
            Self {
                origin,
                session_id: stem,
                agent_id: None,
                launch: None,
                session_dir: path.with_extension(""),
                last_ts: 0,
            }
        }
    }
}

fn read_meta_tool_use_id(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_META_BYTES).read_to_end(&mut buf).ok()?;
    let v: Value = serde_json::from_slice(&buf).ok()?;
    str_field(&v, "toolUseId").map(str::to_owned)
}

/// One parsed record plus what every event derived from it shares.
struct Rec<'a> {
    v: &'a Value,
    session_id: String,
    ts: TimestampMs,
    agent_id: Option<String>,
    raw: RawRef,
}

impl Rec<'_> {
    fn event(&self, key: DedupeKey, kind: EventKind) -> Event {
        Event {
            id: key.event_id(),
            dedupe_key: key.as_key_string(),
            session_id: self.session_id.clone(),
            parent_id: None,
            agent_id: self.agent_id.clone(),
            seq: 0,
            timestamp: self.ts,
            kind,
            tool_name: None,
            tool_use_id: None,
            prompt_id: None,
            text: None,
            input: None,
            output: None,
            exit_code: None,
            exit_code_origin: None,
            is_error: false,
            duration_ms: None,
            model: None,
            file: None,
            sources: vec![Source::Transcript],
            raw: Some(self.raw.clone()),
            risks: Vec::new(),
        }
    }

    /// Key for a block of a record without a cross-source id.
    fn record_key(&self, block: u32, kind: EventKind) -> DedupeKey {
        match str_field(self.v, "uuid") {
            Some(uuid) => DedupeKey::Record {
                session_id: self.session_id.clone(),
                record_uuid: uuid.to_owned(),
                block,
            },
            None => DedupeKey::fallback(
                &self.session_id,
                kind,
                None,
                &format!("{}#{block}", self.raw.blob),
                self.ts,
            ),
        }
    }
}

#[derive(Default)]
struct Out {
    events: Vec<Event>,
    usage: Option<MessageUsage>,
    blobs: Vec<Blob>,
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn u64_field(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn is_true(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool) == Some(true)
}

/// Text of a message content value: a string, or an array of blocks whose
/// `text` parts are joined (images become `[image]`).
fn content_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => {
            let mut parts = Vec::new();
            for b in blocks {
                match str_field(b, "type") {
                    Some("text") => {
                        if let Some(t) = str_field(b, "text") {
                            parts.push(t.to_owned());
                        }
                    }
                    Some("image") => parts.push("[image]".to_owned()),
                    _ => {}
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn user(ctx: &FileCtx, rec: &Rec<'_>, out: &mut Out) {
    let Some(content) = rec.v.get("message").and_then(|m| m.get("content")) else {
        return;
    };
    let results: Vec<&Value> = match content {
        Value::Array(blocks) => blocks
            .iter()
            .filter(|b| str_field(b, "type") == Some("tool_result"))
            .collect(),
        _ => Vec::new(),
    };
    if results.is_empty() {
        let text = content_text(content);
        if text.is_empty() {
            return;
        }
        let is_meta = is_true(rec.v, "isMeta");
        let prompt_id = str_field(rec.v, "promptId").map(str::to_owned);
        // A subagent's task prompt reuses the parent prompt's `promptId`, so
        // the cross-source Prompt key is reserved for main-thread prompts
        // (the ones hooks report via UserPromptSubmit).
        let main_thread = rec.agent_id.is_none() && !is_true(rec.v, "isSidechain");
        let (kind, key) = match (&prompt_id, is_meta) {
            (_, true) => (EventKind::System, rec.record_key(0, EventKind::System)),
            (Some(pid), false) if main_thread => (
                EventKind::UserPrompt,
                DedupeKey::Prompt {
                    session_id: rec.session_id.clone(),
                    prompt_id: pid.clone(),
                },
            ),
            (_, false) => (
                EventKind::UserPrompt,
                rec.record_key(0, EventKind::UserPrompt),
            ),
        };
        let mut e = rec.event(key, kind);
        e.parent_id = ctx.launch.clone();
        if kind == EventKind::UserPrompt {
            e.prompt_id = prompt_id;
        }
        e.text = Some(text);
        out.events.push(e);
        return;
    }

    // The structured result only describes the record's result when there is
    // exactly one.
    let tur = if results.len() == 1 {
        rec.v.get("toolUseResult")
    } else {
        None
    };
    for block in results {
        if let Some(e) = tool_result(ctx, rec, block, tur, out) {
            out.events.push(e);
        }
    }
}

fn tool_result(
    ctx: &FileCtx,
    rec: &Rec<'_>,
    block: &Value,
    tur: Option<&Value>,
    out: &mut Out,
) -> Option<Event> {
    let id = str_field(block, "tool_use_id")?;
    let text = block.get("content").map(content_text).unwrap_or_default();
    let is_error = is_true(block, "is_error");
    let tur_obj = tur.filter(|t| t.is_object());

    let mut e = rec.event(
        DedupeKey::Tool {
            session_id: rec.session_id.clone(),
            tool_use_id: id.to_owned(),
            phase: Phase::Result,
        },
        EventKind::ToolResult,
    );
    e.parent_id = Some(
        DedupeKey::Tool {
            session_id: rec.session_id.clone(),
            tool_use_id: id.to_owned(),
            phase: Phase::Call,
        }
        .event_id(),
    );
    e.tool_use_id = Some(id.to_owned());
    e.is_error = is_error;

    // Output: the spilled file if Claude Code persisted one, else the text.
    let spilled = tur_obj
        .and_then(|t| str_field(t, "persistedOutputPath"))
        .and_then(|p| read_spill(&ctx.session_dir, p));
    let (preview, truncated) = make_preview(&text);
    e.output = Some(match spilled {
        Some(bytes) => {
            let blob = Blob::new(bytes);
            let o = Output {
                preview,
                blob: Some(blob.hash.clone()),
                total_bytes: blob.bytes.len() as u64,
                truncated: true,
            };
            out.blobs.push(blob);
            o
        }
        None => {
            let total_bytes = text.len() as u64;
            let blob = truncated.then(|| Blob::new(text.into_bytes()));
            let o = Output {
                preview,
                blob: blob.as_ref().map(|b| b.hash.clone()),
                total_bytes,
                truncated,
            };
            out.blobs.extend(blob);
            o
        }
    });

    // Exit code: transcripts have no field for it (best-effort, DECISIONS #10).
    let shown = e.output.as_ref().map(|o| o.preview.as_str()).unwrap_or("");
    if is_error {
        if let Some(code) = parse_exit_code(shown) {
            e.exit_code = Some(code);
            e.exit_code_origin = Some(ExitCodeOrigin::ParsedFromText);
        }
    } else if let Some(t) = tur_obj
        && t.get("stdout").is_some()
        && !is_true(t, "interrupted")
    {
        e.exit_code = Some(0);
        e.exit_code_origin = Some(ExitCodeOrigin::InferredSuccess);
    }

    if let Some(t) = tur_obj {
        e.duration_ms = u64_field(t, "durationMs").or_else(|| u64_field(t, "totalDurationMs"));
        e.file = file_change_from_result(t);
    }
    Some(e)
}

/// `Exit code N` at the start of a failed shell result (optionally after
/// `Error: `).
pub(crate) fn parse_exit_code(text: &str) -> Option<i32> {
    let t = text.trim_start();
    let t = t.strip_prefix("Error: ").unwrap_or(t);
    let rest = t.strip_prefix("Exit code ")?;
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

/// Read a spilled output. The recorded path is absolute on the machine that
/// wrote it (possibly another OS), so only its final component is used, and
/// it is looked up in this session's `tool-results/`.
fn read_spill(session_dir: &Path, recorded: &str) -> Option<Vec<u8>> {
    let name = recorded.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let path = session_dir.join("tool-results").join(name);
    let f = File::open(&path).ok()?;
    if f.metadata().ok()?.len() > MAX_SPILL_BYTES {
        tracing::warn!(path = %path.display(), "spilled tool output too large to retain");
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_SPILL_BYTES).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub(crate) fn file_change_from_result(t: &Value) -> Option<FileChange> {
    let path = str_field(t, "filePath")?;
    let patch = t.get("structuredPatch")?.as_array()?;
    let op = match str_field(t, "type") {
        Some("create") => FileOp::Create,
        Some("update") => FileOp::Write,
        _ => FileOp::Edit,
    };
    let num = |h: &Value, k: &str| u64_field(h, k).and_then(|n| u32::try_from(n).ok());
    let hunks = patch
        .iter()
        .filter_map(|h| {
            Some(DiffHunk {
                old_start: num(h, "oldStart")?,
                old_lines: num(h, "oldLines")?,
                new_start: num(h, "newStart")?,
                new_lines: num(h, "newLines")?,
                lines: h
                    .get("lines")?
                    .as_array()?
                    .iter()
                    .filter_map(|l| l.as_str().map(str::to_owned))
                    .collect(),
            })
        })
        .collect();
    Some(FileChange {
        path: path.to_owned(),
        op,
        hunks,
    })
}

fn assistant(ctx: &FileCtx, rec: &Rec<'_>, out: &mut Out, session: &mut Session) {
    let Some(msg) = rec.v.get("message") else {
        return;
    };
    let model = str_field(msg, "model")
        .filter(|m| !m.is_empty() && *m != "<synthetic>")
        .map(str::to_owned);
    if let Some(m) = &model {
        session.models = vec![m.clone()];
    }
    if let (Some(mid), Some(u)) = (str_field(msg, "id"), msg.get("usage")) {
        out.usage = Some(MessageUsage {
            session_id: rec.session_id.clone(),
            message_id: mid.to_owned(),
            usage: TokenUsage {
                input: u64_field(u, "input_tokens").unwrap_or(0),
                output: u64_field(u, "output_tokens").unwrap_or(0),
                cache_read: u64_field(u, "cache_read_input_tokens").unwrap_or(0),
                cache_creation: u64_field(u, "cache_creation_input_tokens").unwrap_or(0),
            },
        });
    }
    let api_error = is_true(rec.v, "isApiErrorMessage");
    let blocks: Vec<Value> = match msg.get("content") {
        Some(Value::Array(b)) => b.clone(),
        Some(Value::String(s)) => vec![serde_json::json!({"type": "text", "text": s})],
        _ => Vec::new(),
    };
    for (i, b) in blocks.iter().enumerate() {
        let block = u32::try_from(i).unwrap_or(u32::MAX);
        let mut e = match str_field(b, "type") {
            Some("text") => {
                let Some(text) = str_field(b, "text").filter(|t| !t.trim().is_empty()) else {
                    continue;
                };
                let kind = if api_error {
                    EventKind::Error
                } else {
                    EventKind::AssistantMessage
                };
                let mut e = rec.event(rec.record_key(block, kind), kind);
                e.is_error = api_error;
                e.text = Some(text.to_owned());
                e
            }
            Some("thinking") => {
                let Some(text) = str_field(b, "thinking").filter(|t| !t.trim().is_empty()) else {
                    continue;
                };
                let mut e = rec.event(
                    rec.record_key(block, EventKind::Thinking),
                    EventKind::Thinking,
                );
                e.text = Some(text.to_owned());
                e
            }
            Some("tool_use") => {
                let name = str_field(b, "name").unwrap_or("unknown").to_owned();
                let kind = classify_tool(&name);
                let input = b.get("input").cloned();
                let key = match str_field(b, "id") {
                    Some(id) => DedupeKey::Tool {
                        session_id: rec.session_id.clone(),
                        tool_use_id: id.to_owned(),
                        phase: Phase::Call,
                    },
                    None => rec.record_key(block, kind),
                };
                let mut e = rec.event(key, kind);
                e.tool_use_id = str_field(b, "id").map(str::to_owned);
                e.file = input.as_ref().and_then(|i| file_for_call(&name, i));
                e.tool_name = Some(name);
                e.input = input;
                e
            }
            _ => continue,
        };
        e.parent_id = ctx.launch.clone();
        e.model = model.clone();
        out.events.push(e);
    }
}

fn system(ctx: &FileCtx, rec: &Rec<'_>, out: &mut Out) {
    let Some(text) = str_field(rec.v, "content").filter(|t| !t.trim().is_empty()) else {
        return;
    };
    let mut e = rec.event(rec.record_key(0, EventKind::System), EventKind::System);
    e.parent_id = ctx.launch.clone();
    e.text = Some(text.to_owned());
    out.events.push(e);
}

pub(crate) fn classify_tool(name: &str) -> EventKind {
    match name {
        "Bash" | "PowerShell" => EventKind::ShellCommand,
        "Read" => EventKind::FileRead,
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => EventKind::FileEdit,
        "WebFetch" => EventKind::WebFetch,
        "Agent" | "Task" => EventKind::Subagent,
        n if n.starts_with("mcp__") => EventKind::McpCall,
        _ => EventKind::ToolCall,
    }
}

pub(crate) fn file_for_call(name: &str, input: &Value) -> Option<FileChange> {
    let op = match name {
        "Read" => FileOp::Read,
        "Write" => FileOp::Write,
        "Edit" | "MultiEdit" | "NotebookEdit" => FileOp::Edit,
        _ => return None,
    };
    let path = str_field(input, "file_path").or_else(|| str_field(input, "notebook_path"))?;
    Some(FileChange {
        path: path.to_owned(),
        op,
        hunks: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_parsing() {
        assert_eq!(parse_exit_code("Exit code 2\nboom"), Some(2));
        assert_eq!(parse_exit_code("Error: Exit code 127"), Some(127));
        assert_eq!(parse_exit_code("The user doesn't want to proceed"), None);
        assert_eq!(parse_exit_code("Exit code x"), None);
    }

    #[test]
    fn spill_lookup_ignores_foreign_directories() {
        let dir = std::path::Path::new("/nonexistent-session");
        assert_eq!(read_spill(dir, "C:\\a\\..\\"), None);
        assert_eq!(read_spill(dir, ".."), None);
    }

    #[test]
    fn tool_classification() {
        assert_eq!(classify_tool("Bash"), EventKind::ShellCommand);
        assert_eq!(
            classify_tool("mcp__github__create_issue"),
            EventKind::McpCall
        );
        assert_eq!(classify_tool("Agent"), EventKind::Subagent);
        assert_eq!(classify_tool("Glob"), EventKind::ToolCall);
    }
}
