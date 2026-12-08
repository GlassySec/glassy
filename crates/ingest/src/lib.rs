//! Source adapters. Each adapter turns an agent's native records into
//! [`Observation`]s in the unified event model.
//!
//! v0.1 ships `claude_code_transcripts` and `hook` (milestones 2 and 8).
//! `codex` and `cursor` are documented stubs: implementing one means
//! implementing [`SourceAdapter`] and registering it in [`all_adapters`].
#![forbid(unsafe_code)]

pub mod adapters;
pub mod hook;
pub mod jsonl;
pub mod otlp;
pub mod watch;

use std::path::PathBuf;

use glassbox_core::{Agent, Event, Session, Source, TokenUsage};

pub use adapters::claude_code::ClaudeCodeAdapter;
pub use adapters::claude_hook::HookSpoolAdapter;
pub use adapters::codex::CodexAdapter;
/// Paths named in a Codex `apply_patch` envelope.
pub use adapters::codex::patch_paths;
/// How every adapter classifies a tool name (shared with the hook runtime).
pub use adapters::common::tool_kind;
pub use adapters::cursor::CursorAdapter;
pub use adapters::gemini::GeminiAdapter;
pub use jsonl::FileCursor;

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("io error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{adapter} is not implemented yet")]
    NotImplemented { adapter: &'static str },
    #[error("sink rejected observation: {0}")]
    Sink(String),
}

/// The exact bytes of one source record, kept so replay and `verify` survive
/// the source file being deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecord {
    pub bytes: Vec<u8>,
    /// Display origin: a path relative to the source root, `"hook"`, …
    pub origin: String,
    /// 1-based line number for line-oriented sources.
    pub line: Option<u64>,
}

/// Content-addressed bytes an event refers to (a full tool output, a spilled
/// `tool-results/*.txt` file, …). `hash` is the SHA-256 hex of `bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub hash: String,
    pub bytes: Vec<u8>,
}

impl Blob {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            hash: glassbox_core::ids::sha256_hex(&bytes),
            bytes,
        }
    }
}

/// Token usage of one model API message. Claude Code repeats the same usage
/// on every line of a message, so the store keeps one row per
/// `(session_id, message_id)` and sums those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageUsage {
    pub session_id: String,
    pub message_id: String,
    pub usage: TokenUsage,
}

/// One source record and everything derived from it. A single transcript line
/// can yield several events (e.g. a user record with several tool results).
#[derive(Debug, Clone)]
pub struct Observation {
    pub source: Source,
    pub raw: RawRecord,
    /// Session metadata learned from this record (merged by the store).
    /// Always present when `events` is non-empty.
    pub session: Option<Session>,
    pub events: Vec<Event>,
    pub usage: Option<MessageUsage>,
    /// Blobs referenced by `events` (other than the raw record itself).
    pub blobs: Vec<Blob>,
    /// Tool and MCP server metadata a source reported (versions,
    /// descriptions). Tool *use* is derived from events by the store.
    pub tools: Vec<ToolInfo>,
    /// Enforcement receipts (decisions, integrity events) from the hook
    /// spool (Phase C). The store records them and the ledger chains them.
    pub receipts: Vec<glassbox_core::policy::Receipt>,
    /// Tool calls a pre-execution hook saw, as `(session id, tool_use_id)`
    /// (Phase C, C4b): a transcript call without one is an enforcement gap.
    pub hooked_calls: Vec<(String, String)>,
}

/// What a source reported about a tool or MCP server (e.g. from OTLP
/// `tool.description` or an MCP connection event).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInfo {
    pub agent: glassbox_core::Agent,
    /// MCP server name; `None` for built-in tools.
    pub server: Option<String>,
    /// Tool name; `None` for server-level information (a version).
    pub tool: Option<String>,
    pub server_version: Option<String>,
    pub description: Option<String>,
    pub timestamp: glassbox_core::TimestampMs,
    /// The event this was reported with, if any (findings attach to it).
    pub event_id: Option<glassbox_core::EventId>,
}

/// Receives observations from an adapter. The store implements this.
///
/// Observations accepted since the last [`commit`](Self::commit) are only
/// durable once `commit` returns, and they become durable together with the
/// file cursor, so a crash never loses or double-advances a file.
pub trait ObservationSink {
    /// The saved cursor for a source file, if any.
    fn cursor(&mut self, path: &str) -> Result<Option<FileCursor>, IngestError>;
    fn accept(&mut self, obs: Observation) -> Result<(), IngestError>;
    fn commit(&mut self, cursor: &FileCursor) -> Result<(), IngestError>;
}

/// Counters reported after a poll.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PollStats {
    pub files_scanned: u64,
    /// Files that couldn't be read (logged and skipped).
    pub files_failed: u64,
    pub records_read: u64,
    pub events_emitted: u64,
    /// Lines that weren't valid JSON (logged and skipped).
    pub malformed: u64,
    /// Valid records of a type the adapter doesn't understand (skipped).
    pub unknown: u64,
    pub bytes_read: u64,
}

impl PollStats {
    pub fn add(&mut self, o: PollStats) {
        self.files_scanned += o.files_scanned;
        self.files_failed += o.files_failed;
        self.records_read += o.records_read;
        self.events_emitted += o.events_emitted;
        self.malformed += o.malformed;
        self.unknown += o.unknown;
        self.bytes_read += o.bytes_read;
    }
}

/// A source of agent activity.
///
/// Contract:
/// - Never panic on bad input. Malformed or unknown records are counted in
///   [`PollStats`] and logged with `tracing::warn!`, then skipped.
/// - Be incremental: only read data not yet consumed, using the cursors the
///   [`ObservationSink`] persists.
/// - Derive [`glassbox_core::DedupeKey`]s from cross-source ids where they
///   exist so the same action from two sources merges into one event.
pub trait SourceAdapter {
    /// Stable adapter name, e.g. `"claude_code_transcripts"`.
    fn name(&self) -> &'static str;
    fn agent(&self) -> Agent;
    /// Locations this adapter would read on this machine (for `doctor` and
    /// first-run messaging). Empty if the agent isn't installed.
    fn discover(&self) -> Vec<PathBuf>;
}

/// Every adapter compiled into this build.
pub fn all_adapters() -> Vec<Box<dyn SourceAdapter>> {
    let mut v: Vec<Box<dyn SourceAdapter>> = Vec::new();
    if let Some(cc) = ClaudeCodeAdapter::from_env() {
        v.push(Box::new(cc));
    }
    if let Some(c) = adapters::codex::CodexAdapter::from_env() {
        v.push(Box::new(c));
    }
    if let Some(g) = adapters::gemini::GeminiAdapter::from_env() {
        v.push(Box::new(g));
    }
    if let Some(c) = adapters::cursor::CursorAdapter::from_env() {
        v.push(Box::new(c));
    }
    v
}
