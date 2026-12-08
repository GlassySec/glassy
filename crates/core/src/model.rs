//! The unified event model. Every source (Claude Code transcripts, hooks, and
//! later Codex/Cursor/OTLP) normalizes into these types.
//!
//! Field names follow draft-sharif-agent-audit-trail where it makes sense; the
//! full mapping is in `docs/event-schema.md`.

use serde::{Deserialize, Serialize};

use crate::ids::EventId;

/// Milliseconds since the Unix epoch, UTC. Stored as an integer for cheap
/// sorting and range queries.
pub type TimestampMs = i64;

/// Which coding agent produced a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    ClaudeCode,
    Codex,
    Cursor,
    GeminiCli,
    /// GitHub Copilot CLI (Phase C, C5): replayed from its hook payloads.
    CopilotCli,
    /// An agent built with an SDK, recorded through OpenTelemetry.
    OtelSdk,
}

impl Agent {
    pub fn as_str(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "claude-code",
            Agent::Codex => "codex",
            Agent::Cursor => "cursor",
            Agent::GeminiCli => "gemini-cli",
            Agent::CopilotCli => "copilot-cli",
            Agent::OtelSdk => "otel-sdk",
        }
    }
}

/// Where an observation came from. One event may be confirmed by several.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Transcript,
    Hook,
    Otlp,
    Demo,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Transcript => "transcript",
            Source::Hook => "hook",
            Source::Otlp => "otlp",
            Source::Demo => "demo",
        }
    }
}

/// What happened. Tool invocations are split into a call event (whose kind
/// says what sort of action it is) and a `ToolResult` event whose `parent_id`
/// is the call. This mirrors the audit-trail draft's `tool_call` /
/// `tool_response` and keeps both phases independently verifiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    UserPrompt,
    AssistantMessage,
    Thinking,
    /// A tool call that is not one of the more specific kinds below.
    ToolCall,
    ToolResult,
    FileEdit,
    FileRead,
    ShellCommand,
    McpCall,
    WebFetch,
    /// A subagent launch (the parent's `Agent`/`Task` tool call).
    Subagent,
    Error,
    System,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::UserPrompt => "user_prompt",
            EventKind::AssistantMessage => "assistant_message",
            EventKind::Thinking => "thinking",
            EventKind::ToolCall => "tool_call",
            EventKind::ToolResult => "tool_result",
            EventKind::FileEdit => "file_edit",
            EventKind::FileRead => "file_read",
            EventKind::ShellCommand => "shell_command",
            EventKind::McpCall => "mcp_call",
            EventKind::WebFetch => "web_fetch",
            EventKind::Subagent => "subagent",
            EventKind::Error => "error",
            EventKind::System => "system",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "user_prompt" => EventKind::UserPrompt,
            "assistant_message" => EventKind::AssistantMessage,
            "thinking" => EventKind::Thinking,
            "tool_call" => EventKind::ToolCall,
            "tool_result" => EventKind::ToolResult,
            "file_edit" => EventKind::FileEdit,
            "file_read" => EventKind::FileRead,
            "shell_command" => EventKind::ShellCommand,
            "mcp_call" => EventKind::McpCall,
            "web_fetch" => EventKind::WebFetch,
            "subagent" => EventKind::Subagent,
            "error" => EventKind::Error,
            "system" => EventKind::System,
            _ => return None,
        })
    }

    /// True for the "call" phase of a tool invocation.
    pub fn is_tool_call(self) -> bool {
        matches!(
            self,
            EventKind::ToolCall
                | EventKind::FileEdit
                | EventKind::FileRead
                | EventKind::ShellCommand
                | EventKind::McpCall
                | EventKind::WebFetch
                | EventKind::Subagent
        )
    }
}

/// Risk severity. Ordered: `None < Info < Low < Medium < High < Critical`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    None,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::None => "none",
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Integer rank stored in SQLite (`risk_max` columns).
    pub fn rank(self) -> i64 {
        self as i64
    }

    pub fn from_rank(r: i64) -> Self {
        match r {
            1 => Severity::Info,
            2 => Severity::Low,
            3 => Severity::Medium,
            4 => Severity::High,
            5 => Severity::Critical,
            _ => Severity::None,
        }
    }
}

/// A risk finding attached to an event. Highlight, never block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskTag {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    /// OWASP Top 10 for Agentic Applications id, e.g. `ASI02`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_id: Option<String>,
    /// True when the rule is a heuristic that may misfire (e.g. prompt
    /// injection detection). The UI labels these as such.
    #[serde(default)]
    pub heuristic: bool,
    /// Control references this finding is evidence for, e.g. `SOC2:CC8.1`
    /// (see `crate::controls`). Evidence only, never a compliance verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<String>,
    /// For heuristic detectors: how confident the detection is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<crate::injection::Confidence>,
}

/// How an exit code was obtained. Claude Code transcripts have no exit code
/// field, so it is usually parsed from text and therefore best-effort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitCodeOrigin {
    /// A structured field reported by the source.
    Reported,
    /// Parsed from output text such as `Exit code 1`. Best-effort.
    ParsedFromText,
    /// No failure was reported, so success (0) was assumed. Best-effort.
    InferredSuccess,
}

/// Tool output. `preview` is truncated and redacted before it is stored; the
/// full raw bytes live only in the blob store, addressed by `blob`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Output {
    pub preview: String,
    /// SHA-256 (hex) of the full output, which is kept in the blob store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    pub total_bytes: u64,
    pub truncated: bool,
}

/// A single hunk of a unified diff, in the shape Claude Code's
/// `structuredPatch` uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    /// Lines prefixed with `' '`, `'+'` or `'-'`.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Read,
    Create,
    Edit,
    Write,
    Delete,
}

impl FileOp {
    pub fn as_str(self) -> &'static str {
        match self {
            FileOp::Read => "read",
            FileOp::Create => "create",
            FileOp::Edit => "edit",
            FileOp::Write => "write",
            FileOp::Delete => "delete",
        }
    }
}

/// A change to a file, attached to file-edit events (or their results).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub op: FileOp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hunks: Vec<DiffHunk>,
}

/// Pointer to the exact raw source record an event was derived from. The raw
/// bytes are stored (zstd) in the blob store at ingest, so replay and verify
/// keep working after Claude Code deletes old transcripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRef {
    /// SHA-256 (hex) of the raw record bytes.
    pub blob: String,
    /// Where it was read from, for display only (file path, "hook", …).
    pub origin: String,
    /// 1-based line number within `origin`, if line-oriented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

/// A normalized event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    /// The readable dedupe key (`DedupeKey::as_key_string`) that `id` hashes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dedupe_key: String,
    pub session_id: String,
    /// Tool results point at their call; subagent events point at the
    /// `Subagent` event that launched them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<EventId>,
    /// Subagent identifier when this event happened inside a subagent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Ordering within a session. Assigned by the store when the event is
    /// first inserted (session-monotonic, so ties on `timestamp` keep ingest
    /// order). Adapters leave it at 0. Sort by `(timestamp, seq)`.
    pub seq: i64,
    pub timestamp: TimestampMs,
    pub kind: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    /// Text for prompts, assistant messages, thinking, errors and system
    /// notices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Normalized tool input (e.g. `{"command": "..."}` for shells).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Output>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code_origin: Option<ExitCodeOrigin>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileChange>,
    pub sources: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risks: Vec<RiskTag>,
    /// OpenTelemetry-compatible trace id (32 hex). See [`crate::trace`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// OpenTelemetry-compatible span id (16 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// AgentTrace surface: operational, cognitive or contextual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<crate::trace::Surface>,
    /// External-resource metadata (URLs, domains, SQL), when derivable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
}

impl Event {
    /// Highest severity across this event's risk tags.
    pub fn risk_max(&self) -> Severity {
        self.risks
            .iter()
            .map(|r| r.severity)
            .max()
            .unwrap_or_default()
    }
}

/// Token usage totals. Claude Code repeats usage on every content block of
/// one API message, so adapters must count each message id once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_creation: u64,
}

impl TokenUsage {
    pub fn add(&mut self, other: TokenUsage) {
        self.input += other.input;
        self.output += other.output;
        self.cache_read += other.cache_read;
        self.cache_creation += other.cache_creation;
    }

    pub fn total(&self) -> u64 {
        self.input + self.output + self.cache_read + self.cache_creation
    }
}

/// A session: one agent conversation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub agent: Agent,
    /// Taken from the records' `cwd`, never decoded from directory names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<TimestampMs>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub tokens: TokenUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

impl Session {
    /// A session with only its identity set; adapters fill in what each
    /// record reveals and the store merges them.
    pub fn new(id: impl Into<String>, agent: Agent) -> Self {
        Self {
            id: id.into(),
            agent,
            project_path: None,
            git_repo: None,
            git_branch: None,
            title: None,
            started_at: None,
            ended_at: None,
            models: Vec::new(),
            user: None,
            tokens: TokenUsage::default(),
            cost_usd: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_round_trips_through_str() {
        for k in [
            EventKind::UserPrompt,
            EventKind::AssistantMessage,
            EventKind::Thinking,
            EventKind::ToolCall,
            EventKind::ToolResult,
            EventKind::FileEdit,
            EventKind::FileRead,
            EventKind::ShellCommand,
            EventKind::McpCall,
            EventKind::WebFetch,
            EventKind::Subagent,
            EventKind::Error,
            EventKind::System,
        ] {
            assert_eq!(EventKind::parse(k.as_str()), Some(k));
            // serde and as_str agree
            assert_eq!(
                serde_json::to_value(k).ok(),
                Some(serde_json::Value::String(k.as_str().into()))
            );
        }
        assert_eq!(EventKind::parse("nope"), None);
    }

    #[test]
    fn severity_ranks_round_trip_and_order() {
        for s in [
            Severity::None,
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::from_rank(s.rank()), s);
            assert_eq!(
                serde_json::to_value(s)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .as_deref(),
                Some(s.as_str())
            );
        }
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info > Severity::None);
    }

    #[test]
    fn agent_serializes_kebab() {
        assert_eq!(
            serde_json::to_string(&Agent::ClaudeCode).ok().as_deref(),
            Some("\"claude-code\"")
        );
    }

    #[test]
    fn event_tolerates_unknown_fields_and_missing_optionals() {
        let json = r#"{"id":"ab","session_id":"s","seq":1,"timestamp":0,
            "kind":"tool_call","sources":["hook"],"future_field":42}"#;
        let e: Event = serde_json::from_str(json).expect("parses");
        assert_eq!(e.kind, EventKind::ToolCall);
        assert_eq!(e.risk_max(), Severity::None);
    }
}
