//! OpenAI Codex CLI adapter: rollout transcripts.
//!
//! Codex writes one JSONL "rollout" per session under
//! `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-<timestamp>-<id>.jsonl`
//! (`CODEX_HOME` defaults to `~/.codex`). Each line is
//! `{timestamp, type, payload}`:
//! - `session_meta` (first line: id, cwd, git) and `turn_context` (cwd, model);
//! - `event_msg`: `user_message` (the prompt as typed), `agent_message`,
//!   `token_count`, …;
//! - `response_item`: `message` (assistant output; user/developer messages
//!   carry injected context and are skipped in favor of `user_message`),
//!   `reasoning`, `function_call` / `custom_tool_call` and their `*_output`
//!   lines linked by `call_id`, `local_shell_call`, `web_search_call`.
//!
//! The format is not documented by OpenAI (it mirrors `codex-rs`' rollout
//! types), so parsing is tolerant: unknown types are counted and skipped,
//! malformed lines never stop an import.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use glassbox_core::{Agent, EventKind, ExitCodeOrigin, Phase, Session, TimestampMs};
use serde_json::{Value, json};

use super::common::{self, Rec, str_field};
use crate::{Blob, IngestError, Observation, ObservationSink, PollStats, SourceAdapter, jsonl};

pub const CODEX_HOME_ENV: &str = "CODEX_HOME";

/// Codex's home directory: `$CODEX_HOME`, else `~/.codex`.
pub fn codex_home() -> Option<PathBuf> {
    common::dir_from_env(CODEX_HOME_ENV, || common::home().map(|h| h.join(".codex")))
}

pub struct CodexAdapter {
    root: PathBuf,
    warned: HashSet<String>,
    /// Model per session from `turn_context` (applied to later events).
    models: HashMap<String, String>,
}

impl CodexAdapter {
    /// Read rollouts under `sessions_dir`.
    pub fn new(sessions_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: sessions_dir.into(),
            warned: HashSet::new(),
            models: HashMap::new(),
        }
    }

    pub fn from_env() -> Option<Self> {
        codex_home().map(|h| Self::new(h.join("sessions")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn files(&self) -> Vec<PathBuf> {
        common::walk(&self.root, 5, &|p| {
            p.extension().is_some_and(|e| e == "jsonl")
        })
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        for f in self.files() {
            match self.poll_file(&f, sink) {
                Ok(s) => stats.add(s),
                Err(IngestError::Io { path, source }) => {
                    tracing::warn!(path = %path.display(), error = %source, "skipping unreadable Codex rollout");
                    stats.files_failed += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(stats)
    }

    pub fn poll_file(
        &mut self,
        path: &Path,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        let origin = format!(
            "codex/{}",
            path.strip_prefix(&self.root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        );
        let session_id = session_id_of(path);
        jsonl::poll_file(path, sink, |n, line, stats| {
            self.parse_line(&session_id, &origin, n, line, stats)
        })
    }

    fn parse_line(
        &mut self,
        session_id: &str,
        origin: &str,
        line_no: u64,
        bytes: &[u8],
        stats: &mut PollStats,
    ) -> Option<Observation> {
        let v: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path = %origin, line = line_no, error = %e, "malformed Codex rollout line");
                stats.malformed += 1;
                return None;
            }
        };
        let ts: TimestampMs = common::timestamp(v.get("timestamp")).unwrap_or(0);
        let ty = str_field(&v, "type").unwrap_or("");
        let p = v.get("payload").cloned().unwrap_or(Value::Null);
        let mut session = Session::new(session_id, Agent::Codex);
        if ts > 0 {
            session.started_at = Some(ts);
            session.ended_at = Some(ts);
        }
        let rec = Rec::new(session_id, ts, bytes, origin, Some(line_no));
        let mut events = Vec::new();
        let mut blobs: Vec<Blob> = Vec::new();
        let model = self.models.get(session_id).cloned();

        match ty {
            "session_meta" => {
                session.project_path = str_field(&p, "cwd").map(str::to_owned);
                session.git_branch = p
                    .get("git")
                    .and_then(|g| str_field(g, "branch"))
                    .map(str::to_owned);
                if let Some(t) = common::timestamp(p.get("timestamp")) {
                    session.started_at = Some(t);
                }
            }
            "turn_context" => {
                session.project_path = str_field(&p, "cwd").map(str::to_owned);
                if let Some(m) = str_field(&p, "model") {
                    self.models.insert(session_id.to_owned(), m.to_owned());
                    session.models.push(m.to_owned());
                }
            }
            "event_msg" => {
                if str_field(&p, "type") == Some("user_message")
                    && let Some(text) = str_field(&p, "message").filter(|t| !t.trim().is_empty())
                {
                    let mut e = rec.event(rec.line_key(line_no, 0), EventKind::UserPrompt);
                    e.text = Some(text.to_owned());
                    e.prompt_id = Some(format!("line:{line_no}"));
                    events.push(e);
                }
            }
            "response_item" => {
                let item = str_field(&p, "type").unwrap_or("");
                match item {
                    "message" if str_field(&p, "role") == Some("assistant") => {
                        if let Some(text) = p
                            .get("content")
                            .and_then(common::text_of)
                            .filter(|t| !t.trim().is_empty())
                        {
                            let mut e =
                                rec.event(rec.line_key(line_no, 0), EventKind::AssistantMessage);
                            e.text = Some(text);
                            e.model = model;
                            events.push(e);
                        }
                    }
                    "message" => {}
                    "reasoning" => {
                        let text = p
                            .get("summary")
                            .and_then(common::text_of)
                            .or_else(|| p.get("content").and_then(common::text_of));
                        if let Some(text) = text.filter(|t| !t.trim().is_empty()) {
                            let mut e = rec.event(rec.line_key(line_no, 0), EventKind::Thinking);
                            e.text = Some(text);
                            e.model = model;
                            events.push(e);
                        }
                    }
                    "function_call" | "custom_tool_call" | "local_shell_call"
                    | "web_search_call" => {
                        if let Some(e) = call_event(&rec, item, &p, model) {
                            events.push(e);
                        }
                    }
                    "function_call_output" | "custom_tool_call_output" => {
                        if let Some(e) = output_event(&rec, &p, &mut blobs) {
                            events.push(e);
                        }
                    }
                    other => {
                        self.unknown(origin, &format!("response_item.{other}"), stats);
                    }
                }
            }
            "compacted" => {}
            other => {
                self.unknown(origin, other, stats);
                return None;
            }
        }
        Some(common::observation(
            bytes,
            origin,
            Some(line_no),
            session,
            events,
            blobs,
        ))
    }

    fn unknown(&mut self, origin: &str, ty: &str, stats: &mut PollStats) {
        stats.unknown += 1;
        if self.warned.insert(ty.to_owned()) {
            tracing::warn!(path = %origin, record_type = ty, "skipping unknown Codex record type (warned once per type)");
        }
    }
}

/// Session id: the UUID at the end of `rollout-<timestamp>-<uuid>.jsonl`,
/// else the file stem. Derived from the name so every incremental read of
/// the file agrees.
pub fn session_id_of(path: &Path) -> String {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if stem.len() >= 36 {
        let tail = &stem[stem.len() - 36..];
        if tail.chars().filter(|c| *c == '-').count() == 4
            && tail.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            return tail.to_owned();
        }
    }
    stem
}

/// A shell command from Codex's `command` (array of argv) or `cmd` (string).
fn command_of(args: &Value) -> Option<String> {
    if let Some(s) = args
        .get("cmd")
        .or_else(|| args.get("command"))
        .and_then(Value::as_str)
    {
        return Some(s.to_owned());
    }
    let argv: Vec<&str> = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // `["bash", "-lc", "<script>"]` is the script.
    if argv.len() == 3
        && matches!(argv[0], "bash" | "sh" | "zsh")
        && argv[1].starts_with('-')
        && argv[1].contains('c')
    {
        return Some(argv[2].to_owned());
    }
    Some(
        argv.iter()
            .map(|a| {
                if a.is_empty()
                    || a.chars()
                        .any(|c| c.is_whitespace() || "'\"$`\\|&;<>()".contains(c))
                {
                    format!("'{}'", a.replace('\'', "'\\''"))
                } else {
                    (*a).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Paths named in an `apply_patch` envelope.
pub fn patch_paths(patch: &str) -> Vec<String> {
    patch
        .lines()
        .filter_map(|l| {
            ["*** Update File: ", "*** Add File: ", "*** Delete File: "]
                .iter()
                .find_map(|p| l.strip_prefix(p))
        })
        .map(|p| p.trim().to_owned())
        .collect()
}

fn call_event(
    rec: &Rec,
    item: &str,
    p: &Value,
    model: Option<String>,
) -> Option<glassbox_core::Event> {
    let call_id = str_field(p, "call_id").or_else(|| str_field(p, "id"))?;
    let mut name = str_field(p, "name").unwrap_or(item).to_owned();
    let mut input: Value = match item {
        "function_call" => {
            let raw = p.get("arguments");
            match raw {
                Some(Value::String(s)) => {
                    serde_json::from_str(s).unwrap_or(Value::String(s.clone()))
                }
                Some(v) => v.clone(),
                None => Value::Null,
            }
        }
        "custom_tool_call" => match p.get("input") {
            Some(Value::String(s)) if name == "apply_patch" => json!({ "patch": s }),
            Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(json!({ "input": s })),
            Some(v) => v.clone(),
            None => Value::Null,
        },
        "local_shell_call" => {
            name = "local_shell".into();
            p.get("action")
                .and_then(|a| a.get("exec").or(Some(a)))
                .cloned()
                .unwrap_or(Value::Null)
        }
        _ => {
            name = "web_search".into();
            p.get("action").cloned().unwrap_or(Value::Null)
        }
    };
    let mut kind = common::tool_kind(&name);
    // Unknown tools that take a command line are shells.
    if kind == EventKind::ToolCall && (input.get("command").is_some() || input.get("cmd").is_some())
    {
        kind = EventKind::ShellCommand;
    }
    if kind == EventKind::ShellCommand
        && let Some(cmd) = command_of(&input)
    {
        let mut obj = serde_json::Map::new();
        obj.insert("command".into(), Value::String(cmd));
        for k in ["workdir", "cwd", "timeout_ms", "justification"] {
            if let Some(v) = input.get(k) {
                obj.insert(k.into(), v.clone());
            }
        }
        input = Value::Object(obj);
    }
    let mut e = rec.event(rec.tool_key(call_id, Phase::Call), kind);
    e.tool_name = Some(name.clone());
    e.tool_use_id = Some(call_id.to_owned());
    e.model = model;
    e.file = if name == "apply_patch" {
        input
            .get("patch")
            .and_then(Value::as_str)
            .and_then(|patch| patch_paths(patch).into_iter().next())
            .map(|path| glassbox_core::FileChange {
                path,
                op: glassbox_core::FileOp::Edit,
                hunks: Vec::new(),
            })
    } else {
        common::file_change(kind, &name, &input)
    };
    e.input = (!input.is_null()).then_some(input);
    Some(e)
}

fn output_event(rec: &Rec, p: &Value, blobs: &mut Vec<Blob>) -> Option<glassbox_core::Event> {
    let call_id = str_field(p, "call_id")?;
    let mut e = rec.event(rec.tool_key(call_id, Phase::Result), EventKind::ToolResult);
    e.tool_use_id = Some(call_id.to_owned());
    e.parent_id = Some(rec.tool_key(call_id, Phase::Call).event_id());
    // `output` is text, or a JSON string/object `{output, metadata: {exit_code, duration_seconds}}`.
    let raw = p.get("output").cloned().unwrap_or(Value::Null);
    let parsed = match &raw {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .filter(Value::is_object),
        Value::Object(_) => Some(raw.clone()),
        _ => None,
    };
    let text = match (&parsed, &raw) {
        (Some(o), _) => o
            .get("output")
            .or_else(|| o.get("content"))
            .and_then(common::text_of)
            .unwrap_or_default(),
        (None, Value::String(s)) => s.clone(),
        (None, v) => common::text_of(v).unwrap_or_default(),
    };
    if let Some(meta) = parsed.as_ref().and_then(|o| o.get("metadata")) {
        if let Some(code) = meta.get("exit_code").and_then(Value::as_i64) {
            e.exit_code = i32::try_from(code).ok();
            e.exit_code_origin = Some(ExitCodeOrigin::Reported);
            e.is_error = code != 0;
        }
        if let Some(s) = meta.get("duration_seconds").and_then(Value::as_f64) {
            e.duration_ms = Some((s * 1000.0).max(0.0) as u64);
        }
    }
    if p.get("success").and_then(Value::as_bool) == Some(false) {
        e.is_error = true;
    }
    e.output = Some(common::output(&text, blobs));
    Some(e)
}

/// Parse one rollout line in isolation (fuzzing entry point).
#[doc(hidden)]
pub fn fuzz_line(bytes: &[u8]) -> Option<Observation> {
    CodexAdapter::new("/nonexistent-glassbox-fuzz").parse_line(
        "fuzz",
        "codex/fuzz.jsonl",
        1,
        bytes,
        &mut PollStats::default(),
    )
}

impl SourceAdapter for CodexAdapter {
    fn name(&self) -> &'static str {
        "codex_rollouts"
    }
    fn agent(&self) -> Agent {
        Agent::Codex
    }
    fn discover(&self) -> Vec<PathBuf> {
        if self.root.is_dir() {
            vec![self.root.clone()]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_and_patches() {
        assert_eq!(
            command_of(&json!({"command": ["bash", "-lc", "ls -la | head"]})).as_deref(),
            Some("ls -la | head")
        );
        assert_eq!(
            command_of(&json!({"command": ["git", "commit", "-m", "a b"]})).as_deref(),
            Some("git commit -m 'a b'")
        );
        assert_eq!(
            command_of(&json!({"cmd": "cargo test"})).as_deref(),
            Some("cargo test")
        );
        assert_eq!(
            patch_paths(
                "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-a\n+b\n*** Add File: b.rs\n*** End Patch"
            ),
            ["src/a.rs", "b.rs"]
        );
        // A UUID-shaped id, assembled so no UUID literal is in the source.
        let id = ["aaaaaaaa", "bbbb", "cccc", "dddd", "eeeeeeeeeeee"].join("-");
        assert_eq!(
            session_id_of(Path::new(&format!(
                "rollout-2026-01-01T00-00-00-{id}.jsonl"
            ))),
            id
        );
        assert_eq!(
            session_id_of(Path::new("codex-sess-a.jsonl")),
            "codex-sess-a"
        );
    }
}
