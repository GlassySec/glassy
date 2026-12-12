//! Helpers shared by the Codex, Gemini CLI and Cursor adapters.

use std::path::{Path, PathBuf};

use helmlock_core::preview::make_preview;
use helmlock_core::{
    DedupeKey, Event, EventKind, FileChange, FileOp, Output, RawRef, Session, Source, TimestampMs,
};
use serde_json::Value;

use crate::{Blob, Observation, RawRecord};

/// Context for building the events of one source record.
pub(crate) struct Rec {
    pub session_id: String,
    pub ts: TimestampMs,
    pub raw: RawRef,
    pub agent_id: Option<String>,
}

impl Rec {
    pub fn new(
        session_id: &str,
        ts: TimestampMs,
        bytes: &[u8],
        origin: &str,
        line: Option<u64>,
    ) -> Self {
        Self {
            session_id: session_id.to_owned(),
            ts,
            raw: RawRef {
                blob: helmlock_core::ids::sha256_hex(bytes),
                origin: origin.to_owned(),
                line,
            },
            agent_id: None,
        }
    }

    pub fn event(&self, key: DedupeKey, kind: EventKind) -> Event {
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
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            surface: None,
            context: None,
        }
    }

    /// Key for a record without stable ids: its line and block (and the
    /// subagent, whose transcript is a separate file in the same session).
    pub fn line_key(&self, line: u64, block: u32) -> DedupeKey {
        DedupeKey::Record {
            session_id: self.session_id.clone(),
            record_uuid: match &self.agent_id {
                Some(a) => format!("{a}:line:{line}"),
                None => format!("line:{line}"),
            },
            block,
        }
    }

    pub fn tool_key(&self, id: &str, phase: helmlock_core::Phase) -> DedupeKey {
        DedupeKey::Tool {
            session_id: self.session_id.clone(),
            tool_use_id: id.to_owned(),
            phase,
        }
    }
}

/// A tool output as an [`Output`]: redacted preview, full text as a blob
/// when the preview was cut.
pub(crate) fn output(text: &str, blobs: &mut Vec<Blob>) -> Output {
    let (preview, truncated) = make_preview(text);
    let blob = truncated.then(|| Blob::new(text.as_bytes().to_vec()));
    let o = Output {
        preview,
        blob: blob.as_ref().map(|b| b.hash.clone()),
        total_bytes: text.len() as u64,
        truncated,
    };
    blobs.extend(blob);
    o
}

pub(crate) fn observation(
    bytes: &[u8],
    origin: &str,
    line: Option<u64>,
    session: Session,
    events: Vec<Event>,
    blobs: Vec<Blob>,
) -> Observation {
    Observation {
        source: Source::Transcript,
        raw: RawRecord {
            bytes: bytes.to_vec(),
            origin: origin.to_owned(),
            line,
        },
        session: Some(session),
        events,
        usage: None,
        blobs,
        tools: Vec::new(),
        receipts: Vec::new(),
        hooked_calls: Vec::new(),
    }
}

/// The event kind of a tool call, across agents' naming conventions.
pub fn tool_kind(name: &str) -> EventKind {
    let n = name.to_ascii_lowercase();
    if n.starts_with("mcp__") || n.starts_with("mcp_") {
        return EventKind::McpCall;
    }
    match n.as_str() {
        "bash" | "shell" | "run_shell_command" | "exec_command" | "local_shell" | "terminal"
        | "run_terminal_cmd" | "powershell" | "container.exec" | "unified_exec" => {
            EventKind::ShellCommand
        }
        "read" | "read_file" | "read_many_files" | "view" | "readfile" | "open_file" => {
            EventKind::FileRead
        }
        "edit" | "write" | "write_file" | "replace" | "apply_patch" | "strreplace"
        | "str_replace" | "multiedit" | "edit_file" | "search_replace" | "create_file"
        | "delete_file" | "notebookedit" => EventKind::FileEdit,
        "webfetch" | "web_fetch" | "fetch" | "google_web_search" | "web_search" | "websearch" => {
            EventKind::WebFetch
        }
        "task" | "agent" | "subagent" => EventKind::Subagent,
        _ => EventKind::ToolCall,
    }
}

/// Unknown tools that take a command line are shells (SDK tools have
/// arbitrary names like `run_command`).
pub(crate) fn refine_kind(kind: EventKind, input: Option<&Value>) -> EventKind {
    if kind == EventKind::ToolCall
        && input.is_some_and(|i| {
            i.get("command")
                .is_some_and(|c| c.is_string() || c.is_array())
                || i.get("cmd").is_some_and(Value::is_string)
        })
    {
        EventKind::ShellCommand
    } else {
        kind
    }
}

/// The file a tool input refers to, if any.
pub(crate) fn input_path(input: &Value) -> Option<String> {
    [
        "file_path",
        "path",
        "absolute_path",
        "target_file",
        "filePath",
        "filename",
        "notebook_path",
    ]
    .iter()
    .find_map(|k| input.get(*k).and_then(Value::as_str))
    .filter(|p| !p.is_empty())
    .map(str::to_owned)
}

/// A file change for read/edit tools.
pub(crate) fn file_change(kind: EventKind, name: &str, input: &Value) -> Option<FileChange> {
    let path = input_path(input)?;
    let op = match kind {
        EventKind::FileRead => FileOp::Read,
        EventKind::FileEdit => match name.to_ascii_lowercase().as_str() {
            "write" | "write_file" | "create_file" => FileOp::Write,
            "delete_file" => FileOp::Delete,
            _ => FileOp::Edit,
        },
        _ => return None,
    };
    Some(FileChange {
        path,
        op,
        hunks: Vec::new(),
    })
}

/// Text of a content field: a string, or an array of `{text}` parts.
pub(crate) fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let t: Vec<&str> = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str).or_else(|| p.as_str()))
                .collect();
            (!t.is_empty()).then(|| t.join("\n"))
        }
        _ => None,
    }
}

pub(crate) fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// Last modification time in Unix ms.
pub(crate) fn mtime_ms(path: &Path) -> Option<TimestampMs> {
    let t = std::fs::metadata(path).ok()?.modified().ok()?;
    let d = t.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(d.as_millis()).ok()
}

/// A timestamp: RFC 3339 string, or Unix seconds/milliseconds number.
pub(crate) fn timestamp(v: Option<&Value>) -> Option<TimestampMs> {
    match v? {
        Value::String(s) => helmlock_core::time::parse_rfc3339_ms(s),
        Value::Number(n) => {
            let x = n.as_i64()?;
            // Seconds before ~2286 are below 1e10.
            Some(if x < 10_000_000_000 { x * 1000 } else { x })
        }
        _ => None,
    }
}

/// Files under `root` (not following symlinked directories, bounded depth)
/// for which `keep(path)` is true, sorted.
pub(crate) fn walk(root: &Path, max_depth: usize, keep: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let p = entry.path();
            if ft.is_dir() && depth < max_depth {
                stack.push((p, depth + 1));
            } else if ft.is_file() && keep(&p) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

/// A directory from an environment variable, else `default`.
pub(crate) fn dir_from_env(
    var: &str,
    default: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    // `HELMLOCK_*` variables fall back to their old `GLASSBOX_*` names.
    match helmlock_core::product::env_var_os(var) {
        Some(v) => Some(PathBuf::from(v)),
        None => default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tool_kinds_across_agents() {
        assert_eq!(tool_kind("Shell"), EventKind::ShellCommand);
        assert_eq!(tool_kind("run_shell_command"), EventKind::ShellCommand);
        assert_eq!(tool_kind("exec_command"), EventKind::ShellCommand);
        assert_eq!(tool_kind("apply_patch"), EventKind::FileEdit);
        assert_eq!(tool_kind("StrReplace"), EventKind::FileEdit);
        assert_eq!(tool_kind("read_file"), EventKind::FileRead);
        assert_eq!(tool_kind("web_fetch"), EventKind::WebFetch);
        assert_eq!(tool_kind("mcp__github__x"), EventKind::McpCall);
        assert_eq!(tool_kind("update_plan"), EventKind::ToolCall);
        assert_eq!(
            file_change(
                EventKind::FileEdit,
                "write_file",
                &json!({"file_path": "/a"})
            )
            .map(|f| f.op),
            Some(FileOp::Write)
        );
        assert_eq!(
            text_of(&json!([{"text": "a"}, {"text": "b"}])).as_deref(),
            Some("a\nb")
        );
        assert_eq!(
            timestamp(Some(&json!(1_700_000_000))),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            timestamp(Some(&json!("2026-01-01T00:00:00Z"))),
            Some(1_767_225_600_000)
        );
    }
}
