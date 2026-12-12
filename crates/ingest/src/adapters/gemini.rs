//! Gemini CLI adapter: recorded chat sessions.
//!
//! Gemini CLI records every session under
//! `<GEMINI_CLI_HOME or ~>/.gemini/tmp/<project_hash>/chats/`:
//! - since about v0.39 (April 2026) as append-only `session-*.jsonl`: a
//!   `session_metadata` line, then message records. A message is appended
//!   again under the same `id` when it changes (a tool call gaining its
//!   result, token counts), and `$set`, `$patch` and `$rewindTo` lines edit
//!   earlier state;
//! - before that, as one `session-*.json` document
//!   `{sessionId, projectHash, startTime, lastUpdated, messages: [...]}`.
//!
//! Messages are `{id, timestamp, type: user|gemini|info|error|warning,
//! content, toolCalls: [{id, name, args, result, status, resultDisplay}],
//! thoughts: [{subject, description}], tokens, model}`. Ids map to dedupe
//! keys, so a message seen again (rewritten, patched, or in both a legacy
//! and a new file) merges instead of duplicating. A rewind doesn't erase
//! history: what happened stays recorded.
//!
//! The format is not a documented API (`chatRecordingService.ts` in
//! gemini-cli); parsing is tolerant and never stops an import.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use helmlock_core::{Agent, EventKind, Phase, Session, TokenUsage};
use serde_json::Value;

use super::common::{self, Rec, str_field};
use crate::{
    Blob, IngestError, MessageUsage, Observation, ObservationSink, PollStats, SourceAdapter, jsonl,
};

pub const GEMINI_HOME_ENV: &str = "GEMINI_CLI_HOME";
/// Legacy JSON sessions larger than this are skipped (with a warning).
const MAX_JSON_BYTES: u64 = 256 * 1024 * 1024;

/// Gemini CLI's state directory: `$GEMINI_CLI_HOME/.gemini`, else `~/.gemini`.
pub fn gemini_dir() -> Option<PathBuf> {
    common::dir_from_env(GEMINI_HOME_ENV, common::home).map(|h| h.join(".gemini"))
}

pub struct GeminiAdapter {
    /// `.gemini/tmp`
    root: PathBuf,
    warned: HashSet<String>,
}

impl GeminiAdapter {
    pub fn new(tmp_dir: impl Into<PathBuf>) -> Self {
        Self {
            root: tmp_dir.into(),
            warned: HashSet::new(),
        }
    }

    pub fn from_env() -> Option<Self> {
        gemini_dir().map(|d| Self::new(d.join("tmp")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<hash>/chats/**/*.{jsonl,json}` (subagents live in subdirectories).
    pub fn files(&self) -> Vec<PathBuf> {
        common::walk(&self.root, 4, &|p| {
            let in_chats = p.components().any(|c| c.as_os_str() == "chats");
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            in_chats && (name.ends_with(".jsonl") || name.ends_with(".json"))
        })
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        for f in self.files() {
            match self.poll_file(&f, sink) {
                Ok(s) => stats.add(s),
                Err(IngestError::Io { path, source }) => {
                    tracing::warn!(path = %path.display(), error = %source, "skipping unreadable Gemini CLI session");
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
            "gemini/{}",
            path.strip_prefix(&self.root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        );
        let session_id = session_id_of(path);
        let parent = parent_session_of(path);
        if path.extension().is_some_and(|e| e == "json") {
            return jsonl::poll_whole_file(path, sink, MAX_JSON_BYTES, |bytes, stats| {
                let doc: Value = match serde_json::from_slice(bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(path = %origin, error = %e, "malformed Gemini CLI session file");
                        stats.malformed += 1;
                        return Vec::new();
                    }
                };
                let mut out = Vec::new();
                if let Some(meta) = metadata_obs(&doc, &session_id, &origin, bytes) {
                    out.push(meta);
                }
                for (i, m) in doc
                    .get("messages")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let raw = serde_json::to_vec(m).unwrap_or_default();
                    if let Some(o) = message_obs(
                        m,
                        &session_id,
                        parent.as_deref(),
                        &origin,
                        Some(i as u64 + 1),
                        &raw,
                    ) {
                        out.push(o);
                    }
                }
                out
            });
        }
        jsonl::poll_file(path, sink, |n, line, stats| {
            self.parse_line(&session_id, parent.as_deref(), &origin, n, line, stats)
        })
    }

    fn parse_line(
        &mut self,
        session_id: &str,
        parent: Option<&str>,
        origin: &str,
        line_no: u64,
        bytes: &[u8],
        stats: &mut PollStats,
    ) -> Option<Observation> {
        let v: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path = %origin, line = line_no, error = %e, "malformed Gemini CLI line");
                stats.malformed += 1;
                return None;
            }
        };
        if str_field(&v, "type") == Some("session_metadata")
            || v.get("sessionId").is_some() && v.get("id").is_none()
        {
            return metadata_obs(&v, session_id, origin, bytes);
        }
        if let Some(set) = v.get("$set") {
            // A replaced message list: record each message (merges by id).
            if let Some(msgs) = set.get("messages").and_then(Value::as_array) {
                let mut first = None;
                for m in msgs {
                    let raw = serde_json::to_vec(m).unwrap_or_default();
                    if let Some(o) = message_obs(m, session_id, parent, origin, Some(line_no), &raw)
                        && first.is_none()
                    {
                        first = Some(o);
                    }
                }
                return first.or_else(|| metadata_obs(set, session_id, origin, bytes));
            }
            return metadata_obs(set, session_id, origin, bytes);
        }
        if v.get("$rewindTo").is_some() {
            // History stays recorded; nothing new happened.
            return None;
        }
        let msg = v.get("$patch").unwrap_or(&v);
        if msg.get("id").is_none() || msg.get("type").is_none() && v.get("$patch").is_none() {
            stats.unknown += 1;
            if self.warned.insert("unknown".into()) {
                tracing::warn!(path = %origin, line = line_no, "skipping unrecognized Gemini CLI line (warned once)");
            }
            return None;
        }
        message_obs(msg, session_id, parent, origin, Some(line_no), bytes)
    }
}

/// `session-<stamp>-<id>.jsonl` → its stem; subagent files keep their name.
pub fn session_id_of(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Subagent sessions live in `chats/<parent>/<id>.jsonl`.
fn parent_session_of(path: &Path) -> Option<String> {
    let dir = path.parent()?;
    (dir.file_name()? != "chats")
        .then(|| dir.file_name().map(|n| n.to_string_lossy().into_owned()))?
}

fn metadata_obs(v: &Value, session_id: &str, origin: &str, bytes: &[u8]) -> Option<Observation> {
    let mut s = Session::new(session_id, Agent::GeminiCli);
    s.started_at = common::timestamp(v.get("startTime"));
    s.ended_at = common::timestamp(v.get("lastUpdated")).or(s.started_at);
    s.project_path = str_field(v, "projectPath")
        .or_else(|| str_field(v, "cwd"))
        .map(str::to_owned);
    s.title = str_field(v, "summary").map(str::to_owned);
    Some(common::observation(
        bytes,
        origin,
        None,
        s,
        Vec::new(),
        Vec::new(),
    ))
}

/// Text of a tool call's result: `functionResponse.response.{output,error}`
/// parts, else `resultDisplay`.
fn result_text(tc: &Value) -> Option<String> {
    let from_parts: Vec<String> = tc
        .get("result")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let r = p
                .get("functionResponse")
                .and_then(|f| f.get("response"))
                .unwrap_or(p);
            r.get("output")
                .or_else(|| r.get("error"))
                .or_else(|| r.get("text"))
                .and_then(|o| {
                    o.as_str()
                        .map(str::to_owned)
                        .or_else(|| Some(o.to_string()))
                })
        })
        .collect();
    if !from_parts.is_empty() {
        return Some(from_parts.join("\n"));
    }
    match tc.get("resultDisplay") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        Some(v) => Some(v.to_string()),
    }
}

fn message_obs(
    m: &Value,
    session_id: &str,
    parent: Option<&str>,
    origin: &str,
    line: Option<u64>,
    raw: &[u8],
) -> Option<Observation> {
    let id = str_field(m, "id")?;
    let ts = common::timestamp(m.get("timestamp")).unwrap_or(0);
    let mut rec = Rec::new(session_id, ts, raw, origin, line);
    rec.agent_id = parent.map(|_| session_id.to_owned());
    let session_key = parent.unwrap_or(session_id);
    // Subagent events are filed under the parent session.
    rec.session_id = session_key.to_owned();
    let mut session = Session::new(session_key, Agent::GeminiCli);
    if ts > 0 {
        session.started_at = Some(ts);
        session.ended_at = Some(ts);
    }
    let key = |block: u32| helmlock_core::DedupeKey::Record {
        session_id: session_key.to_owned(),
        record_uuid: id.to_owned(),
        block,
    };
    let model = str_field(m, "model").map(str::to_owned);
    if let Some(mo) = &model {
        session.models.push(mo.clone());
    }
    let mut events = Vec::new();
    let mut blobs: Vec<Blob> = Vec::new();
    let content = m
        .get("displayContent")
        .and_then(common::text_of)
        .or_else(|| m.get("content").and_then(common::text_of))
        .filter(|t| !t.trim().is_empty());
    match str_field(m, "type").unwrap_or("") {
        "user" => {
            if let Some(text) = content {
                let mut e = rec.event(key(0), EventKind::UserPrompt);
                e.prompt_id = Some(id.to_owned());
                e.text = Some(text);
                events.push(e);
            }
        }
        "gemini" | "model" | "assistant" => {
            for (i, t) in m
                .get("thoughts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let text = [str_field(t, "subject"), str_field(t, "description")]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(": ");
                if !text.trim().is_empty() {
                    let mut e = rec.event(key(1 + i as u32), EventKind::Thinking);
                    e.text = Some(text);
                    e.model.clone_from(&model);
                    events.push(e);
                }
            }
            if let Some(text) = content {
                let mut e = rec.event(key(0), EventKind::AssistantMessage);
                e.text = Some(text);
                e.model.clone_from(&model);
                events.push(e);
            }
            for tc in m
                .get("toolCalls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(call_id) = str_field(tc, "id") else {
                    continue;
                };
                let name = str_field(tc, "name").unwrap_or("tool");
                let kind = common::tool_kind(name);
                let args = tc.get("args").cloned().unwrap_or(Value::Null);
                let mut call = rec.event(rec.tool_key(call_id, Phase::Call), kind);
                if let Some(t) = common::timestamp(tc.get("timestamp")) {
                    call.timestamp = t;
                }
                call.tool_name = Some(name.to_owned());
                call.tool_use_id = Some(call_id.to_owned());
                call.file = common::file_change(kind, name, &args);
                call.model.clone_from(&model);
                call.input = (!args.is_null()).then_some(args);
                let status = str_field(tc, "status").unwrap_or("");
                let text = result_text(tc);
                if text.is_some() || matches!(status, "success" | "error" | "cancelled") {
                    let mut r =
                        rec.event(rec.tool_key(call_id, Phase::Result), EventKind::ToolResult);
                    r.timestamp = call.timestamp;
                    r.tool_name = Some(name.to_owned());
                    r.tool_use_id = Some(call_id.to_owned());
                    r.parent_id = Some(call.id.clone());
                    r.is_error = matches!(status, "error" | "cancelled");
                    r.output = Some(common::output(
                        text.as_deref().unwrap_or(status),
                        &mut blobs,
                    ));
                    events.push(call);
                    events.push(r);
                } else {
                    events.push(call);
                }
            }
        }
        "error" | "warning" => {
            if let Some(text) = content {
                let mut e = rec.event(key(0), EventKind::Error);
                e.text = Some(text);
                e.is_error = true;
                events.push(e);
            }
        }
        "info" => {
            if let Some(text) = content {
                let mut e = rec.event(key(0), EventKind::System);
                e.text = Some(text);
                events.push(e);
            }
        }
        _ => {}
    }
    let usage = m.get("tokens").map(|t| {
        let n = |k: &str| t.get(k).and_then(Value::as_u64).unwrap_or(0);
        MessageUsage {
            session_id: session_key.to_owned(),
            message_id: id.to_owned(),
            usage: TokenUsage {
                input: n("input"),
                output: n("output"),
                cache_read: n("cached"),
                cache_creation: 0,
            },
        }
    });
    let mut obs = common::observation(raw, origin, line, session, events, blobs);
    obs.usage = usage;
    Some(obs)
}

/// Parse one session line, and the same bytes as a legacy session file
/// (fuzzing entry point).
#[doc(hidden)]
pub fn fuzz_line(bytes: &[u8]) -> Option<Observation> {
    if let Ok(doc) = serde_json::from_slice::<Value>(bytes) {
        for m in doc
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let _ = message_obs(m, "fuzz", None, "gemini/fuzz.json", Some(1), bytes);
        }
    }
    GeminiAdapter::new("/nonexistent-helmlock-fuzz").parse_line(
        "fuzz",
        Some("parent"),
        "gemini/fuzz.jsonl",
        1,
        bytes,
        &mut PollStats::default(),
    )
}

impl SourceAdapter for GeminiAdapter {
    fn name(&self) -> &'static str {
        "gemini_cli_chats"
    }
    fn agent(&self) -> Agent {
        Agent::GeminiCli
    }
    fn discover(&self) -> Vec<PathBuf> {
        if self.root.is_dir() {
            vec![self.root.clone()]
        } else {
            Vec::new()
        }
    }
}
