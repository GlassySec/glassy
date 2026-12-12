//! Claude Code hook spool adapter (`claude_code_hook`).
//!
//! Reads the per-session spool files written by `helmlock hook`
//! (`<data dir>/spool/<session>.jsonl`, see [`crate::hook`]) and turns each
//! hook payload into events with the **same dedupe keys** the transcript
//! adapter uses (`tool_use_id`, `prompt_id`), so an action reported by both
//! merges into one event. Hooks arrive first, which is what makes live mode
//! fast; the transcript fills in the rest later.
//!
//! Hook payload fields (`docs/status.md`): `session_id`, `prompt_id`,
//! `transcript_path`, `cwd`, `hook_event_name`, `agent_id`/`agent_type` inside
//! subagents; tool events add `tool_name`, `tool_input`, `tool_use_id`, and
//! after the call `tool_response`/`error`, `is_interrupt`, `duration_ms`;
//! `UserPromptSubmit` adds `prompt`.

use std::path::{Path, PathBuf};

use helmlock_core::ids::sha256_hex;
use helmlock_core::preview::make_preview;
use helmlock_core::{
    Agent, DedupeKey, Event, EventKind, ExitCodeOrigin, Output, Phase, RawRef, Session, Source,
    TimestampMs,
};
use serde_json::Value;

use super::claude_code::{classify_tool, file_change_from_result, file_for_call, parse_exit_code};
use crate::jsonl;
use crate::{Blob, IngestError, Observation, ObservationSink, PollStats, RawRecord, SourceAdapter};

pub struct HookSpoolAdapter {
    dir: PathBuf,
}

impl HookSpoolAdapter {
    pub fn new(spool_dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: spool_dir.into(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Spool files, sorted. Missing directory → none.
    pub fn spool_files(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        out.sort();
        out
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        for f in self.spool_files() {
            match self.poll_file(&f, sink) {
                Ok(s) => stats.add(s),
                Err(IngestError::Io { path, source }) => {
                    tracing::warn!(path = %path.display(), error = %source, "skipping unreadable spool file");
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
            "spool/{}",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        jsonl::poll_file(path, sink, |n, line, stats| {
            let obs = parse_line(&origin, n, line);
            if obs.is_none() {
                tracing::warn!(path = %origin, line = n, "malformed spool line");
                stats.malformed += 1;
            }
            obs
        })
    }
}

impl SourceAdapter for HookSpoolAdapter {
    fn name(&self) -> &'static str {
        "claude_code_hook"
    }
    fn agent(&self) -> Agent {
        Agent::ClaudeCode
    }
    fn discover(&self) -> Vec<PathBuf> {
        if self.dir.exists() {
            vec![self.dir.clone()]
        } else {
            Vec::new()
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|x| !x.is_empty())
}

/// One spool line → one observation (session metadata, plus events for
/// prompt and tool hooks). `None` if the line isn't a spool record.
#[doc(hidden)]
pub fn parse_line(origin: &str, line_no: u64, bytes: &[u8]) -> Option<Observation> {
    // Phase C: typed receipts (decisions, integrity events) written by the
    // hook next to the payloads. Chained in the ledger like any record.
    if let Some(receipt) = helmlock_core::policy::Receipt::from_line(bytes) {
        return Some(Observation {
            source: Source::Hook,
            raw: RawRecord {
                bytes: bytes.to_vec(),
                origin: origin.to_owned(),
                line: Some(line_no),
            },
            session: None,
            events: Vec::new(),
            usage: None,
            blobs: Vec::new(),
            tools: Vec::new(),
            receipts: vec![receipt],
            hooked_calls: Vec::new(),
        });
    }
    let rec: Value = serde_json::from_slice(bytes).ok()?;
    // Another agent's payload (Phase C hooks for Codex, Cursor, Gemini CLI,
    // or a caller identified as not Claude Code): its sessions come from
    // that agent's own transcripts, so never read it as Claude Code's.
    // Copilot CLI (C5) sends Claude-style payloads and has no published
    // transcript format, so its hook payloads are its sessions.
    let agent = match rec.get("agent").and_then(Value::as_str) {
        None => Agent::ClaudeCode,
        Some(a) if a == Agent::ClaudeCode.as_str() => Agent::ClaudeCode,
        Some(a) if a == Agent::CopilotCli.as_str() => Agent::CopilotCli,
        Some(_) => return None,
    };
    let ts: TimestampMs = rec.get("received_at")?.as_i64()?;
    let p = rec.get("payload")?;
    let session_id = s(p, "session_id")?.to_owned();
    let mut session = Session::new(&session_id, agent);
    session.project_path = s(p, "cwd").map(str::to_owned);
    session.started_at = Some(ts);
    session.ended_at = Some(ts);

    let raw = RawRef {
        blob: sha256_hex(bytes),
        origin: origin.to_owned(),
        line: Some(line_no),
    };
    let agent_id = s(p, "agent_id").map(str::to_owned);
    let event = |key: DedupeKey, kind: EventKind| Event {
        id: key.event_id(),
        dedupe_key: key.as_key_string(),
        session_id: session_id.clone(),
        parent_id: None,
        agent_id: agent_id.clone(),
        seq: 0,
        timestamp: ts,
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
        sources: vec![Source::Hook],
        raw: Some(raw.clone()),
        risks: Vec::new(),
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        surface: None,
        context: None,
    };
    let mut events = Vec::new();
    let mut blobs = Vec::new();
    let hook = s(p, "hook_event_name").unwrap_or("");
    match hook {
        "UserPromptSubmit" => {
            if let Some(text) = s(p, "prompt") {
                let prompt_id = s(p, "prompt_id").map(str::to_owned);
                let key = match (&prompt_id, &agent_id) {
                    (Some(pid), None) => DedupeKey::Prompt {
                        session_id: session_id.clone(),
                        prompt_id: pid.clone(),
                    },
                    _ => DedupeKey::fallback(&session_id, EventKind::UserPrompt, None, text, ts),
                };
                let mut e = event(key, EventKind::UserPrompt);
                e.prompt_id = prompt_id;
                e.text = Some(text.to_owned());
                events.push(e);
            }
        }
        "PreToolUse" | "PostToolUse" | "PostToolUseFailure" => {
            let name = s(p, "tool_name").unwrap_or("unknown").to_owned();
            let kind = classify_tool(&name);
            let input = p.get("tool_input").cloned();
            let id = s(p, "tool_use_id").map(str::to_owned);
            let input_text = input.as_ref().map(Value::to_string).unwrap_or_default();
            let call_key = |phase| match &id {
                Some(id) => DedupeKey::Tool {
                    session_id: session_id.clone(),
                    tool_use_id: id.clone(),
                    phase,
                },
                None => DedupeKey::fallback(
                    &session_id,
                    if phase == Phase::Call {
                        kind
                    } else {
                        EventKind::ToolResult
                    },
                    Some(&name),
                    &input_text,
                    ts,
                ),
            };
            let mut call = event(call_key(Phase::Call), kind);
            call.tool_name = Some(name.clone());
            call.tool_use_id = id.clone();
            call.file = input.as_ref().and_then(|i| file_for_call(&name, i));
            call.input = input;
            let call_id = call.id.clone();
            events.push(call);

            if hook != "PreToolUse" {
                let mut r = event(call_key(Phase::Result), EventKind::ToolResult);
                r.parent_id = Some(call_id);
                r.tool_name = Some(name);
                r.tool_use_id = id;
                r.duration_ms = p.get("duration_ms").and_then(Value::as_u64);
                let (text, response) = if hook == "PostToolUseFailure" {
                    r.is_error = true;
                    (s(p, "error").unwrap_or("").to_owned(), None)
                } else {
                    let resp = p.get("tool_response");
                    (response_text(resp), resp)
                };
                let (preview, truncated) = make_preview(&text);
                let blob = truncated.then(|| Blob::new(text.clone().into_bytes()));
                r.output = Some(Output {
                    preview,
                    blob: blob.as_ref().map(|b| b.hash.clone()),
                    total_bytes: text.len() as u64,
                    truncated,
                });
                blobs.extend(blob);
                if r.is_error {
                    if let Some(code) = parse_exit_code(&text) {
                        r.exit_code = Some(code);
                        r.exit_code_origin = Some(ExitCodeOrigin::ParsedFromText);
                    }
                } else if let Some(resp) = response.filter(|v| v.is_object()) {
                    if resp.get("stdout").is_some()
                        && resp.get("interrupted").and_then(Value::as_bool) != Some(true)
                    {
                        r.exit_code = Some(0);
                        r.exit_code_origin = Some(ExitCodeOrigin::InferredSuccess);
                    }
                    r.file = file_change_from_result(resp);
                }
                events.push(r);
            }
        }
        // SessionStart/End, Stop, SubagentStop, Notification, PreCompact, …:
        // session bounds only (still recorded and chained in the ledger).
        _ => {}
    }
    // The pre-execution hook saw this call (enforcement-gap detection).
    let hooked_calls = match (hook, s(p, "tool_use_id")) {
        ("PreToolUse", Some(id)) => vec![(session_id.clone(), id.to_owned())],
        _ => Vec::new(),
    };
    Some(Observation {
        source: Source::Hook,
        raw: RawRecord {
            bytes: bytes.to_vec(),
            origin: origin.to_owned(),
            line: Some(line_no),
        },
        session: Some(session),
        events,
        usage: None,
        blobs,
        tools: Vec::new(),
        receipts: Vec::new(),
        hooked_calls,
    })
}

/// What the agent saw from a tool, as text.
/// Public for the hook's session context (Phase C, C2).
pub fn response_text(resp: Option<&Value>) -> String {
    match resp {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(v) if v.get("stdout").is_some() => {
            let out = v.get("stdout").and_then(Value::as_str).unwrap_or("");
            let err = v.get("stderr").and_then(Value::as_str).unwrap_or("");
            if err.is_empty() {
                out.to_owned()
            } else {
                format!("{out}\n{err}")
            }
        }
        Some(v) => serde_json::to_string_pretty(v).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::spool_line;

    fn obs(payload: serde_json::Value) -> Option<Observation> {
        parse_line(
            "spool/s.jsonl",
            1,
            &spool_line(payload.to_string().as_bytes(), 1_000)[..],
        )
    }

    #[test]
    fn tool_hooks_use_the_transcript_dedupe_keys() {
        let o = obs(serde_json::json!({
            "session_id": "s", "hook_event_name": "PostToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": "toolu_1",
            "tool_input": {"command": "ls"},
            "tool_response": {"stdout": "a\nb", "stderr": "", "interrupted": false},
            "duration_ms": 12
        }));
        let o = o.expect("observation");
        assert_eq!(o.source, Source::Hook);
        assert_eq!(o.events.len(), 2);
        let (call, result) = (&o.events[0], &o.events[1]);
        assert_eq!(call.dedupe_key, r#"["tool","s","toolu_1","call"]"#);
        assert_eq!(call.kind, EventKind::ShellCommand);
        assert_eq!(result.dedupe_key, r#"["tool","s","toolu_1","result"]"#);
        assert_eq!(result.parent_id.as_ref(), Some(&call.id));
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.duration_ms, Some(12));
        assert_eq!(
            result.output.as_ref().map(|x| x.preview.as_str()),
            Some("a\nb")
        );
        assert_eq!(
            o.session.as_ref().and_then(|s| s.project_path.as_deref()),
            Some("/tmp/demo")
        );
    }

    #[test]
    fn failures_prompts_and_other_hooks() {
        let fail = obs(serde_json::json!({
            "session_id": "s", "hook_event_name": "PostToolUseFailure",
            "tool_name": "Bash", "tool_use_id": "t2", "tool_input": {"command": "false"},
            "error": "Exit code 1\nboom", "is_interrupt": false
        }))
        .expect("obs");
        let r = &fail.events[1];
        assert!(r.is_error);
        assert_eq!(r.exit_code, Some(1));
        assert_eq!(r.exit_code_origin, Some(ExitCodeOrigin::ParsedFromText));

        let prompt = obs(serde_json::json!({
            "session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt_id": "p1", "prompt": "hi"
        }))
        .expect("obs");
        assert_eq!(prompt.events[0].dedupe_key, r#"["prompt","s","p1"]"#);

        let pre = obs(serde_json::json!({
            "session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Read",
            "tool_use_id": "t3", "tool_input": {"file_path": "/tmp/demo/a.rs"}
        }))
        .expect("obs");
        assert_eq!(pre.events.len(), 1, "PreToolUse is the call only");
        assert_eq!(
            pre.events[0].file.as_ref().map(|f| f.path.as_str()),
            Some("/tmp/demo/a.rs")
        );

        let stop =
            obs(serde_json::json!({"session_id": "s", "hook_event_name": "Stop"})).expect("obs");
        assert!(stop.events.is_empty() && stop.session.is_some());

        assert!(parse_line("x", 1, b"{not json").is_none());
        assert!(
            obs(serde_json::json!({"hook_event_name": "Stop"})).is_none(),
            "no session id"
        );
    }
}
