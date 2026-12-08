//! Hook protocols of Codex CLI, Cursor and Gemini CLI (Phase C, C1b), and
//! identifying which agent really called (DECISIONS #133).
//!
//! From the official docs and source, checked 2026-12-06
//! (`docs/research/phase-c.md` §1). **Not yet verified against captured
//! payloads from the real agents** (a maintainer step in C1b): field names
//! here follow the docs, and the parser is lenient where the docs are vague.
//!
//! Reply style, chosen for robustness (`docs/plan-phase-c.md`, "Hook
//! protocol per agent"): exit code 2 with a non-empty reason on stderr to
//! deny (the one form all three honor; an empty reason fails open in Codex
//! and Gemini), plus the documented JSON fields where they add something.

use glassbox_core::ids::DedupeKey;
use glassbox_core::model::{FileChange, FileOp};
use glassbox_core::policy::{Decision, Phase};
use glassbox_core::{Event, EventKind, Source};
use serde_json::{Value, json};

use crate::{Action, Outcome, Reply};

/// An agent glassbox has a hook protocol for, or one it can recognize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    Cursor,
    Gemini,
    /// GitHub Copilot CLI (C5): Claude-style payloads through its PascalCase
    /// hook aliases, so the Claude Code protocol.
    Copilot,
    /// Recognized when it runs Claude Code's hooks, but no protocol yet.
    Devin,
    /// An `--agent` value glassbox doesn't know: recorded, never enforced.
    Unknown,
}

impl AgentKind {
    pub const SUPPORTED: [AgentKind; 5] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::Cursor,
        AgentKind::Gemini,
        AgentKind::Copilot,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "claude-code",
            AgentKind::Codex => "codex",
            AgentKind::Cursor => "cursor",
            AgentKind::Gemini => "gemini-cli",
            AgentKind::Copilot => "copilot-cli",
            AgentKind::Devin => "devin",
            AgentKind::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "claude-code" | "claude" => Some(AgentKind::ClaudeCode),
            "codex" => Some(AgentKind::Codex),
            "cursor" => Some(AgentKind::Cursor),
            "gemini-cli" | "gemini" => Some(AgentKind::Gemini),
            "copilot-cli" | "copilot" => Some(AgentKind::Copilot),
            _ => None,
        }
    }

    /// Whether glassbox can enforce through this agent's hooks.
    pub fn enforces(self) -> bool {
        !matches!(self, AgentKind::Devin | AgentKind::Unknown)
    }
}

/// Which agent really sent `payload` to a hook installed for `installed`.
/// Several agents run hooks from Claude Code's settings files (Cursor by
/// default, Devin CLI by default), so "installed for Claude Code" isn't
/// proof the caller is Claude Code. `env` reads the hook's environment.
pub fn identify(
    installed: AgentKind,
    payload: &Value,
    env: &dyn Fn(&str) -> Option<String>,
) -> AgentKind {
    if installed != AgentKind::ClaudeCode {
        return installed;
    }
    if payload.get("cursor_version").is_some() || payload.get("conversation_id").is_some() {
        return AgentKind::Cursor;
    }
    if env("DEVIN_PROJECT_DIR").is_some_and(|v| !v.is_empty()) {
        return AgentKind::Devin;
    }
    AgentKind::ClaudeCode
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// A shell command from a tool input: a string, or an argv array (Codex),
/// where `bash -lc "<script>"` means the script.
fn command_of(input: &Value) -> Option<String> {
    match input.get("command")? {
        Value::String(c) => Some(c.clone()),
        Value::Array(argv) => {
            let parts: Vec<&str> = argv.iter().filter_map(Value::as_str).collect();
            match parts.as_slice() {
                [sh, flag, script]
                    if sh.ends_with("sh") && flag.starts_with('-') && flag.contains('c') =>
                {
                    Some((*script).to_owned())
                }
                _ => Some(parts.join(" ")),
            }
        }
        _ => None,
    }
}

/// The file a tool call touches, from the usual input keys.
fn file_of(kind: EventKind, tool: &str, input: &Value) -> Option<FileChange> {
    let path = [
        "file_path",
        "path",
        "absolute_path",
        "target_file",
        "filename",
    ]
    .iter()
    .find_map(|k| s(input, k))
    .map(str::to_owned)
    .or_else(|| {
        // Codex apply_patch: the patch text names the files.
        (tool == "apply_patch" || kind == EventKind::FileEdit)
            .then(|| {
                input
                    .get("command")
                    .or_else(|| input.get("patch"))
                    .or_else(|| input.get("input"))
            })
            .flatten()
            .and_then(Value::as_str)
            .and_then(|p| glassbox_ingest::patch_paths(p).into_iter().next())
    })?;
    let op = match kind {
        EventKind::FileRead => FileOp::Read,
        _ => FileOp::Edit,
    };
    Some(FileChange {
        path,
        op,
        hunks: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn tool_event(
    agent: AgentKind,
    session: &str,
    ts: i64,
    tool: &str,
    kind: EventKind,
    input: Value,
    call_id: Option<String>,
) -> Event {
    let key = match &call_id {
        Some(id) => DedupeKey::Tool {
            session_id: session.to_owned(),
            tool_use_id: id.clone(),
            phase: glassbox_core::ids::Phase::Call,
        },
        None => DedupeKey::fallback(session, kind, Some(tool), &input.to_string(), ts),
    };
    let mut e = blank_event(key, session, ts, kind);
    e.tool_name = Some(tool.to_owned());
    e.tool_use_id = call_id;
    e.file = file_of(kind, tool, &input);
    e.input = Some(input);
    let _ = agent;
    e
}

/// The action an agent's payload is about, for agents other than Claude
/// Code (whose payloads `claude::action` handles).
pub fn action(agent: AgentKind, payload: &Value, ts: i64) -> Option<Action> {
    match agent {
        AgentKind::Codex => codex_action(payload, ts),
        AgentKind::Cursor => cursor_action(payload, ts),
        AgentKind::Gemini => gemini_action(payload, ts),
        // Claude-style payloads: `claude::action`.
        AgentKind::ClaudeCode | AgentKind::Copilot | AgentKind::Devin | AgentKind::Unknown => None,
    }
}

fn mk(
    agent: AgentKind,
    session: String,
    phase: Phase,
    event: Event,
    project: Option<String>,
) -> Action {
    Action {
        agent: agent.as_str(),
        session,
        phase,
        event,
        project,
    }
}

/// Codex: Claude-like names (`PreToolUse`, `tool_name`, `tool_input`,
/// `tool_use_id`, `UserPromptSubmit` with `prompt`).
fn codex_action(p: &Value, ts: i64) -> Option<Action> {
    let session = s(p, "session_id")?.to_owned();
    let project = s(p, "cwd").map(str::to_owned);
    let phase = match s(p, "hook_event_name")? {
        "PreToolUse" => Phase::Pre,
        "PostToolUse" => Phase::Post,
        "UserPromptSubmit" => Phase::Prompt,
        _ => return None,
    };
    if phase == Phase::Prompt {
        return prompt_action(AgentKind::Codex, session, s(p, "prompt")?, ts, project);
    }
    let tool = s(p, "tool_name")?;
    let mut input = p.get("tool_input").cloned().unwrap_or(Value::Null);
    let kind = glassbox_ingest::tool_kind(tool);
    // Normalize argv commands to a string, so shell rules see the script.
    if kind == EventKind::ShellCommand
        && let Some(c) = command_of(&input)
        && let Value::Object(m) = &mut input
    {
        m.insert("command".into(), json!(c));
    }
    let mut e = tool_event(
        AgentKind::Codex,
        &session,
        ts,
        tool,
        kind,
        input,
        s(p, "tool_use_id").map(str::to_owned),
    );
    if phase == Phase::Post {
        e = with_output(e, p.get("tool_response").or_else(|| p.get("tool_output")));
    }
    Some(mk(AgentKind::Codex, session, phase, e, project))
}

/// Cursor (Agents Window): `conversation_id` is the session; dedicated
/// events for shell, MCP and file reads, plus `preToolUse` for every tool.
fn cursor_action(p: &Value, ts: i64) -> Option<Action> {
    let session = s(p, "conversation_id")
        .or_else(|| s(p, "session_id"))?
        .to_owned();
    let project = p
        .get("workspace_roots")
        .and_then(Value::as_array)
        .and_then(|r| r.first())
        .and_then(Value::as_str)
        .or_else(|| s(p, "cwd"))
        .map(str::to_owned);
    let call_id = s(p, "tool_use_id")
        .or_else(|| s(p, "tool_call_id"))
        .map(str::to_owned);
    let ev = |phase, tool: &str, kind, input: Value| {
        let e = tool_event(
            AgentKind::Cursor,
            &session,
            ts,
            tool,
            kind,
            input,
            call_id.clone(),
        );
        Some(mk(
            AgentKind::Cursor,
            session.clone(),
            phase,
            e,
            project.clone(),
        ))
    };
    match s(p, "hook_event_name")? {
        "beforeShellExecution" => ev(
            Phase::Pre,
            "Shell",
            EventKind::ShellCommand,
            json!({ "command": s(p, "command")? }),
        ),
        "beforeMCPExecution" => {
            let server = s(p, "mcp_server_name")
                .or_else(|| s(p, "server"))
                .unwrap_or("mcp");
            let name = s(p, "tool_name").unwrap_or("tool");
            let input = p.get("tool_input").cloned().unwrap_or(Value::Null);
            ev(
                Phase::Pre,
                &format!("mcp__{server}__{name}"),
                EventKind::McpCall,
                input,
            )
        }
        "beforeReadFile" => ev(
            Phase::Pre,
            "Read",
            EventKind::FileRead,
            json!({ "file_path": s(p, "file_path")? }),
        ),
        "preToolUse" | "postToolUse" | "postToolUseFailure" => {
            let tool = s(p, "tool_name")?;
            let input = p.get("tool_input").cloned().unwrap_or(Value::Null);
            let kind = glassbox_ingest::tool_kind(tool);
            let phase = if s(p, "hook_event_name") == Some("preToolUse") {
                Phase::Pre
            } else {
                Phase::Post
            };
            // Shell, MCP and file reads have their own pre hooks (which can
            // ask natively); decide those there, once.
            if phase == Phase::Pre
                && matches!(
                    kind,
                    EventKind::ShellCommand | EventKind::McpCall | EventKind::FileRead
                )
            {
                return None;
            }
            let mut a = ev(phase, tool, kind, input)?;
            if phase == Phase::Post {
                a.event = with_output(
                    a.event,
                    p.get("tool_output").or_else(|| p.get("tool_response")),
                );
            }
            Some(a)
        }
        "beforeSubmitPrompt" => prompt_action(
            AgentKind::Cursor,
            session.clone(),
            s(p, "prompt")?,
            ts,
            project.clone(),
        ),
        _ => None,
    }
}

/// Gemini CLI: `BeforeTool` / `AfterTool` with `tool_name` and
/// `tool_input`; `BeforeAgent` carries the prompt.
fn gemini_action(p: &Value, ts: i64) -> Option<Action> {
    let session = s(p, "session_id")?.to_owned();
    let project = s(p, "cwd").map(str::to_owned);
    let phase = match s(p, "hook_event_name")? {
        "BeforeTool" => Phase::Pre,
        "AfterTool" => Phase::Post,
        "BeforeAgent" => Phase::Prompt,
        _ => return None,
    };
    if phase == Phase::Prompt {
        return prompt_action(AgentKind::Gemini, session, s(p, "prompt")?, ts, project);
    }
    let tool = s(p, "tool_name")?;
    let input = p.get("tool_input").cloned().unwrap_or(Value::Null);
    let kind = glassbox_ingest::tool_kind(tool);
    let mut e = tool_event(AgentKind::Gemini, &session, ts, tool, kind, input, None);
    if phase == Phase::Post {
        e = with_output(e, p.get("tool_response"));
    }
    Some(mk(AgentKind::Gemini, session, phase, e, project))
}

fn prompt_action(
    agent: AgentKind,
    session: String,
    text: &str,
    ts: i64,
    project: Option<String>,
) -> Option<Action> {
    let key = DedupeKey::fallback(&session, EventKind::UserPrompt, None, text, ts);
    let mut e = blank_event(key, &session, ts, EventKind::UserPrompt);
    e.text = Some(text.to_owned());
    Some(mk(agent, session, Phase::Prompt, e, project))
}

/// Turn a call event into its result, carrying the (redacted) output.
fn with_output(call: Event, out: Option<&Value>) -> Event {
    let text = match out {
        Some(Value::String(t)) => t.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let mut r = call;
    r.kind = EventKind::ToolResult;
    let red = glassbox_core::redact::redact(&text).into_owned();
    let (preview, truncated) = glassbox_core::preview::make_preview(&red);
    r.output = Some(glassbox_core::model::Output {
        preview,
        blob: None,
        total_bytes: text.len() as u64,
        truncated,
    });
    r
}

fn deny_reason(o: &Outcome) -> String {
    let v = &o.verdict;
    let r = [v.message.as_str(), v.guidance.as_str()]
        .iter()
        .filter(|t| !t.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    if r.is_empty() {
        "Stopped by your glassbox policy.".to_owned()
    } else {
        r
    }
}

/// Approval outside the agent arrives in C3; until then an `ask` where the
/// agent has no usable prompt denies and says so.
fn no_prompt(reason: &str) -> String {
    format!(
        "{reason} (This needs the user's approval, and this agent can't ask for it here yet. Ask the user to run it themselves.)"
    )
}

fn json_reply(v: Value, exit_code: i32, stderr: Option<String>) -> Reply {
    let mut stdout = serde_json::to_vec(&v).unwrap_or_default();
    stdout.push(b'\n');
    Reply {
        stdout,
        stderr: stderr
            .map(|s| format!("{s}\n").into_bytes())
            .unwrap_or_default(),
        exit_code,
    }
}

fn deny(reason: String) -> Reply {
    Reply {
        stdout: Vec::new(),
        stderr: format!("{reason}\n").into_bytes(),
        exit_code: 2,
    }
}

/// The reply `agent` reads from the hook.
pub fn render(agent: AgentKind, action: &Action, o: &Outcome, payload: &Value) -> Reply {
    let v = &o.verdict;
    let event = s(payload, "hook_event_name").unwrap_or("");
    let paused = o.paused && !o.enforced && v.decision > Decision::Observe;
    let warn_text = if paused {
        format!(
            "glassbox enforcement is paused; this would have been `{}`: {}",
            v.decision.as_str(),
            v.message
        )
    } else {
        v.message.clone()
    };
    let enforce = o.enforced && action.phase == Phase::Pre;
    match agent {
        AgentKind::Codex | AgentKind::Gemini => {
            if enforce {
                // Neither has a usable native ask (Codex: unsupported, fails
                // open; Gemini: undocumented, can downgrade its own denies).
                let r = deny_reason(o);
                return deny(if v.decision == Decision::Ask {
                    no_prompt(&r)
                } else {
                    r
                });
            }
            let mut out = serde_json::Map::new();
            if paused
                || (matches!(v.decision, Decision::Warn | Decision::Guide) && !v.message.is_empty())
            {
                out.insert("systemMessage".into(), json!(warn_text));
            }
            // Codex accepts context before the tool; Gemini only after it.
            let context_ok = agent == AgentKind::Codex || action.phase == Phase::Post;
            if !paused && v.decision == Decision::Guide && !v.guidance.is_empty() && context_ok {
                out.insert(
                    "hookSpecificOutput".into(),
                    json!({ "hookEventName": event, "additionalContext": v.guidance }),
                );
            }
            if out.is_empty() {
                Reply::default()
            } else {
                json_reply(Value::Object(out), 0, None)
            }
        }
        AgentKind::Cursor => {
            let permission_hook = matches!(
                event,
                "beforeShellExecution" | "beforeMCPExecution" | "beforeReadFile" | "preToolUse"
            );
            if enforce {
                let r = deny_reason(o);
                // Native ask only on shell and MCP (ignored on preToolUse).
                if v.decision == Decision::Ask
                    && matches!(event, "beforeShellExecution" | "beforeMCPExecution")
                {
                    return json_reply(
                        json!({ "permission": "ask", "user_message": v.message, "agent_message": r }),
                        0,
                        None,
                    );
                }
                let r = if v.decision == Decision::Ask {
                    no_prompt(&r)
                } else {
                    r
                };
                // Exit 2 is the portable deny; the JSON adds the messages.
                return json_reply(
                    json!({ "permission": "deny", "user_message": v.message, "agent_message": r }),
                    2,
                    Some(r),
                );
            }
            let mut out = serde_json::Map::new();
            if permission_hook {
                // Invalid or missing JSON on a permission hook can block.
                out.insert("permission".into(), json!("allow"));
            }
            if paused
                || (matches!(v.decision, Decision::Warn | Decision::Guide) && !v.message.is_empty())
            {
                out.insert("user_message".into(), json!(warn_text));
            }
            if !paused
                && v.decision == Decision::Guide
                && !v.guidance.is_empty()
                && action.phase == Phase::Post
            {
                out.insert("additional_context".into(), json!(v.guidance));
            }
            if out.is_empty() {
                Reply::default()
            } else {
                json_reply(Value::Object(out), 0, None)
            }
        }
        AgentKind::ClaudeCode | AgentKind::Copilot | AgentKind::Devin | AgentKind::Unknown => {
            Reply::default()
        }
    }
}

/// An event with only its identity filled in.
fn blank_event(key: DedupeKey, session: &str, ts: i64, kind: EventKind) -> Event {
    Event {
        id: key.event_id(),
        dedupe_key: key.as_key_string(),
        session_id: session.to_owned(),
        parent_id: None,
        agent_id: None,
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
        raw: None,
        risks: Vec::new(),
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        surface: None,
        context: None,
    }
}

/// The reply when glassbox has nothing to decide for this payload. Cursor's
/// permission hooks still need a valid answer: missing or invalid JSON can
/// block (always, with `failClosed`).
pub fn nothing_to_decide(agent: AgentKind, payload: &Value) -> Reply {
    let permission_hook = matches!(
        s(payload, "hook_event_name"),
        Some("beforeShellExecution" | "beforeMCPExecution" | "beforeReadFile" | "preToolUse")
    );
    if agent == AgentKind::Cursor && permission_hook {
        json_reply(json!({ "permission": "allow" }), 0, None)
    } else {
        Reply::default()
    }
}

/// Whether the agent will show its own approval prompt for this call
/// (Phase C, C3): Claude Code unless the session never prompts, Cursor for
/// shell and MCP. Elsewhere glassbox asks.
pub fn native_ask(agent: AgentKind, value: &Value, payload: &[u8]) -> bool {
    match agent {
        AgentKind::ClaudeCode | AgentKind::Copilot => !crate::claude::never_prompts(payload),
        AgentKind::Cursor => matches!(
            value.get("hook_event_name").and_then(Value::as_str),
            Some("beforeShellExecution" | "beforeMCPExecution")
        ),
        _ => false,
    }
}
