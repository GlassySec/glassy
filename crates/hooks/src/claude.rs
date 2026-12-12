//! Claude Code's hook protocol (checked against the docs on 2026-12-06,
//! `docs/research/phase-c.md`):
//!
//! - `PreToolUse`: deny with `hookSpecificOutput.permissionDecision:
//!   "deny"` and a reason (shown to the model); ask natively with `"ask"`;
//!   add context for the model with `additionalContext`.
//! - Any event: `systemMessage` warns the user.
//! - The JSON goes to stdout with exit code 0.
//!
//! The payload is parsed with the importer's own parser
//! (`claude_hook::parse_line`), so the hook and the importer see exactly
//! the same event.

use helmlock_core::policy::{Decision, Phase};
use serde_json::{Value, json};

use crate::{Action, Outcome, Reply};

/// The action a Claude Code hook payload is about, if it is one helmlock
/// decides on (pre- and post-tool, prompt submit).
pub fn action(spool_line: &[u8]) -> Option<Action> {
    let rec: Value = serde_json::from_slice(spool_line).ok()?;
    let p = rec.get("payload")?;
    let hook = p.get("hook_event_name")?.as_str()?;
    let phase = match hook {
        "PreToolUse" => Phase::Pre,
        "PostToolUse" | "PostToolUseFailure" => Phase::Post,
        "UserPromptSubmit" => Phase::Prompt,
        _ => return None,
    };
    let obs = helmlock_ingest::adapters::claude_hook::parse_line("hook", 0, spool_line)?;
    let agent = obs
        .session
        .as_ref()
        .map_or(helmlock_core::Agent::ClaudeCode, |s| s.agent)
        .as_str();
    // Pre: the call. Post: the result (it carries the output), with the
    // call's tool name and input for rules that look at both.
    let mut events = obs.events.into_iter();
    let call = events.next()?;
    let event = match phase {
        Phase::Post => {
            let mut result = events.next().unwrap_or_else(|| call.clone());
            if result.input.is_none() {
                result.input = call.input.clone();
            }
            result
        }
        _ => call,
    };
    Some(Action {
        agent,
        session: event.session_id.clone(),
        phase,
        project: obs.session.and_then(|s| s.project_path),
        event,
    })
}

fn hook_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Pre => "PreToolUse",
        Phase::Post => "PostToolUse",
        Phase::Prompt => "UserPromptSubmit",
    }
}

/// Permission modes in which Claude Code doesn't prompt, so a native `ask`
/// would silently allow: deny instead (out-of-band approval comes in C3).
pub(crate) fn never_prompts(payload: &[u8]) -> bool {
    serde_json::from_slice::<Value>(payload)
        .ok()
        .and_then(|v| {
            v.get("permission_mode")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .is_some_and(|m| m == "bypassPermissions" || m == "dontAsk")
}

fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_owned(),
        (_, true) => a.to_owned(),
        _ => format!("{a} {b}"),
    }
}

/// The reply Claude Code reads from the hook.
pub fn render(action: &Action, o: &Outcome, payload: &[u8]) -> Reply {
    let v = &o.verdict;
    let event = hook_name(action.phase);
    let mut out = serde_json::Map::new();
    let mut specific = serde_json::Map::new();
    // Enforced wins over paused: self-protection stays on during a pause.
    if o.paused && !o.enforced && v.decision > Decision::Observe {
        out.insert(
            "systemMessage".into(),
            json!(format!(
                "helmlock enforcement is paused; this would have been `{}`: {}",
                v.decision.as_str(),
                v.message
            )),
        );
    } else if o.enforced && action.phase == Phase::Pre {
        let reason = join(&v.message, &v.guidance);
        let reason = if reason.is_empty() {
            "Stopped by your helmlock policy.".to_owned()
        } else {
            reason
        };
        let (decision, reason) = if v.decision == Decision::Ask && !never_prompts(payload) {
            ("ask", reason)
        } else if v.decision == Decision::Ask {
            (
                "deny",
                format!(
                    "{reason} (This needs the user's approval, but this session doesn't prompt for permission. Ask the user to run it, or to approve it after switching permission mode.)"
                ),
            )
        } else {
            ("deny", reason)
        };
        specific.insert("permissionDecision".into(), json!(decision));
        specific.insert("permissionDecisionReason".into(), json!(reason));
    } else {
        if matches!(v.decision, Decision::Warn | Decision::Guide) && !v.message.is_empty() {
            out.insert("systemMessage".into(), json!(v.message));
        }
        if v.decision == Decision::Guide && !v.guidance.is_empty() {
            specific.insert("additionalContext".into(), json!(v.guidance));
        }
    }
    if !specific.is_empty() {
        specific.insert("hookEventName".into(), json!(event));
        out.insert("hookSpecificOutput".into(), Value::Object(specific));
    }
    if out.is_empty() {
        return Reply::default();
    }
    let mut stdout = serde_json::to_vec(&Value::Object(out)).unwrap_or_default();
    stdout.push(b'\n');
    Reply {
        stdout,
        stderr: Vec::new(),
        exit_code: 0,
    }
}
