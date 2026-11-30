//! OpenAI Codex CLI adapter — **stub** (not in v0.1).
//!
//! To implement:
//! 1. Codex CLI writes session "rollout" JSONL files (historically under
//!    `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`; verify against the
//!    current Codex source before relying on this).
//! 2. Map its records to [`blackbox_core::Event`]s: user/assistant messages,
//!    `function_call` / `function_call_output` pairs (shell exec, apply_patch),
//!    using the call id as the dedupe `tool_use_id`.
//! 3. Reuse the generic incremental JSONL reader from the Claude Code adapter.
//! 4. Add synthetic fixtures; never commit real rollouts.

use std::path::PathBuf;

use blackbox_core::Agent;

use crate::SourceAdapter;

pub struct CodexAdapter;

impl SourceAdapter for CodexAdapter {
    fn name(&self) -> &'static str {
        "codex"
    }
    fn agent(&self) -> Agent {
        Agent::Codex
    }
    fn discover(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}
