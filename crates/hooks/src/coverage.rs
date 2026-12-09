//! What glassbox covers in each agent (Phase C, C5), as data. `glassbox
//! coverage` prints it, and `docs/enforcement-coverage.md` is generated
//! from it (a test fails when they disagree), so the docs can't drift
//! from the code.

use serde::Serialize;

/// One agent's coverage.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Coverage {
    pub agent: &'static str,
    pub label: &'static str,
    /// Hook events `glassbox install` sets up.
    pub events: &'static [&'static str],
    /// What the pre-execution hook sees.
    pub pre_tool_sees: &'static str,
    pub block: &'static str,
    pub native_ask: &'static str,
    /// How guidance reaches the model.
    pub guidance: &'static str,
    /// Whether post-tool hooks carry the tool's output (provenance, C2).
    pub post_output: &'static str,
    /// What happens when the hook fails, and the switch for it.
    pub on_failure: &'static str,
    pub timeout: &'static str,
    /// Where replay and findings come from.
    pub replay: &'static str,
    pub managed: &'static str,
    pub known_gaps: &'static [&'static str],
    /// When the agent's documentation was last checked.
    pub verified: &'static str,
}

pub const COVERAGE: [Coverage; 5] = [
    Coverage {
        agent: "claude-code",
        label: "Claude Code",
        events: &[
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "Stop",
            "SessionEnd",
        ],
        pre_tool_sees: "every tool call, including MCP and subagents",
        block: "JSON deny with a reason",
        native_ask: "yes (glassbox asks in sessions that never prompt)",
        guidance: "additionalContext before the tool",
        post_output: "yes",
        on_failure: "open; closed once a rule asks or blocks (onFailure)",
        timeout: "5 s, or the approval wait + 30 s when a rule asks",
        replay: "transcripts (and the hook spool)",
        managed: "`install --managed`: managed-settings drop-in; `--lock` allows managed hooks only",
        known_gaps: &["sessions started before install have no hooks until restarted"],
        verified: "2026-12-06",
    },
    Coverage {
        agent: "codex",
        label: "Codex CLI",
        events: &["PreToolUse", "PostToolUse", "UserPromptSubmit"],
        pre_tool_sees: "shell, apply_patch, MCP and local tools",
        block: "exit 2 with a reason",
        native_ask: "no: glassbox asks",
        guidance: "additionalContext before the tool",
        post_output: "yes (documented; to confirm with hook-fields)",
        on_failure: "open; closed once a rule asks or blocks (onFailure)",
        timeout: "10 s, or the approval wait + 30 s when a rule asks",
        replay: "rollout transcripts",
        managed: "`install --managed`: system hooks.json; lock in requirements.toml by hand",
        known_gaps: &[
            "hosted tools such as web search have no hook",
            "new hooks run only after review in /hooks",
        ],
        verified: "2026-12-06",
    },
    Coverage {
        agent: "cursor",
        label: "Cursor",
        events: &[
            "preToolUse",
            "beforeShellExecution",
            "beforeMCPExecution",
            "beforeReadFile",
            "postToolUse",
            "beforeSubmitPrompt",
        ],
        pre_tool_sees: "shell, MCP and file reads (their own hooks); other tools (preToolUse)",
        block: "exit 2 and JSON deny",
        native_ask: "shell and MCP; glassbox asks otherwise",
        guidance: "with the tool's result (post hooks)",
        post_output: "yes (documented; to confirm with hook-fields)",
        on_failure: "open; closed once a rule asks or blocks (failClosed)",
        timeout: "10 s, or the approval wait + 30 s when a rule asks",
        replay: "Cursor's local history",
        managed: "`install --managed`: enterprise hooks.json (lock unverified)",
        known_gaps: &["the IDE's history format changes between versions"],
        verified: "2026-12-06",
    },
    Coverage {
        agent: "gemini-cli",
        label: "Gemini CLI",
        events: &["BeforeTool", "AfterTool", "BeforeAgent"],
        pre_tool_sees: "every scheduled tool",
        block: "exit 2 with a reason",
        native_ask: "no: glassbox asks",
        guidance: "with the tool's result (AfterTool)",
        post_output: "yes",
        on_failure: "open; no switch exists",
        timeout: "10 s, or the approval wait + 30 s when a rule asks",
        replay: "chat transcripts",
        managed: "`install --managed`: system settings (users can disable hooks by name)",
        known_gaps: &[
            "no hooks run in folders you haven't trusted",
            "any settings layer can disable a hook by name",
            "@file references in prompts are read without a tool call",
        ],
        verified: "2026-12-06",
    },
    Coverage {
        agent: "copilot-cli",
        label: "Copilot CLI",
        events: &[
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "UserPromptSubmit",
            "SessionStart",
            "SessionEnd",
        ],
        pre_tool_sees: "shell, file reads and writes, web fetch and search, subagents; MCP unverified",
        block: "JSON deny with a reason (Claude-style payloads)",
        native_ask: "yes (not in autopilot)",
        guidance: "additionalContext",
        post_output: "yes",
        on_failure: "closed on a crash, open on a timeout",
        timeout: "10 s, or the approval wait + 30 s when a rule asks",
        replay: "the hook spool (its own event log has no published schema)",
        managed: "`install --managed`: root-owned policy.d hooks",
        known_gaps: &[
            "it also runs hooks from a repository's .claude/settings*.json",
            "MCP coverage and the payload format to confirm with hook-fields",
        ],
        verified: "2026-12-06",
    },
];

fn cell(s: &str) -> String {
    s.replace('|', "\\|")
}

/// The coverage table as Markdown (what `docs/enforcement-coverage.md`
/// holds between its markers).
pub fn markdown() -> String {
    type Row = (&'static str, fn(&Coverage) -> String);
    let rows: [Row; 12] = [
        ("Hooks installed", |c| {
            c.events
                .iter()
                .map(|e| format!("`{e}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }),
        ("Pre-tool hook sees", |c| cell(c.pre_tool_sees)),
        ("`block`", |c| cell(c.block)),
        ("Native `ask`", |c| cell(c.native_ask)),
        ("Guidance to the model", |c| cell(c.guidance)),
        ("Post hooks carry output", |c| cell(c.post_output)),
        ("On hook failure", |c| cell(c.on_failure)),
        ("Hook timeout", |c| cell(c.timeout)),
        ("Replay from", |c| cell(c.replay)),
        ("Managed install", |c| cell(c.managed)),
        ("Known gaps", |c| {
            c.known_gaps
                .iter()
                .map(|g| cell(g))
                .collect::<Vec<_>>()
                .join("; ")
        }),
        ("Docs checked", |c| cell(c.verified)),
    ];
    let mut out = String::from("| |");
    for c in &COVERAGE {
        out.push_str(&format!(" {} |", c.label));
    }
    out.push_str("\n|---|");
    for _ in &COVERAGE {
        out.push_str("---|");
    }
    out.push('\n');
    for (name, f) in rows {
        out.push_str(&format!("| **{name}** |"));
        for c in &COVERAGE {
            out.push_str(&format!(" {} |", f(c)));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_enforcing_agent_has_coverage() {
        for a in crate::agents::AgentKind::SUPPORTED {
            assert!(COVERAGE.iter().any(|c| c.agent == a.as_str()), "{a:?}");
        }
    }

    /// The doc is generated from the table above; regenerate it with
    /// `glassbox coverage --markdown` if this fails.
    #[test]
    fn the_doc_matches_the_code() {
        let doc = include_str!("../../../docs/enforcement-coverage.md");
        let (Some(start), Some(end)) = (
            doc.find("<!-- coverage:begin -->"),
            doc.find("<!-- coverage:end -->"),
        ) else {
            panic!("docs/enforcement-coverage.md has no coverage markers");
        };
        let table = doc[start + "<!-- coverage:begin -->".len()..end].trim();
        assert_eq!(
            table,
            markdown().trim(),
            "docs/enforcement-coverage.md is out of date"
        );
    }
}
