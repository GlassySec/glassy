# Enforcement coverage per agent

What helmlock can see and do in each agent it hooks into. This table is generated from the code (`crates/hooks/src/coverage.rs`, `helmlock coverage --markdown`), and a test fails if they disagree.

Codex CLI, Cursor, Gemini CLI and Copilot CLI follow their documented hook formats. Confirming those formats against the real agents is a maintainer step (`helmlock hook-fields`).

<!-- coverage:begin -->
| | Claude Code | Codex CLI | Cursor | Gemini CLI | Copilot CLI |
|---|---|---|---|---|---|
| **Hooks installed** | `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`, `SessionEnd` | `PreToolUse`, `PostToolUse`, `UserPromptSubmit` | `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `postToolUse`, `beforeSubmitPrompt` | `BeforeTool`, `AfterTool`, `BeforeAgent` | `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `UserPromptSubmit`, `SessionStart`, `SessionEnd` |
| **Pre-tool hook sees** | every tool call, including MCP and subagents | shell, apply_patch, MCP and local tools | shell, MCP and file reads (their own hooks); other tools (preToolUse) | every scheduled tool | shell, file reads and writes, web fetch and search, subagents; MCP unverified |
| **`block`** | JSON deny with a reason | exit 2 with a reason | exit 2 and JSON deny | exit 2 with a reason | JSON deny with a reason (Claude-style payloads) |
| **Native `ask`** | yes (helmlock asks in sessions that never prompt) | no: helmlock asks | shell and MCP; helmlock asks otherwise | no: helmlock asks | yes (not in autopilot) |
| **Guidance to the model** | additionalContext before the tool | additionalContext before the tool | with the tool's result (post hooks) | with the tool's result (AfterTool) | additionalContext |
| **Post hooks carry output** | yes | yes (documented; to confirm with hook-fields) | yes (documented; to confirm with hook-fields) | yes | yes |
| **On hook failure** | open; closed once a rule asks or blocks (onFailure) | open; closed once a rule asks or blocks (onFailure) | open; closed once a rule asks or blocks (failClosed) | open; no switch exists | closed on a crash, open on a timeout |
| **Hook timeout** | 5 s, or the approval wait + 30 s when a rule asks | 10 s, or the approval wait + 30 s when a rule asks | 10 s, or the approval wait + 30 s when a rule asks | 10 s, or the approval wait + 30 s when a rule asks | 10 s, or the approval wait + 30 s when a rule asks |
| **Replay from** | transcripts (and the hook spool) | rollout transcripts | Cursor's local history | chat transcripts | the hook spool (its own event log has no published schema) |
| **Managed install** | `install --managed`: managed-settings drop-in; `--lock` allows managed hooks only | `install --managed`: system hooks.json; lock in requirements.toml by hand | `install --managed`: enterprise hooks.json (lock unverified) | `install --managed`: system settings (users can disable hooks by name) | `install --managed`: root-owned policy.d hooks |
| **Known gaps** | sessions started before install have no hooks until restarted | hosted tools such as web search have no hook; new hooks run only after review in /hooks | the IDE's history format changes between versions | no hooks run in folders you haven't trusted; any settings layer can disable a hook by name; @file references in prompts are read without a tool call | it also runs hooks from a repository's .claude/settings*.json; MCP coverage and the payload format to confirm with hook-fields |
| **Docs checked** | 2026-12-06 | 2026-12-06 | 2026-12-06 | 2026-12-06 | 2026-12-06 |
<!-- coverage:end -->

See also: [enforcement.md](enforcement.md) (decisions and setup), [self-protection.md](self-protection.md), [bypass-catalog.md](bypass-catalog.md).
