# Supported agents

helmlock reads each agent's own local history. Nothing has to be installed into the agent, and **nothing is ever written to an agent's files**. `helmlock` (`up`) and `helmlock import` read every agent found on the machine. `import --path` reads one Claude Code location.

| Agent | Where helmlock reads | Live updates | What's recorded |
|---|---|---|---|
| **Claude Code** | `~/.claude/projects/**` (`HELMLOCK_CLAUDE_DIR` overrides) | file watching, plus the optional hook (`helmlock setup claude-code`) | prompts, replies, thinking, tool calls **and results**, exit codes (best-effort), diffs, subagents, token usage |
| **OpenAI Codex CLI** | `$CODEX_HOME/sessions/**/rollout-*.jsonl` (default `~/.codex`) | file watching | prompts, replies, reasoning summaries, shell commands and patches **with results**, reported exit codes and durations |
| **Gemini CLI** | `$GEMINI_CLI_HOME/.gemini/tmp/*/chats/` (default `~/.gemini`), `session-*.jsonl` and legacy `session-*.json` | file watching | prompts, replies, thoughts, tool calls **with results** and status, token usage, subagent sessions |
| **Cursor (CLI)** | `${CURSOR_CONFIG_DIR:-~/.cursor}/projects/*/agent-transcripts/**` | file watching | prompts, replies, tool calls, subagents. **Tool results aren't in these transcripts.** |
| **Cursor (IDE)** | `<config>/Cursor/User/globalStorage/state.vscdb` (`HELMLOCK_CURSOR_USER_DIR` overrides the `User` folder) | re-read when the database changes | chats (titles, prompts, replies, thinking, tool calls with results) |

Every source goes through the same pipeline: redaction, risk rules, controls, secret tracking, causal chains, search and the tamper-evident ledger.

## Format notes and limits

None of these formats is a documented API. The parsers are tolerant: unknown record types are counted and skipped, malformed lines never stop an import, and fuzz targets cover each parser.

- **Codex CLI:**
  - Prompts come from `user_message` events, as typed. The `user` messages in the model history also carry injected environment context, so they're skipped.
  - Calls and results are linked by `call_id`, and exit codes come from the output metadata.
- **Gemini CLI:**
  - A message is written again under the same id as it changes (a tool call gaining its result), so the rewritten version merges into the same event.
  - `$set` updates the session (e.g. its summary) or replaces the message list.
  - A `$rewindTo` doesn't erase what was recorded.
  - Gemini doesn't record the project directory (only a hash of it), so risk rules treat only home-relative and system paths as "outside the project".
- **Cursor CLI:**
  - Lines have no ids or timestamps. Events are keyed by position in the append-only file and timed by the file's modification time.
  - Tool output isn't recorded, so tool cards show no result.
- **Cursor IDE:**
  - The database is opened read-only (falling back to SQLite's `immutable` mode when a read-only open isn't possible) and is never written.
  - Bubbles are read from `bubbleId:<chat>:<bubble>` rows (2026+) or the older inline `conversation` field.
  - The whole history is re-read when the database or its WAL changes. Repeats merge by id.
- **Not done yet:**
  - `helmlock setup` for the Codex, Gemini CLI and Cursor *hooks*; transcript import works without them.
  - Codex token usage.
