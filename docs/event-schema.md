# Event schema

Every source is normalized into one model, defined in
[`crates/core/src/model.rs`](../crates/core/src/model.rs). This document is the
reference. Field names follow the IETF individual draft
[draft-sharif-agent-audit-trail](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/)
where it makes sense. That draft has no IETF standing, and we align with it
without claiming conformance.

## Session

| Field | Type | Notes |
|---|---|---|
| `id` | string | Agent's session id (Claude Code `sessionId`). |
| `agent` | `claude-code` \| `codex` \| `cursor` | |
| `project_path` | string? | From the records' `cwd`. Never decoded from the encoded directory name. |
| `git_repo`, `git_branch` | string? | Branch from `gitBranch`. |
| `title` | string? | Claude Code `ai-title` record. |
| `started_at`, `ended_at` | ms since epoch | First and last record timestamps. |
| `models` | string[] | Distinct `message.model` values. |
| `user` | string? | Account id when present (`session-owner.accountUuid`). |
| `tokens` | `{input, output, cache_read, cache_creation}` | Counted **once per API message id**. Claude Code repeats usage on every content-block line. |
| `cost_usd` | number? | `cost-state.totalCostUSD` when present. |

## Event

| Field | Audit-trail draft | Notes |
|---|---|---|
| `id` | `record_id` | 128-bit hex hash of the dedupe key, so it is deterministic and the same for every source. |
| `session_id` | `session_id` | |
| `parent_id` | `parent_record_id` (loosely) | A tool result points at its call. Subagent events point at the launching `subagent` event. |
| `agent_id` | — | Subagent id when the event happened inside a subagent. |
| `seq` | `sequence_number` | Order within the session. |
| `timestamp` | `timestamp` | ms since epoch, UTC. |
| `kind` | `action_type` (mapped) | See below. |
| `tool_name`, `tool_use_id`, `prompt_id` | `action_detail.tool_name` | |
| `text` | — | Prompt, assistant message, thinking, error, or system text. |
| `input` | (`input_hash` over this) | Normalized tool input. |
| `output` | (`output_hash` over the blob) | `{preview, blob, total_bytes, truncated}`. `preview` is truncated and **redacted before storage**. Full raw output lives only in the blob store. |
| `exit_code` | — | **Best-effort.** See below. |
| `exit_code_origin` | — | `reported` \| `parsed_from_text` \| `inferred_success` |
| `is_error` | `outcome = failure` | |
| `duration_ms` | `latency_ms` | |
| `model` | `model_id` | |
| `file` | — | `{path, op, hunks[]}` for file edits and reads. |
| `sources` | `recording_component` (loosely) | Every source that reported this action: `transcript`, `hook`, `otlp`, `demo`. |
| `raw` | — | `{blob, origin, line}`. The raw source record is kept as a zstd blob, so replay and verification survive deletion of the source file. |
| `risks` | `risk_score` (richer) | `[{rule_id, severity, title, explanation, owasp_id, heuristic}]` |

### Kinds

A tool invocation is two events: a **call**, whose kind says what sort of
action it was, and a **`tool_result`**, whose `parent_id` is the call. This
mirrors the draft's `tool_call` / `tool_response`.

| Kind | Phase | Claude Code source |
|---|---|---|
| `user_prompt` | — | `user` record with string content |
| `assistant_message` | — | `assistant` `text` block |
| `thinking` | — | `assistant` `thinking` block |
| `shell_command` | call | `Bash` / `PowerShell` tool use |
| `file_edit` | call | `Edit` / `Write` / `MultiEdit` / `NotebookEdit` |
| `file_read` | call | `Read` |
| `mcp_call` | call | tools named `mcp__<server>__<tool>` |
| `web_fetch` | call | `WebFetch` / `WebSearch` |
| `subagent` | call | `Agent` / `Task` |
| `tool_call` | call | any other tool |
| `tool_result` | result | `user` record with `tool_result` blocks + `toolUseResult` |
| `error` | — | API errors, failed tool results |
| `system` | — | `system` records (compaction, turn duration, …) |

### Exit codes are best-effort

Claude Code transcripts have **no exit-code field**. A failed shell command's
`tool_result` text starts with `Exit code N`, and blackbox parses that
(`parsed_from_text`). A shell result without an error is recorded as `0` with
origin `inferred_success`. The UI labels both as best-effort. Sources that
report a structured exit code use `reported`.

## Deduplication

The same action can arrive from more than one source (a transcript line plus a
hook payload, and later OTLP). Each source derives the same **dedupe key**, the
event id is a hash of that key, and observations merge into one event. Fields
are filled in where they were empty, and `sources` accumulates.

Key precedence (`crates/core/src/ids.rs`):

1. **Tool invocations:** `["tool", session_id, tool_use_id, "call"|"result"]`.
   Claude Code's `toolu_…` id appears as `tool_use.id` / `tool_result.tool_use_id`
   in transcripts, as `tool_use_id` in hooks, and as `tool_use_id` in OTLP.
2. **User prompts:** `["prompt", session_id, prompt_id]`, from `promptId`
   (transcript), `prompt_id` (hook), or `prompt.id` (OTLP).
3. **Single-source records** (assistant text, thinking, system):
   `["record", session_id, record_uuid, block_index]`.
4. **Fallback:** `["fallback", session_id, sha256(kind, tool_name, canonical_input, floor(ts / 2s))]`.

Keys are serialized as JSON arrays, so no id can collide with a separator.

## Tamper-evident ledger

Deduplication merges into the mutable `events` table. The **ledger** is a
separate append-only chain of the raw *observations*, so merging never breaks
verification. See `docs/architecture.md` (milestone 5).
