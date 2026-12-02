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
| `dedupe_key` | — | The readable key that `id` hashes, for example `["tool","s1","toolu_01","call"]`. Stored in `events.dedupe_key`. |
| `session_id` | `session_id` | |
| `parent_id` | `parent_record_id` (loosely) | A tool result points at its call. Subagent events point at the launching `subagent` event. |
| `agent_id` | — | Subagent id when the event happened inside a subagent. |
| `seq` | `sequence_number` | Order within the session. **Assigned by the store** on first insert (session-monotonic, ingest order, possibly with gaps); adapters leave it 0. Display order is `(timestamp, seq)`. |
| `timestamp` | `timestamp` | ms since epoch, UTC. |
| `kind` | `action_type` (mapped) | See below. |
| `tool_name`, `tool_use_id`, `prompt_id` | `action_detail.tool_name` | |
| `text` | — | Prompt, assistant message, thinking, error, or system text. The store keeps a redacted, truncated `text_preview`; the full text is in the raw blob. |
| `input` | (`input_hash` over this) | The tool input as recorded. The store keeps a redacted, truncated `input_preview`, plus `input_blob` when it was cut. |
| `output` | (`output_hash` over the blob) | `{preview, blob, total_bytes, truncated}`. `preview` comes from `preview::make_preview`, which **redacts first, then truncates** to 4 KiB, so a secret on the cut is still seen whole. The full raw output lives only in the blob store. Spilled `tool-results/*.txt` files are read at import and become the output blob. |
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
| `user_prompt` | — | `user` record with string content (or text/image blocks and no `tool_result`), not `isMeta` |
| `assistant_message` | — | `assistant` `text` block |
| `thinking` | — | `assistant` `thinking` block |
| `shell_command` | call | `Bash` / `PowerShell` tool use |
| `file_edit` | call | `Edit` / `Write` / `MultiEdit` / `NotebookEdit` |
| `file_read` | call | `Read` |
| `mcp_call` | call | tools named `mcp__<server>__<tool>` |
| `web_fetch` | call | `WebFetch` |
| `subagent` | call | `Agent` / `Task` |
| `tool_call` | call | any other tool (`Glob`, `Grep`, `WebSearch`, …) |
| `tool_result` | result | `user` record with `tool_result` blocks + `toolUseResult` |
| `error` | — | assistant API errors (`isApiErrorMessage`). Failed tool results stay `tool_result` with `is_error`. |
| `system` | — | `system` records with `content` (e.g. `away_summary`), and `isMeta` user messages. Content-less ones like `turn_duration` produce no event. |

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
   (transcript), `prompt_id` (hook), or `prompt.id` (OTLP). **Main-thread prompts
   only:** a subagent's task prompt reuses the parent prompt's `promptId`, so
   subagent and sidechain prompts use the record key instead.
3. **Single-source records** (assistant text, thinking, system):
   `["record", session_id, record_uuid, block_index]`.
4. **Fallback:** `["fallback", session_id, sha256(kind, tool_name, canonical_input, floor(ts / 2s))]`.

Keys are serialized as JSON arrays, so no id can collide with a separator.

Until the hook arrives (milestone 8), a repeated key is ignored on insert (re-imports and rescans are no-ops); fill-empty merging across sources comes with it.

## Tamper-evident ledger

Deduplication merges into the mutable `events` table. The **ledger** is a separate append-only chain of the raw *observations*, so merging never breaks verification.

- **What is chained:** each distinct raw source record, once, when it's first ingested. Re-imports and rescans don't append duplicates. Records of skipped types aren't retained, so they aren't chained either.
- **Record** (canonical JSON, RFC 8785; `crates/core/src/ledger.rs`):
  `{v, seq, ts, source, origin, line?, session, raw, blobs[], events[]}`.
  - `raw` is the SHA-256 of the raw record bytes.
  - `blobs` are the SHA-256s of other content stored with it (full outputs, spilled files).
  - `events` are the derived event ids.
- **Chain:** `hash(n) = sha256(JCS(record(n)) || hash(n-1))`. `hash(n-1)` is lowercase hex, and `hash(0)` is 64 zeros.
- **Checkpoints:** Ed25519 signatures over the canonical `{v, chain_id, seq, head_hash, count, time, key_id}`, stored with `sig` and a reserved, unsigned `witnesses[]`. One is signed:
  - at the first commit into an empty ledger;
  - every 1000 records;
  - after 10 minutes with new records;
  - at the end of every `blackbox import`.
- **`blackbox verify`** walks the chain in order and stops at the first problem, reporting its record number:
  - **records:** sequence gaps (deletions, reordering), broken links, non-canonical text, a `seq` field that disagrees with its position, hash mismatches (edits);
  - **blobs:** every referenced blob must exist and still hash to its address (swapped content);
  - **checkpoints:** every signature must be valid, the chain id must match, each signed head must match the ledger, and no checkpoint may cover records that no longer exist (truncation);
  - **key:** replacing the signing key file is reported, because its public key is recorded in the database.
- **Limits, stated plainly:**
  - The signing key is on the same machine. Someone with full control of it can rewrite the chain and re-sign it, so local checkpoints detect accidental or partial tampering, not a determined local attacker. External witnesses (`witnesses[]`: timestamping authorities, transparency logs) are the planned answer.
  - Records after the latest checkpoint can be deleted undetected until the next checkpoint. `verify` reports how many are uncovered.

## Risk tags and redaction

- **Risk tags** (`risk_tags`, and `risks` in the API) are computed by the rules engine (`crates/core/src/risk.rs`, rules in `crates/core/rules/default.toml` plus an optional `rules.toml` in the data directory). They are computed at write time, and again for all events whenever the effective rules change. `events.risk_max` and `sessions.risk_max`/`risk_counts` summarize them. Tags never block anything.
- **Redaction** (`crates/core/src/redact.rs`) runs before truncation on every preview column (`text_preview`, `input_preview`, `output_preview`, `file_change`) and on risk evidence. Raw blobs are never redacted. When the patterns change (`REDACTION_VERSION`), stored previews are re-redacted on the next start.
