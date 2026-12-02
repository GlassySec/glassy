# Status and handoff

_Last updated: 2026-11-29, at the end of the pre-M2 dev-container step._
Read `CLAUDE.md`, then `docs/plan.md`, then `DECISIONS.md`, then this file.

## Done

| Commit | What |
|---|---|
| `034a2d8` | Repo init: `.gitignore`, `.gitattributes` (LF everywhere, needed for stable hashes and snapshots), DECISIONS.md |
| `c7413c0` | **M1**: workspace, event model, store schema and migrations, CLI skeleton, web scaffold, CI, deny.toml, docs/event-schema.md |
| `a459ac9` | Dev container, pnpm conversion, SHA-pinned CI, cargo-audit, Dependabot, CLAUDE.md, docs/dev-environment.md |

M1 last passed **natively on Windows**, before the move to pnpm and the container:

| Check | Result |
|---|---|
| `cargo fmt` | clean |
| `clippy -D warnings` | clean |
| `cargo test` | 23 tests pass |
| `cargo deny check` | advisories, bans, licenses and sources all ok |
| web lint, typecheck, tests, build | lint and typecheck clean, 2 tests pass, build ok (npm at the time) |

## Pre-M2 steps (all done 2026-12-02)

1. Clone into WSL at `~/projects/blackbox` and open it in the dev container. **The container image has never been built.** Its scripts were written without being run; only `bash -n` was checked. Expect to fix small issues on the first build.
2. Run `cd web && pnpm install`. This generates `web/pnpm-lock.yaml`. CI fails until it's committed, because CI runs `--frozen-lockfile`.
   - If pnpm stops with `ERR_PNPM_IGNORED_BUILDS`, review the package. Add `pkg: false` under `allowBuilds` in `web/pnpm-workspace.yaml` if its native binary comes through optionalDependencies. Use `true` only if it genuinely needs the script, and write a DECISIONS entry explaining why.
3. Re-run the M1 checks in the container and commit the lockfile. **Done:** everything passed in the container; the lockfile is committed with the lucide exemption (DECISIONS #31).
4. The user says "start M2".

## Next: M2, the Claude Code transcript adapter

Scope:
- `crates/ingest/src/adapters/claude_code.rs`, registered in `all_adapters()`.
- Claude dir resolution: `BLACKBOX_CLAUDE_DIR` (`blackbox_core::product::CLAUDE_DIR_ENV`), otherwise the home dir plus `.claude`. Read `<dir>/projects/**`.
  - In the container that resolves to `/host-claude/projects`, which is **read-only and must never be copied into the repo**.
- Incremental JSONL reader:
  - cursor = byte offset after the last `\n`, plus `head_hash` of the first 4 KiB;
  - partial trailing lines are left for the next poll;
  - tolerate malformed lines and unknown record types: `tracing::warn!` with path:line, count in `PollStats`, never panic.
- Store each raw line as a zstd blob (`blobs` table, sha256 of the uncompressed bytes). Events reference it through `raw_blob`, `raw_origin` and `raw_line`.
- Normalize into `Session` and `Event`. The transcript facts are below.
- Write **redaction-ready** previews. The real redaction engine arrives in M6, so add a pass-through hook now with truncation of about 4 KiB and full output in blobs.
- `blackbox import [--path]` with terminal progress. `blackbox up` imports, and the server comes in M3.
- `notify` watcher, debounced at 250 ms.
- Synthetic fixtures under `crates/ingest/tests/fixtures/`:
  - normal session
  - subagent (main file plus `subagents/agent-*.jsonl` plus `.meta.json`)
  - Edit/Write with `structuredPatch`
  - Bash failure with `Exit code N`
  - spilled long output (`tool-results/*.txt`)
  - malformed line
  - unknown record type
  - partially written last line
  - a huge session, generated in the test rather than committed
- insta snapshots of the normalized events.
- Dependencies to add, each justified in the commit or DECISIONS:
  - `zstd` (raw retention)
  - `chrono` (RFC 3339 timestamps); `time` would also do, so pick one
  - `notify` (watcher)
  - possibly `rayon` (parallel parse). Measure first; std threads may suffice.
- I removed the internal path dependencies (`blackbox-store` and friends) and `chrono`/`zstd` from `[workspace.dependencies]` in M1 because Cargo 1.100 warns on unused workspace deps. **Add them back when they're used.**

## Claude Code transcript format (learned from real files; not written down elsewhere)

Source: structural analysis of real Claude Code transcripts. Only key names and record types were inspected, never content. **The format is not a stable API**, so match only what's needed and tolerate everything else.

### Layout

```
~/.claude/projects/<encoded-cwd>/
  <sessionId>.jsonl                      main transcript
  <sessionId>/subagents/agent-<id>.jsonl subagent transcript
  <sessionId>/subagents/agent-<id>.meta.json
       {"agentType","isBuiltIn","description","toolUseId","spawnDepth",
        "requestShape","model","finished",...}  -> toolUseId links to the
        parent's Agent tool_use => parent_id of the subagent's events
  <sessionId>/tool-results/<random>.txt  spilled large tool outputs
  memory/*.md                            NOT transcripts, ignore
```

`<encoded-cwd>` looks like `C--Users-<you>-projects-blackbox` (the cwd with path separators and `:` replaced by `-`). Don't decode it; use the `cwd` field.

### Record `type`s seen

There are 21 types. Most are undocumented internals.

- **Used:**
  - `user`, `assistant`
  - `system` (`subtype` seen: `turn_duration`, `away_summary`)
  - `ai-title` (`aiTitle` is the session title)
  - `cost-state`: `totalCostUSD`, `modelUsage`, `totalLinesAdded`, `totalLinesRemoved`, `totalDuration`, `totalAPIDuration`, `totalToolDuration`
  - `session-owner` (`accountUuid`, `organizationUuid`)
  - `permission-mode`
  - `attachment`, which has many subtypes (`attachment.type`, for example `edited_text_file`, `date`, `plan_mode`, `queued_command`, `environment`). Mostly skip; maybe use `edited_text_file`.
- **Skip silently** (known, not useful): `api-request`, `api-request-blob`, `api-request-shape`, `data-flow-records`, `atis-latch`, `mode`, `tools-used`, `last-prompt`, `agent-name`, `queue-operation`, `file-history-snapshot`, `file-history-delta`.
- **Anything else:** count it as unknown and warn once per type.

### Common fields on `user`/`assistant`/`system`/`attachment`

`uuid`, `parentUuid`, `sessionId` (sometimes also `session_id`), `timestamp` (RFC 3339), `cwd`, `gitBranch`, `version`, `isSidechain`, `agentId` (in subagent files), `userType`, `entrypoint`, `slug`, `promptId` (on `user`).

### Assistant records

- **One API message is split across several lines**, one content block per line. They share `message.id` and are distinguished by `apiBlockIndex`, which is a natural `block` for the dedupe key.
- **`message.usage` is repeated on every line**, so count tokens once per `message.id`.
- `message` has `model`, `id`, `content[]`, `stop_reason` and `usage` (`input_tokens`, `output_tokens`, `cache_read_input_tokens`, `cache_creation_input_tokens`, …).
- Content block types are `text`, `thinking` and `tool_use` (`id` = `toolu_…`, `name`, `input`).
- Other top-level fields: `requestId`, `isSidechain`, `agentId`.

### User records

- `message.content` is a **string** for a real user prompt. It can also be an **array of `tool_result` blocks**: `tool_use_id`, `content` (a string **or** an array of `{type:text,text}`), and sometimes `is_error`.
- `isMeta: true` marks injected or meta messages, which shouldn't count as prompts.
- `toolUseResult` is the structured result, and its shape varies by tool. **It is sometimes a plain string**, for example on errors or rejections.
  - **Bash / PowerShell:** `stdout`, `stderr`, `interrupted`, `isImage`, `noOutputExpected`, sometimes `persistedOutputPath` and `persistedOutputSize` (spilled output), `bashEditDiff`, `gitOperation`. There is **no exit code field**. On failure, the `tool_result` text starts with `Exit code N` and `is_error: true`. Parse that (best-effort). Without an error, record 0 as `inferred_success`.
  - **Write / Edit:** `type`, `filePath`, `content`, `structuredPatch` (diff hunks ready to use: `oldStart`/`oldLines`/`newStart`/`newLines`/`lines`), `originalFile`, `userModified`.
  - **Read:** `type`, `file`.
  - **WebFetch:** `url`, `code`, `codeText`, `bytes`, `durationMs`, `result`.
  - **Agent** (subagent): `agentId`, `agentType`, `status`, `content`, `totalDurationMs`, `totalTokens`, `totalToolUseCount`, `usage`, `toolStats`.
  - **AskUserQuestion:** `questions`, `answers`. **ToolSearch:** `matches`, `query`.
  - A user rejection looks like the text "The user doesn't want to proceed…" with `is_error`.
- Other fields: `sourceToolAssistantUUID` (links the result to the assistant line), `permissionDecision`, `sandboxed`.

### Tool names seen

`Bash`, `PowerShell`, `Read`, `Write`, `Edit` (not seen in these samples, but expected), `WebFetch`, `Agent`, `AskUserQuestion`, `ExitPlanMode`, `ToolSearch`. MCP tools are named `mcp__<server>__<tool>`.

## Other findings to reuse later

- **Hooks (for M8):**
  - The stdin JSON has `session_id`, `prompt_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name`, and `agent_id`/`agent_type` inside subagents.
  - PostToolUse adds `tool_name`, `tool_input`, `tool_response`, `tool_use_id`, `duration_ms`. PostToolUseFailure adds `error`, `is_interrupt`, `duration_ms`. UserPromptSubmit adds `prompt`.
  - Settings shape: `hooks.<Event>[].{matcher, hooks:[{type:"command", command, timeout, async}]}`.
  - Exit code 2 blocks; anything else is non-blocking. The default timeout is 600 s. `async: true` runs in the background. Matching hooks run in parallel.
  - Files: `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`.
- **OTel (roadmap only):**
  - Env vars: `CLAUDE_CODE_ENABLE_TELEMETRY=1`, `OTEL_LOGS_EXPORTER=otlp`, `OTEL_EXPORTER_OTLP_LOGS_PROTOCOL`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://127.0.0.1:4318/v1/logs`.
  - Content is opt-in through `OTEL_LOG_TOOL_DETAILS` and `OTEL_LOG_USER_PROMPTS`.
  - Events: `claude_code.user_prompt`, `.tool_result` (`tool_use_id`, `duration_ms`), `.api_request` (`cost_usd`), and others. The correlation attributes `session.id` and `prompt.id` line up with the dedupe key.
  - **Repo-level `.claude/settings.json` can't set the exporter vars**, so user-level settings are required.
  - The user wants future `setup` to refuse to overwrite existing OTEL config.
- **IETF draft-sharif-agent-audit-trail-11** is an individual draft with no IETF standing. Its fields and our mapping are in docs/event-schema.md. It hashes the previous record with SHA-256 over JCS. Its notion of a witness is external anchors (TSA, SCITT, transparency log).
- **OWASP Agentic Top 10 (2026):** the PDF couldn't be read. Verify the ASI01–ASI10 IDs and titles on genai.owasp.org before M6 ships rules.

## Gotchas hit so far

- `offset` is an SQL keyword. The column is called `byte_offset`.
- FTS5 trigram queries must be quoted phrases (`"\"id_rsa\""`), and need at least 3 characters.
- `sha2` 0.11 works with `hex::encode(&digest[..16])`.
- On Windows the data-dir ACL is set through `icacls` with the SID from `whoami /user /fo csv /nh`. The test asserts exactly one ACE and no inherited entries. It passed on Windows.
- Cargo 1.100 warns on unused deps and unused workspace deps, and CI runs `RUSTFLAGS=-D warnings`, so keep the manifests tight.
- Some GitHub Actions use annotated tags, so pin the peeled commit (`git ls-remote … refs/tags/vX^{}`), not the tag object.
- The web lint bans `dangerouslySetInnerHTML` and `innerHTML`/`outerHTML` assignment. Don't disable it.
- In bash heredocs inside tool calls, long multi-file scripts with JSX quoting broke once. Write files with the file tool instead.
- In the dev container, the pnpm store (`/cache/pnpm-store`) and `node_modules` are on different volumes, so pnpm copies instead of hard-linking. `post-create.sh` warns if pnpm ignores the store setting; it's set through both `npm_config_store_dir` and `pnpm_config_store_dir`, because the env-var prefix wasn't verified for pnpm 12.

## Open questions (ask the user when relevant; don't block on them)

- **Repository URL:** `Cargo.toml` has the placeholder `https://github.com/OWNER/blackbox`.
- **Published name:** `blackbox` is probably taken on crates.io and npm, so `npx blackbox` needs a free name. Decide before M9's cargo-dist config.
- **OWASP ASI IDs:** to verify before M6.
- **pnpm build-script approvals:** settle them once the first `pnpm install` has run in the container.
- **Dev container firewall:** whether to keep the VS Code marketplace and server domains. They were added beyond the requested list; the user hasn't objected yet.

## Decisions in progress (not yet in DECISIONS.md)

- **M2 parallelism:** start single-threaded with a fast line splitter (`memchr` comes in through serde_json) and measure against the 1 GB target before adding `rayon`.
- **M2 previews:** truncate to about 4 KiB at a UTF-8 boundary, keep the full output in blobs, and mark `truncated`. Spilled `tool-results/*.txt` files are read and stored as blobs at import, so they survive cleanup too.
- **Session `ended_at`:** the last record timestamp. There's no explicit end record; a hook `SessionEnd` can refine it in M8.
