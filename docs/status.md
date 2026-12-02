# Status and handoff

_Last updated: 2026-12-03, after M7a (next: M7b, export)._
Read `CLAUDE.md`, then `docs/plan.md`, then `DECISIONS.md`, then this file.

## Resume here (state at end of 2026-12-02)

**Where things are:**
- M1–M6 and M7a are done, committed and pushed to `main`.
- **M7a is done** (search, risk feed, files view, live updates, palette). **Next is M7b**: export (HTML, Markdown, JSON) and Playwright in CI (see "Next: M7b" below).
- The working tree is clean.
- Every commit and push goes through `docs/PUBLIC_REPO_SAFETY.md` and the local hooks.

**Waiting on the user (agents: remind them; don't do these yourself):**
1. **Before the next container rebuild:** copy `.devcontainer/local.env.example` to `.devcontainer/local.env` and set `BLACKBOX_HOST_CLAUDE_PROJECTS` to the Windows `.claude/projects` path (as WSL sees it). Otherwise `/host-claude` is empty after the rebuild.
2. **Rebuild the container** (it adds the GitHub CLI). Then run `gh auth login` in a container terminal with a fine-grained token limited to this repo (Actions: read, Pull requests: read and write). After that, agents can check CI and handle PRs.
3. **Close Dependabot PR #1** (`@types/node` 24 → 26): don't merge it (DECISIONS #59). The config now ignores those majors.
4. **Check that CI is green** after the latest pushes, especially the Windows ACL test fix (`cd0db04`) and M6.
5. Optional: allowlist `static.rust-lang.org`, so agents can compile-check Windows-only code locally.

**Decisions still open (defaults in brackets):**
- **Playwright browser tests (M7):** [run in CI only] or allowlist their download hosts.
- **Published crate/npm name** before M9 packaging (`blackbox` is probably taken).
- **VS Code marketplace/server hosts on the firewall allowlist:** [keep].
- **OWASP ids** on risk rules: shipped "unverified". Verify before release.
- Remove the `lucide-react@1.84.0` release-age exemption once that version is more than 3 days old (DECISIONS #31).

**Known gaps and risks (not bugs, but don't lose track):**
- **Not yet verified:** the dev container rebuild with the new opt-in mount and firewall switch; Codespaces; and the UI in a real browser beyond the user's quick look. There are no Playwright tests yet.
- **Not yet confirmed:** that CI's `cargo deny` and `cargo audit` accept every dependency added since M2. They aren't installed locally.
- **Not reflected in the UI:** session titles, project paths and branch names aren't redacted, and the README says so.
- **Live mode:** a subagent's first events can stay unlinked if its `.meta.json` appears late.
- **Merging:** on a dedupe conflict, the first copy wins. Merging arrives with the hook in M8.
- **Coverage gaps:** records newer than the latest checkpoint aren't covered by a signature, and the signing key is local. Both are documented.
- **Not done yet:** the performance benchmark (1 GB) and the fuzz targets (M9).
- **Data in the container** (`~/.local/share/blackbox`) is lost on rebuild.

**Remaining milestones:**
- **M7:** search, live updates, risk feed, files view, export, command palette, Playwright.
- **M8:** Claude Code hook (spool), cross-source merge, `setup claude-code`, `doctor`.
- **M9:** `demo`, packaged installers via cargo-dist (so anyone on any OS can install without Rust or pnpm), LICENSE/SECURITY/CONTRIBUTING, performance pass, fuzzing.


## Done

The repository uses **SHA-256 object ids** (to match the GitHub repo), and its unpushed history was rewritten on 2026-12-02 to remove personal details. Ids are short SHA-256 prefixes; they change whenever history is rewritten.

| Commit | What |
|---|---|
| `dde9359` | Repo init: `.gitignore`, `.gitattributes` (LF everywhere, needed for stable hashes and snapshots), DECISIONS.md |
| `f5b567d` | **M1**: workspace, event model, store schema and migrations, CLI skeleton, web scaffold, CI, deny.toml, docs/event-schema.md |
| `2a81cee` | Dev container, pnpm conversion, SHA-pinned CI, cargo-audit, Dependabot, CLAUDE.md, docs/dev-environment.md |
| `bf9f612` | Handoff docs for the move into the container |
| `f2ffc7a` | pnpm lockfile + `lucide-react` release-age exemption (DECISIONS #31) |
| `9a546fb` | Dev container made portable: opt-in host transcripts, Codespaces-aware firewall (DECISIONS #32) |
| `4605fff` | **M2**: Claude Code transcript adapter, incremental import, watcher, `import`/`up` (DECISIONS #33–43) |
| `87dcfe2` | **M3**: local read API, auth and guards, embedded UI, `up` serves (DECISIONS #44–48, `docs/api.md`) |
| `9c55f33` | **M4**: sessions list and session replay UI (DECISIONS #49–52) |
| `32c9b67` | Public-repo safety: checklist, scanner, hooks (CLAUDE.md rule 6) |
| `340ccf4` | **M5**: tamper-evident ledger, signed checkpoints, `blackbox verify` (DECISIONS #53–57) |
| `49078d0`, `cd0db04`, `9a26661` | README; Windows ACL policy and test fixes for CI (DECISIONS #58); Dependabot `@types/node` rule (#59) |
| `ee3e791` | **M6**: risk engine, rules file, redaction (DECISIONS #60–64) |
| `04a3530` | GitHub CLI in the dev container, logged out by default (DECISIONS #65) |
| `16c853d` | Status: resume-here handoff |
| M7a commit | **M7a**: search (API, CLI, UI), risk feed, files view, live updates (SSE), command palette, deep links (DECISIONS #66–70) |

### M2 results (in the dev container, 2026-12-02)

| Check | Result |
|---|---|
| `cargo fmt`, `clippy -D warnings` | clean |
| `cargo test --workspace` | all pass (unit, adapter snapshots, store end-to-end, CLI binary) |
| web lint, typecheck, tests | clean, 2 tests pass |
| Smoke test against a local transcript directory (throwaway DB, aggregate checks only) | clean: no malformed or unknown records; re-import is a no-op; no orphan results; every subagent event linked |
| `blackbox up` live mode | new files and appended lines appear within about 1 s |

What M2 delivers:
- **`crates/ingest`:**
  - `jsonl` is a generic incremental reader: cursor = offset after the last `\n` plus a head hash over `min(4 KiB, offset)`; partial lines are left for the next poll; rewrites and truncation trigger a rescan.
  - `adapters/claude_code.rs` normalizes the transcripts, and `watch` is notify plus a 5 s polling fallback.
- **`crates/store`:** `IngestWriter` (an `ObservationSink`) writes blobs (zstd), session upserts, events, `file_touches` and `message_usage`. Events and the cursor commit atomically, and session aggregates are recomputed on commit.
- **`crates/core`:** `time::parse_rfc3339_ms` and `preview::{make_preview, redact}`. `redact` is still pass-through, to be replaced in M6.
- **`blackbox import [--path]`** (projects dir, project dir, or one file) and **`blackbox up`** (import, then watch; the server comes in M3).
- **Tests:**
  - fixtures in `crates/ingest/tests/fixtures/projects/-tmp-demo/` (byte-exact via `.gitattributes`): normal, edits+spill, subagent, messy;
  - insta snapshots in `crates/ingest/tests/snapshots/`;
  - store end-to-end in `crates/store/tests/import.rs`;
  - the CLI binary in `crates/cli/tests/import.rs`.

Known gaps carried forward:
- **Not yet written by M2:** FTS rows (M7) and ledger rows (M5, which backfills from the retained raw blobs).
- **Subagent `.meta.json` timing:** it's read when the subagent file is polled. If it appears *after* the subagent's first lines were imported, those early events keep `parent_id = NULL`; later events are linked. This only matters in live mode, so revisit in M8.
- **Dedupe on conflict is "first wins"** (no field merging yet; M8).
- **No 1 GB benchmark yet** (M9).

### M3 results (2026-12-02)

- **`crates/server`:**
  - auth flow, Host/Origin/Sec-Fetch-Site guards, CSP and security headers;
  - `/api/v1/{meta, sessions, sessions/{id}, sessions/{id}/events}`;
  - the embedded UI (`build.rs`) with client-side-route fallback;
  - `start()` on 127.0.0.1 in its own thread. The API is documented in `docs/api.md`.
- **`crates/store/src/read.rs`:** serializable `SessionSummary`/`EventView`/`EventPage`, plus `Store::open_read_only`, which refuses a different schema version.
- **`blackbox up`:** imports, serves, prints the sign-in link, opens the browser (`--no-open` to skip) and keeps watching.
- **Tests (`crates/server/tests/api.rs`):**
  - unauthenticated and forged-cookie refusal;
  - Host rebinding variants, Origin and `Sec-Fetch-Site`, `405` for POST;
  - paging and order, call/result joins, hunks;
  - hostile content comes back only as JSON data;
  - a real-socket test of `start()`.
- **Verified by hand:** `up --no-open` on the fixtures, then curl: login 303 + cookie → index (CSP) → hashed JS asset (immutable) → API; no cookie → 401; foreign Host → 403.

### M4 results (2026-12-02)

- **Sessions list (`/`):**
  - a virtualized table: title, project, branch, start, duration, models, actions, files, risk badge, cost;
  - a filter box (`/` focuses it) and a project filter; `j`/`k`/`Enter`;
  - empty and no-match states that say what to do.
- **Session replay (`/sessions/:id`):**
  - a metadata header (project, branch, time and duration, counts, tokens and cost, models);
  - a virtualized timeline with prompt, assistant (safe markdown), thinking (collapsed), tool cards (per-tool icon, one-line summary, exit-code chip labeled **best-effort**, duration, collapsible output, inline diffs, created-file content), nested subagent cards, and system and error rows;
  - risk glow (ring by severity) and a minimap that is a clickable scrubber with risky ticks in risk colors;
  - `j`/`k`, `n`/`N` (risky), `g`/`G`.
- **Errors:** "Sign-in link needed" on 401, not found, and server down, each with next steps.
- **Tests (Vitest):**
  - timeline join and nesting, the router and formatting;
  - XSS payloads (script, `onerror` img, `javascript:` links, hostile file names and outputs) stay inert in Markdown and in every expanded card;
  - list filter and keyboard open; replay keys; event paging; 401 and empty states.
- **Contract check (ad hoc):** the real server's JSON for the fixtures, rendered through the timeline, joined every call with its result and nested the subagent's 3 steps.
- **Dev loop:** `blackbox up --no-open --port 7777` plus `pnpm -C web dev`. Vite proxies `/api` and `/auth` (open the sign-in link on port 5173).
- **Not verified here:** visual polish in a real browser. The container has no browser, so screenshots and Playwright come in M7. Please give it a look with `blackbox up`.

### M5 results (2026-12-02)

- **`core`:**
  - `jcs` (restricted RFC 8785) and `ledger`: the record format, chain hash, an incremental `ChainVerifier` with precise break reasons, and Ed25519 checkpoints;
  - `time::format_rfc3339_utc`.
- **`store`:**
  - migration 0003;
  - `ledger` (identity: chain id, private key file, recorded public key; append; checkpoint policy; `verify` over records, blobs and checkpoints);
  - `IngestWriter` chains each new raw record in the same transaction and checkpoints on commit and at import end.
- **`cli`:** `blackbox verify` prints what it checked and either `OK` or `FAILED at record N: <reason>` (exit 1). A swapped key is reported.
- **Tests:**
  - exhaustive tamper tests in core;
  - store end-to-end tamper tests: an edited record, deleted middle and tail records (caught by a checkpoint), swapped and missing blobs, a forged checkpoint, a replaced key;
  - a CLI verify test.
- A smoke test against a local transcript directory (throwaway DB, pass/fail only) passed: import, then `verify` OK.

## Public-repo safety (2026-12-02)

`docs/PUBLIC_REPO_SAFETY.md`, `scripts/check-public-safety.sh`, and local `pre-commit`/`pre-push` hooks; see CLAUDE.md rule 6. History was rewritten (unpushed) to remove facts derived from real transcripts. **Every clone needs the hooks and `.git/info/safety-patterns` set up** (instructions in that doc).

First push to `github.com/momo774/blackbox` on 2026-12-02, after a clean `--history` scan. **CI after the first push:** the Windows job failed `windows_acl_is_protected_and_single_user`. On the runner, a new directory gets *explicit* SYSTEM and Administrators entries from the default DACL, and `/inheritance:r` doesn't remove explicit entries. The fix is DECISIONS #58, with a language-independent SDDL test. It has only been verified by Windows CI, since the container can't build for Windows. The GitHub API returns 404 for this repo from the container, so CI results have to be relayed by the user.

`README.md` now exists. It must be updated with every milestone (CLAUDE.md workflow step 5).

### M6 results (2026-12-02)

- **`core::redact`:** secret patterns with `[REDACTED:kind]`, run before truncation; re-applied to stored previews when the patterns change.
- **`core::shell`:** a POSIX and PowerShell lexer that produces simple commands, with wrappers stripped.
- **`core::risk` + `rules/default.toml`:** about 30 built-in rules, plus a user `rules.toml` (add, override, disable). The README example is tested.
  - per-command matching, conservative outside-the-project logic, first-seen domains and MCP servers;
  - redacted evidence in every explanation;
  - OWASP ids marked unverified (DECISIONS #64).
- **`store`:**
  - tags new events at write time and rolls up session `risk_max`/`risk_counts`;
  - `risk::refresh` on open re-redacts and re-tags when the redaction version or rule fingerprint changes;
  - a broken `rules.toml` gives a clear error.
- **API:** `risks[]` on events.
- **UI:** a visible "Risk findings" list on risky cards (severity, title, explanation with evidence, "OWASP … (unverified)", a "heuristic" label), and a count on the session badge.
- **Tests:**
  - core: about 45 shell, PowerShell and file cases with their expected rules; redaction formats and false-positive guards;
  - store end-to-end: a generated risky session, with tags, rollups, redaction versus raw, re-tagging on rule change, re-redaction on upgrade, and a broken-rules error;
  - API and UI tests.
- A smoke test against a local transcript directory (throwaway DB, categories only) passed: import, `verify` OK, rules fired, and no raw tokens in explanations.

### M7a results (2026-12-02/03)

- **Search:**
  - `store::search`: the query parser (terms, phrases, `tool:` `kind:` `path:` `risk:` `project:` `session:` `after:` `before:`), FTS rows from redacted previews (indexed at ingest; rebuilt or backfilled on start via `FTS_VERSION`), and highlight segments.
  - `blackbox search` CLI: terminal-safe output, grep-like exit codes.
- **API:** `/search`, `/risks`, `/risks/summary`, `/files`, `/files/touches`, and `/stream` (SSE `ready`/`change` from a polled change token). Documented in `docs/api.md`.
- **UI:**
  - nav (Sessions, Search, Risks, Files);
  - a Search page (URL-driven, `<mark>` highlights, inline query errors);
  - a Risk feed (rules with counts and "unverified"/"heuristic" labels, filter by rule);
  - a Files view (most touched or most recent, expandable history);
  - a Live indicator with auto-refetch, the Ctrl/Cmd+K command palette, and deep links `?event=`.
- **Bug found and fixed during verification:** the server runtime had no timer driver, so SSE never streamed on the real server. In-process tests missed it. Fixed with `enable_time()`, and a real-socket SSE assertion now guards it.
- **Tests:**
  - query parser; API endpoints (search filters, 400s, risks, files, auth on every new route); SSE in-process and over a real socket;
  - CLI search, including an ANSI-escape injection test;
  - UI: search highlights inert, risk feed filter, files history, palette, deep link, live refetch.
- A smoke test against a local transcript directory (throwaway DB, exit codes only) passed: four searches, no escape bytes, `verify` OK.

## Next: M7b, export and browser tests (rest of M7)

Done in M7a: search, live UI, risk feed, files view, command palette (see above). Remaining from the plan:

- **Export:** `blackbox export <session> --format html|md|json [-o file] [--no-redact]`, plus an export action in the UI.
  - **HTML:** a self-contained second Vite entry, with the session data embedded as escaped JSON and a strict CSP meta tag. It must open offline from a file, with no network.
  - **Markdown and JSON:** generated in Rust from the same views the API serves.
  - **Redaction:** everything is redacted by default, since previews already are. `--no-redact` reads raw blobs, and only from the CLI.
- **Playwright:** open the app, see sessions, open a session, search, export. It needs browser downloads, so the default is to **run it in CI only**; ask the user before adding firewall hosts.

Notes for M7b:
- The HTML export must not load anything remote (CSP `default-src 'none'`, with inline script and style only via the embedded bundle). Test it with XSS payloads like the replay tests do.
- Escape the embedded JSON for `<script>` context: `<` becomes `\u003c`, and also escape U+2028/U+2029.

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
- **Subagent transcripts reuse the parent prompt's `promptId`** on the subagent's task prompt (seen consistently in real subagent transcripts). So `Prompt` dedupe keys are main-thread only (DECISIONS #40).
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

- **The repo is SHA-256.** GitHub refuses a push from a SHA-1 repo ("does not support this repository's hash algorithm"). It was converted with `git fast-export | git fast-import` into a `--object-format=sha256` repo. Git 2.47 handles it fine.
- **Commit identity:** `momo774 <momo774@users.noreply.github.com>` is set in the repo config (the container's global gitconfig differs). Commit with `TZ=UTC` so no timezone leaks.
- The bundled SQLite rejects double-quoted string literals (`"x"`); use single quotes. For ad-hoc DB checks in the container (there's no `sqlite3` CLI), Node 24's `node:sqlite` works read-only.
- In `perl -pe 's|…|…|'`, a `\|` inside the pattern is alternation, not a literal pipe, and it silently matched at the start of a file once. Use another delimiter.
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

- ~~Repository URL~~: resolved; `https://github.com/momo774/blackbox` (in `Cargo.toml`).
- **Published name:** `blackbox` is probably taken on crates.io and npm, so `npx blackbox` needs a free name. Decide before M9's cargo-dist config.
- **OWASP ASI IDs:** shipped marked "unverified" (user chose this, DECISIONS #64). Verify against the official list before release (or allowlist genai.owasp.org).
- **pnpm build-script approvals:** settle them once the first `pnpm install` has run in the container.
- **Dev container firewall:** whether to keep the VS Code marketplace and server domains. They were added beyond the requested list; the user hasn't objected yet.

## Decisions in progress (not yet in DECISIONS.md)

None. The M2 choices are recorded as DECISIONS #33–43.
