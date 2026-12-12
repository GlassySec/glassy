# helmlock v0.1: the approved plan

This is the plan the user approved, with every approved revision folded in. Where this file and the original brief disagree, this file wins. Decisions made along the way are in `DECISIONS.md`, and current progress is in `docs/status.md`.

## Goal

helmlock is an open-source, local-first flight recorder and session viewer for AI coding agents: think "CloudWatch Logs plus session replay" for agent actions. One command imports sessions and opens a polished local web UI. In it you can see, search and replay every prompt, tool call, shell command, file edit and MCP call. Risky actions are highlighted, and everything is stored in a tamper-evident log.

v0.1 supports Claude Code only. Codex and Cursor are documented adapter stubs. The working name is `helmlock`, and it must stay easy to rename: the name lives in `crates/core/src/product.rs` plus package metadata.

## Working agreement

1. Build in milestones. Each one ends with:
   - `cargo fmt --all`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`
   - an updated `README.md` (what works, commands, roadmap)
   - a **local** git commit
2. Never push or publish.
3. When something isn't covered, choose the simpler and safer option and record it in `DECISIONS.md`.
4. All toolchain commands run **inside the dev container** (see `CLAUDE.md`).
5. Never commit real transcripts. Fixtures are synthetic.

## Architecture

The product is a single binary: a Rust backend serving an embedded web UI. Every crate has `#![forbid(unsafe_code)]`. Dependencies are lean, and each addition is justified.

```
crates/core    event model, normalization, dedupe key, risk engine (TOML rules,
               brush-parser + PowerShell tokenizer), redaction, JCS + hash chain,
               checkpoints. Pure logic, heavily tested.
crates/ingest  SourceAdapter trait; claude_code_transcripts, hook (spool reader);
               codex/cursor documented stubs
crates/store   rusqlite (bundled), WAL, embedded migrations, FTS5 (trigram), ledger, blobs
crates/server  axum + tokio: auth, Host/Origin guard, REST, SSE, rust-embed UI
crates/cli     clap: up/import/verify/search/export/hook/setup/doctor/purge/demo
web/           React + TS + Vite + Tailwind v4 + shadcn/ui, TanStack Query + Virtual,
               react-router, react-markdown (no raw HTML), jsdiff
```

**OTLP is not in v0.1** (revision 3). It is on the roadmap. When it returns, `setup` must detect existing OTEL config and refuse to overwrite it.

### Ingest pipeline

1. An adapter emits `Observation`s: one raw source record plus the normalized events derived from it.
2. The **raw record bytes are stored as a zstd blob** (sha256-addressed) at ingest (revision 1).
3. The observation is appended to the **ledger**, an append-only, hash-chained table.
4. It is merged into **events**, a materialized view keyed by dedupe key.
5. Risk tagging runs on the merged event.
6. **Redacted** previews and FTS rows are written (revision 2).
7. The change is broadcast over SSE.

The chain covers observations, not merged events, so merging never breaks `verify`. Replay and `verify` still work after Claude Code deletes old transcripts (`cleanupPeriodDays`), and the README advertises this as a feature.

### Dedupe key

Implemented in `crates/core/src/ids.rs` and documented in `docs/event-schema.md`.

- Tool events: `["tool", session_id, tool_use_id, "call"|"result"]`
- Prompts: `["prompt", session_id, prompt_id]`
- Single-source records: `["record", session_id, record_uuid, block_index]`
- Fallback: `["fallback", session_id, sha256(kind, tool_name, canonical_input, floor(ts/2s))]`
- Event id: the first 128 bits of sha256 of the key. On merge, fill empty fields and accumulate `sources`.

### Incremental import

- Each file has a cursor: `(path, size, mtime, byte offset after the last complete '\n', line_no, sha256 of the first 4 KiB)`. A changed head hash triggers a rescan of that file only.
- Reading stops at the last complete line. Malformed lines are logged (path:line), counted and skipped. Unknown record types are counted and skipped.
- Files are parsed in parallel and written by a single writer in batched transactions. A `notify` watcher triggers rescans, debounced to 250 ms.
- **The project path comes from the records' `cwd`**, never from decoding the encoded directory name (revision 5).
- **Claude dir:** the `HELMLOCK_CLAUDE_DIR` override, otherwise `~/.claude` (`%USERPROFILE%\.claude` on Windows). The importer reads `<dir>/projects`.

### Hook (revision 4)

- `helmlock hook` reads stdin with a ~1.5 s hard deadline. It does no database work and no network calls, and it always exits 0, even on panic.
- It appends one JSON line to **`spool/<session_id>.jsonl`**:
  - one `write` call on a handle opened with append (`O_APPEND` on Unix, `FILE_APPEND_DATA` via `OpenOptions::append` on Windows);
  - an advisory lock (fs4 or fd-lock), bounded by the deadline, so long lines can't interleave. If the lock times out, the line is still written.
- The reader tolerates a partial trailing line.
- `setup` installs the hook with `"async": true`.

### Hash chain and checkpoints

- `hash = sha256(JCS(record_without_hash) || prev_hash)`, where JCS is RFC 8785. Records include `output_hash`/`raw` blob hashes, so a blob can't be swapped undetected.
- Checkpoints are written every N records or every 10 minutes:
  - `{v:1, chain_id, seq, head_hash, count, time, key_id, sig, witnesses: []}`
  - signed with Ed25519 (`ed25519-dalek`), using a key generated on first run with restrictive permissions;
  - `witnesses[]` lets a remote witness be added later without a migration.
- `helmlock verify` reports the first broken seq.
- Docs say plainly that the local key doesn't protect against someone with full control of the machine. It is groundwork for external witnessing (revision 8).

### Server security

- Bind to 127.0.0.1.
- The CLI opens `/auth?t=<random per-launch token>`. The server sets an `HttpOnly; SameSite=Strict` cookie and redirects, which strips the token from the URL. The cookie works with EventSource.
- `Host` must be `127.0.0.1:<port>` or `localhost:<port>`. On mutating requests and SSE, `Origin` must be absent or match.
- CSP: `default-src 'self'; img-src 'self' data:; connect-src 'self'`. Remote images are shown as links, never loaded. There is no telemetry, and the only network use is loopback.
- All transcript content is untrusted: no raw HTML, sanitized markdown, and links are never followed automatically. There are XSS tests for prompts, commands, file names and outputs.

### Redaction and secrets at rest (revision 2)

- Raw content lives **only in blobs**.
- `output_preview`, input previews, `file_change` and FTS rows are redacted **before** they are stored.
- "Reveal" reads blobs locally. Exports are redacted unless `--no-redact` is passed.
- Detected formats: API keys, tokens, private keys, passwords in URLs, Authorization headers.
- The data dir has restrictive permissions on every OS (already implemented): 0700/0600 on Unix, and on Windows a protected single-SID ACL via `icacls`.
- README and SECURITY.md document where the data lives and what it contains.

### Search

- An FTS5 **trigram** index over redacted text, so substrings like `.env`, `id_rsa` and `rm -rf` match. Queries need at least 3 characters and must be quoted as FTS phrases.
- `highlight()` marks matches.
- Query parser: `tool:`, `path:`, `risk:`, `project:`, `session:`, `after:`, `before:`.

### Risk rules (highlight, never block)

- Rules are TOML data, user-extensible, and mapped to OWASP Agentic Top 10 IDs. **The ASI01–ASI10 IDs are not yet verified against the official list.**
- Rules cover:
  - secret reads: `~/.ssh`, `~/.aws`, `.env*`, `*.pem`, credentials files, keychains
  - destructive commands: `rm -r` outside the project, `find -delete`, `git reset --hard`, `git push --force`, DROP/TRUNCATE, `terraform destroy`, `kubectl delete`
  - remote code execution: `curl|wget | sh`, `base64 -d | sh`, `eval`
  - new network domains, package installs, publish commands
  - edits outside the project root, and to CI config, agent config (`.claude/`, `.mcp.json`, hooks) or shell rc files
  - MCP servers not seen before
  - prompt-injection-looking text in tool results, **labeled as a heuristic**
- Shell parsing uses brush-parser, plus a PowerShell tokenizer (Windows users get a `PowerShell` tool), with a regex fallback.

## Data model (SQLite, schema v1 in `crates/store/migrations/0001_init.sql`)

- Tables: `meta`, `blobs` (hash, codec raw|zstd, size, data), `sessions`, `events`, `risk_tags`, `file_touches`, `ledger` (with UPDATE/DELETE-blocking triggers), `checkpoints`, `ingest_cursors`, `seen_entities`, and `events_fts` (fts5 trigram).
- `events` holds `raw_blob`, `raw_origin` and `raw_line`, so the raw record is in blobs.
- Timestamps are integer milliseconds. Tables are STRICT.

## UI

The UI should be clean, fast, keyboard-friendly, dark and light, and look great in screenshots.

1. **Sessions list.** Virtualized. Columns: project, start, duration, agent, model, actions, files changed, risk badges, cost. Filters for project, date range, risk and tool.
2. **Session replay, the hero screen.** A vertical timeline:
   - Prompts, assistant markdown, and tool cards with per-tool icons.
   - Shell cards show the command, an exit code chip labeled **best-effort**, and collapsible output.
   - Inline diffs for edits. Nested subagents.
   - Risky events glow, with a tooltip explaining why.
   - A minimap or scrubber marks risky events.
   - Keyboard: `j`/`k` steps through events, `n`/`N` jumps to the next/previous risky event.
3. **Search.** Full-text with highlighting, plus structured filters.
4. **Risk feed.** Newest first, grouped by rule.
5. **Live mode.** SSE updates and a "live" pulse.
6. **Files view.** Which files were touched most, and when.
7. **Export.** HTML (a self-contained second Vite entry, with data as escaped JSON and a strict CSP meta tag), Markdown or JSON, with a redaction pass.
8. **Command palette** (Ctrl/Cmd+K), and empty states that say exactly what to do next.

## CLI

- `helmlock` / `helmlock up`
- `import [--path]`
- `verify`
- `search "<q>"`
- `export <id> --format html|md|json`
- `hook`
- `setup claude-code`: installs **the hook only**, never touches OTEL. It merges into `~/.claude/settings.json` with a backup, is idempotent, and supports `--dry-run`.
- `doctor` (revision 7): checks the hook config, that the hook's binary path exists and is executable, data-dir permissions, and time since the last ingest per source.
- `purge`
- `demo`: synthetic sessions with dramatic risky moments, for README GIFs.

## Tests

- Synthetic fixtures for:
  - normal sessions
  - subagents
  - edits
  - long outputs, including the spilled `tool-results/*.txt`
  - malformed lines
  - unknown record types
  - partially written files
  - huge sessions
- insta snapshots for normalization and risk tagging.
- Property tests on the hash chain: any edit, delete or reorder is detected.
- API integration tests, including the token and Host/Origin checks.
- Vitest component tests, including XSS payloads.
- Playwright: open the app, see sessions, open a session, search, export.
- cargo-fuzz targets for the transcript parser. These run on Linux CI only, because they need nightly.
- Benchmark (revision 9): import 1 GB of generated transcripts in well under a minute. Report the import time, DB size, and **FTS index size**. Typical queries take <100 ms.

## Milestones (revised order, revision 6)

| # | Scope | Status |
|---|---|---|
| M0 | toolchain, `git init`, `.gitignore` | done |
| M1 | workspace, web scaffold, CI, deny.toml, event model, schema and migrations | done |
| — | dev container, pnpm, supply-chain CI, guardrails | done |
| M2 | Claude Code transcript adapter (raw lines as zstd blobs, `HELMLOCK_CLAUDE_DIR`), fixtures, incremental import, watcher, insta snapshots | done |
| M3 | minimal read API: axum on 127.0.0.1, token→cookie auth, Host/Origin guard, `/api/v1/sessions`, `/api/v1/sessions/:id/events`, embedded UI | done |
| M4 | UI: sessions list and session replay (the hero screen), polished | done |
| M5 | ledger, JCS, Ed25519 checkpoints, `verify`, proptests | done |
| M6 | risk engine (TOML rules, brush-parser, PowerShell tokenizer) and write-time redaction | done |
| M7 | search API, FTS, SSE; UI for search, risk feed, files view, live mode, export, command palette; Playwright | done |
| M8 | hook (per-session spool), dedupe merge, `setup claude-code` (hook only), `doctor` | done |
| M9 | `demo`, README and docs (README, LICENSE Apache-2.0, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, docs/architecture.md), cargo-dist config (release binaries, Homebrew, npm installer; no release), performance pass, fuzz targets, cleanup | done (import speed is a known follow-up, DECISIONS #91) |

## Definition of done for v0.1

On a machine that has used Claude Code, `cargo install --path crates/cli && helmlock` imports past sessions and opens the UI in under a minute. From there you can:

- open any session and replay it end to end;
- search `id_rsa` or `.env` across all sessions;
- see risky actions highlighted, with explanations;
- start a new Claude Code session and watch it appear live;
- export a redacted HTML report;
- run `helmlock verify` and see it pass.

`helmlock demo` must be good enough to screenshot, and all tests must pass in CI on all three OSes.

## README must cover

- One-line pitch, a GIF placeholder, and a 60-second quickstart.
- What helmlock is and isn't.
- The privacy promise, and where data lives and what it contains.
- How tamper-evidence works, described honestly.
- Retention-proof history (it survives Claude Code's transcript cleanup).
- Supported agents.
- Roadmap: Codex, Cursor, OTLP receiver, team server, external witness, alerts, SIEM export, compliance reports.
