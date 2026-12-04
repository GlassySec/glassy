# Architecture

glassbox is a single local binary. It reads what AI coding agents leave on disk, stores it in a local SQLite database, and serves a web UI on `127.0.0.1`. Nothing leaves the machine.

```
 Claude Code transcripts            Claude Code hook (optional)
 ~/.claude/projects/**/*.jsonl      `glassbox hook` → spool/<session>.jsonl
            │                                   │
            ▼                                   ▼
   ClaudeCodeAdapter                    HookSpoolAdapter          crates/ingest
            └──────────────┬────────────────────┘
                           │  Observations (events, sessions, usage, blobs)
                           ▼
                     IngestWriter                                  crates/store
     dedupe/merge → redact → risk rules → FTS → ledger → commit
                           │
                           ▼
                SQLite (WAL) + zstd blobs  ◄── `glassbox verify`
                           │
                           ▼
          axum API + SSE + embedded UI on 127.0.0.1                crates/server
                           │
                           ▼
                 React UI (web/), exports
```

## Crates

| Crate | Package | Role |
|---|---|---|
| `crates/core` | `glassbox-core` | Pure logic, no I/O: the event model and its JSON Schema (`schema`), trace ids and surfaces (`trace`), dedupe keys, previews, **redaction**, the **risk engine** (TOML rules, a shell lexer, control tags), prompt-injection detection (`injection`), secret fingerprints (`secrets`), causal chains (`chain`), the tool inventory (`inventory`), JCS and ledger hashing. |
| `crates/ingest` | `glassbox-ingest` | Source adapters for Claude Code (transcripts and hook spool), Codex CLI, Gemini CLI and Cursor (CLI and IDE), plus OTLP decoding and its spool (`otlp`). They turn files into `Observation`s and resume incrementally from per-file cursors. Also the file watcher. |
| `crates/store` | `glassbox-store` | SQLite schema and migrations, the data directory (restrictive permissions), `IngestWriter`, search, read queries, the ledger and checkpoints. |
| `crates/server` | `glassbox-server` | The axum HTTP API, sign-in, request guards, server-sent events, exports, the UI embedded at build time (`build.rs`), and the local OTLP receiver (`otlp`). |
| `crates/cli` | `glassbox-agent` | The `glassbox` binary: `up`, `import`, `search`, `export`, `verify`, `setup`, `doctor`, `hook`, `demo`, `purge`. |
| `web/` | (not published) | React, TypeScript, Vite and Tailwind. Built into `web/dist` and embedded into the server crate. A second build produces the script for self-contained HTML exports. |

Dependencies point one way: `cli → server → store → ingest → core`. `core` has no I/O, so rules and redaction are testable in isolation.

## Ingest

- **Adapters** read sources and emit `Observation`s through an `ObservationSink`. They never write SQL. A cursor (offset, size, mtime, a hash of the head) per file makes re-reading cheap and safe: an unchanged file is skipped, an appended file resumes at the offset, and a rewritten file is rescanned. Rescans are harmless because every event has a **dedupe key**.
- **Dedupe keys** come from the source's own ids (for example `Tool{session, tool_use_id, Call}`), so the transcript and the hook describe the same action with the same key. The second report **merges** into the first: it fills empty columns, takes the union of sources and never overwrites (DECISIONS #77).
- **Raw records** are kept as zstd-compressed blobs, addressed by SHA-256. The UI and exports can still show a session after Claude Code has deleted its transcript.
- **Live mode** (`glassbox up`): a file watcher (notify) plus a 5-second polling fallback, for file systems where change notifications never arrive (for example WSL mounts of Windows drives).

## Storage

- SQLite in WAL mode, `STRICT` tables, and numbered migrations in `crates/store/migrations/`.
- The **data directory** (`GLASSBOX_DATA_DIR`, otherwise the OS data directory) is created owner-only. On Windows it checks the ACL instead.
- **Previews** (what lists, search and risk explanations show) are redacted, then truncated to 4 KiB. Full text lives in blobs.
- **Search:** an FTS5 trigram index over the **redacted** previews, so substring search works for code and paths, and secrets never enter the index.
- **Redaction and rules are versioned.** When either changes, opening the database re-redacts, re-tags and rebuilds the index (`risk::refresh`).

## Integrity: the ledger

Every observation that is ingested, from any source, appends a ledger row: `hash = sha256(JCS(record) ‖ prev_hash)`. Periodic **checkpoints** sign the head of the chain with an Ed25519 key that lives in the data directory. `glassbox verify` recomputes the chain, checks every blob it references, and verifies the signatures. It reports the first record that doesn't match.

This detects edits made by anyone who doesn't also hold the signing key. It can't protect records newer than the latest checkpoint, or a fully compromised machine; see `SECURITY.md` and `docs/event-schema.md`.

## Risk engine

Rules live in TOML: the built-in `crates/core/rules/default.toml`, plus an optional `rules.toml` in the data directory. A rule matches on the event kind, tool, file paths, URLs or shell commands. Commands are tokenized by a small POSIX and PowerShell lexer, so `rm -rf` hidden in `bash -c '…'` or behind `sudo` is still found. Findings carry a severity, an explanation of what matched (redacted), and the controls they are evidence for (SOC 2 and the OWASP Agentic Top 10, verified; see `docs/controls.md`). A session's risk is the maximum over its events.

## Server and UI security

Transcript content is treated as **hostile** everywhere:
- The server listens on `127.0.0.1` only. Each launch creates a random token. The printed sign-in link exchanges it for an `HttpOnly; SameSite=Strict` cookie scoped to the port.
- Request guards check `Host`, `Origin` and `Sec-Fetch-Site`, which blocks DNS rebinding and cross-site requests. A strict CSP is set and no inline scripts are allowed.
- The UI never renders transcript content as HTML (lint bans `dangerouslySetInnerHTML`). Markdown is rendered with raw HTML skipped.
- **HTML exports** are a single file with `default-src 'none'`: the script and styles are allowed by hash only, and the session is embedded as inert, escaped JSON. They open offline and can't make network requests.
- Terminal output (`search`) strips control characters, so content can't inject escape sequences.

## Hook

`glassbox hook` is called by Claude Code on each hook event. It reads the event from stdin and appends it to `spool/<session>.jsonl` under a file lock. It has a 1.5 s deadline and a 16 MiB cap, prints nothing, and **always exits 0**, so a glassbox problem can never block the agent. The running server picks up the spool like any other source. `glassbox setup claude-code` installs or removes only glassbox's own entries in Claude Code's settings.

## Demo and purge

- `glassbox demo` writes synthetic sessions into `<temp>/glassbox-demo/` (a folder marked by a `.glassbox-demo` file, which is the only kind of folder it will ever delete). It imports them into a database in that folder and serves them. It never reads or writes the real data directory or Claude Code folder.
- `glassbox purge` deletes only the files glassbox creates in the data directory (the database, its WAL files, the signing key and the spool). It lists them first and asks for confirmation. Any other files are left alone.

## Team server (V1, in progress)

`glassbox server` serves the same read API and UI for teams (`docs/team-server.md`):
- **Storage:** reads go through the `Backend`/`ReadStore` traits (`docs/storage.md`). The team server uses Postgres, with one schema per organization, plus optional S3-compatible blobs.
- **Accounts and access:** a control-plane schema holds users (argon2id), organizations, roles, projects, login sessions and an append-only access log.
- **Per-request readers:** each request gets a reader that switches to its organization's read-only database role. Postgres row-level security then limits members to their own and their projects' sessions.
- **Encryption and retention:** full content is encrypted with per-organization keys wrapped by a master key file, and an hourly pass applies each organization's retention policy while keeping the ledger verifiable.
- **Laptops and the team:** `glassbox login` (RFC 8628 device flow), redacted sync with per-device chain verification, the team UI (sign-in, org switcher, developer and project filters), and alerts and exports (Slack, signed webhooks, OTLP). See `docs/team-server.md` and `docs/v1-dod.md`.

## Where to extend

- **A new agent:** implement `SourceAdapter` in `crates/ingest/src/adapters/`, map its ids to dedupe keys, and add synthetic fixtures and snapshot tests. See `docs/event-schema.md`.
- **A new risk rule:** add it to `default.toml` with tests in `crates/core`. Users can add their own in `rules.toml`.
- **A new API endpoint:** add it in `crates/server/src/lib.rs` behind the same guards, and document it in `docs/api.md`.

## Security analysis (v0.2)

These run inside ingest, after redaction-safe enrichment and before the risk rules, so every finding is tagged with its controls (`docs/controls.md`):

| Feature | Where | How it works |
|---|---|---|
| Event model v2 | `core::trace`, `core::schema`, `store::enrich` | Derives trace/span ids, surface and context for every event, validates against the published schema, quarantines invalid events, and backfills older databases once. |
| Prompt-injection detection | `core::injection` | Scores signals in tool results; the rule's severity follows the confidence. Measured on a corpus (`docs/detection.md`). |
| Secret exposure | `core::secrets`, `store::secrets` | Fingerprints (HMAC, per-install key) secrets the agent saw and sent; a `secret_flow` rule condition flags seen → sent. Values are never stored (`docs/secrets.md`). |
| Tool inventory | `core::inventory`, `store::inventory` | Records tool use, versions and descriptions; an `inventory_change` rule condition flags changes (`docs/inventory.md`). |
| Causal chain | `core::chain`, `store::read::event_chain` | Computed on demand from parent links, turns, injection findings and secret sources. |
| Security overview | `store::read::overview`, `/api/v1/overview`, `/api/v1/verify` | The home screen: one read-only query set plus on-demand ledger verification. |

The stateful rule conditions (`secret_flow`, `inventory_change`) read their state from stored tables, so re-tagging after a rules change produces the same findings.
