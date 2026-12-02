# glassbox

**A local-first flight recorder and session replay for AI coding agents.**

glassbox imports everything your coding agent did (prompts, assistant messages, tool calls, shell commands, file edits, subagents) into a local database. You can then browse, replay and verify it in a fast web UI on your own machine. Nothing leaves your computer.

> **Status: early development (pre-v0.1).** Sessions import, live recording, the sessions list and replay UI, full-text search, risk highlighting and the risk feed, the files view, live updates, export (HTML, Markdown, JSON), the optional Claude Code hook, `setup`, `doctor`, secret redaction and the tamper-evident ledger all work today. Try it safely with `glassbox demo`. Packaged installers come next (see [Roadmap](#roadmap)). There is no packaged release yet; [run it from source](#quickstart-from-source). Once released, it will install as the `glassbox-agent` package (`npx glassbox-agent`, `cargo install glassbox-agent`); the command is `glassbox`.

<!-- GIF placeholder: replay of a session in the UI -->

## What it does

- **Imports Claude Code sessions,** past ones and new ones live as they happen, from `~/.claude/projects` on macOS, Linux and Windows. With the optional hook (`glassbox setup claude-code`), new activity shows up in under a second.

- **Replays a session** as a timeline:
  - prompts and assistant replies (safely rendered markdown);
  - tool calls joined with their results;
  - shell commands with output and a best-effort exit code;
  - inline diffs for file edits;
  - subagents nested under the task that launched them.

  Keyboard: `j`/`k` steps through events, `g`/`G` jumps to start/end, and `n`/`N` jumps between risky events.
- **Keeps history after Claude Code deletes it.** Claude Code removes old transcripts after a while (`cleanupPeriodDays`). glassbox stores each raw record compressed in its own database, so replay and verification keep working.
- **Highlights risky actions** without blocking anything: secret reads (`~/.ssh`, cloud credentials, `.env`), destructive commands (`rm -rf` outside the project, force pushes, `DROP TABLE`, `terraform destroy`), downloaded code piped into a shell, package installs and publishes, new domains and MCP servers, edits to CI, agent or shell-startup files, and tool output that looks like prompt injection (labeled as a heuristic). Each finding says why it was flagged and what matched (see [Risk rules](#risk-rules)).
- **Searches everything:** substrings like `id_rsa`, `.env` or `"rm -rf"` across all sessions, with filters (`tool:Bash`, `path:.github`, `risk:high`, `project:`, `after:`, …), from the UI or with `glassbox search`.
- **Risk feed and files view:** every finding grouped by rule, newest first; and which files agents touched most, and when. Everything links to the exact moment in the session replay.
- **Exports a session** as one self-contained HTML file that opens offline (strict CSP, no network), or as Markdown or JSON. All of them are redacted.
- **Updates live** while `glassbox` runs: new sessions and events appear without reloading. **Ctrl/Cmd+K** jumps to any page or session.
- **Redacts secrets** (API keys, tokens, private keys, passwords in URLs, `Authorization` headers, `.env` values) from event previews and risk explanations: everything the timeline shows. (Session titles, project paths and branch names are shown as recorded.) The raw record is kept, unredacted, only in the local blob store.
- **Makes tampering evident.** Every ingested record is appended to a hash chain, and the chain head is signed periodically. `glassbox verify` reports the first record that was edited, deleted or reordered (see [Tamper evidence](#tamper-evidence-honestly)).

## Quickstart (from source)

> Packaged installs (`npx glassbox-agent`, `cargo install glassbox-agent`, Homebrew) are **not published yet**. Until then, build from source:

Requirements: [Rust](https://rustup.rs) (stable), [Node.js 24](https://nodejs.org) and [pnpm](https://pnpm.io) (`corepack enable pnpm`).

```bash
git clone https://github.com/momo774/blackbox.git
cd blackbox                          # the repository keeps its old name for now
pnpm -C web install --frozen-lockfile
pnpm -C web build                    # the UI is embedded into the binary at build time
cargo install --path crates/cli      # installs the `glassbox` command
glassbox                             # import, start the local UI, open the browser
glassbox demo                        # or: explore synthetic sessions first, without your own data
```

`glassbox` (the same as `glassbox up`) imports your sessions and starts a server on `127.0.0.1`. It opens a one-time sign-in link in your browser and keeps recording new activity until you press Ctrl-C.

### Commands

| Command | What it does |
|---|---|
| `glassbox` / `glassbox up [--port N] [--no-open]` | Import, serve the UI on 127.0.0.1, open the browser, and keep watching for new activity. |
| `glassbox import [--path DIR]` | Import without starting the server. `--path` takes a `projects` directory, one project directory, or one transcript file. |
| `glassbox verify` | Check the tamper-evident ledger, every stored blob it references, and the signed checkpoints. Exit code 1 means a problem was found. |
| `glassbox search "<query>" [--limit N]` | Search all sessions from the terminal, for example `glassbox search '.env risk:high'`. Query syntax: [docs/api.md](docs/api.md#search-risks-files-and-live-updates). Exit code 0 means matches, 1 none, 2 a malformed query. |
| `glassbox export <session> [--format html\|md\|json] [-o FILE] [--no-redact]` | Export a session. HTML (the default, written to `glassbox-<session>.html`) is a single self-contained file that opens offline. Markdown and JSON go to stdout unless `-o` is given. Exports are redacted. `--no-redact` (JSON only) adds raw records, and the file is created owner-only. The UI offers the same redacted downloads. |
| `glassbox setup claude-code [--dry-run] [--remove] [--settings FILE]` | Install the optional Claude Code hook for faster live updates. It edits only glassbox's own entries in `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR`), keeps a backup, never touches OTEL settings, and re-running is safe. `--remove` uninstalls it. |
| `glassbox doctor [--settings FILE]` | Check the data directory's privacy, the database, the last ingest per source, the transcripts directory, and the hook installation. Each problem comes with what to do about it. |
| `glassbox demo [--port N] [--no-open]` | Try glassbox without your own data. It serves five synthetic sessions with risky moments (a `.env` read, `rm -rf` outside the project, `curl \| sh`, a force push, a package install, CI and shell-startup edits, prompt injection, and a subagent). Everything lives in a throwaway temp folder that's replaced on each run; your data directory and Claude Code folder are never touched. |
| `glassbox purge [--yes]` | Permanently delete everything glassbox stored (database, ledger signing key, hook spool). It lists what it will delete and asks you to type `purge` (or pass `--yes`). Only glassbox's own files are removed; your Claude Code transcripts stay. Stop a running `glassbox` first, and run `glassbox setup claude-code --remove` if you installed the hook. |

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `GLASSBOX_CLAUDE_DIR` | `~/.claude` (`%USERPROFILE%\.claude`) | Claude Code directory to import from; its `projects` folder is read. |
| `GLASSBOX_DATA_DIR` | see below | Where glassbox keeps its database and keys. |
| `GLASSBOX_LOG` | `warn` | Log filter, for example `info` or `glassbox_ingest=debug`. |

## Privacy: what is stored, and where

- **Everything stays local.** There is no telemetry and no network access except the loopback UI. The server binds only to `127.0.0.1`.
- **Data directory:**
  - Linux: `~/.local/share/glassbox`
  - macOS: `~/Library/Application Support/dev.glassbox.glassbox`
  - Windows: `%LOCALAPPDATA%\glassbox\glassbox\data`

  It's restricted to your user account: mode 0700 on Unix, and a private ACL on Windows.
- **What's in it:** a SQLite database (sessions, events, the ledger) and `checkpoint-signing.key`.
  - The database holds a **copy of your agent transcripts** (all but some internal bookkeeping records): prompts, code, command output, file contents the agent read or wrote, and therefore any secrets that appeared in them. Raw content is kept compressed in a content-addressed blob table. The browsable previews are truncated to 4 KiB.
  - Treat the data directory like your shell history or your `~/.claude` folder. Previews, the UI and risk explanations are redacted, but detection is pattern-based: secrets in unusual formats can slip through, and the raw records always contain everything.
- **The UI is locked to your browser session.** Each launch prints a random sign-in link. The server checks the `Host` and `Origin` headers against DNS-rebinding and cross-site requests, and serves a strict Content-Security-Policy. Transcript content is treated as hostile: it is never rendered as HTML, links open only on click, and remote images are never loaded.

## Risk rules

Rules are plain TOML. The built-in set is in [`crates/core/rules/default.toml`](crates/core/rules/default.toml), and its header documents every condition. To add your own, override one, or switch one off, create `rules.toml` in the data directory:

```toml
# <data dir>/rules.toml
disable = ["supply-chain.package-install"]   # turn off a built-in rule

[[rule]]
id = "team.prod-cluster"
title = "Touches the production cluster"
severity = "high"                 # info | low | medium | high | critical
explanation = "Commands against prod need a second pair of eyes."
kinds = ["shell_command"]
command = ['^kubectl\s.*--context[= ]prod\b']
```

- Changes apply the next time `glassbox` starts, and existing history is re-checked against the new rules.
- A mistake in `rules.toml` stops startup with an error that says what's wrong.
- Findings never block the agent; glassbox only records and highlights.
- Each built-in rule names an [OWASP Top 10 for Agentic Applications](https://genai.owasp.org) category. **These mappings haven't been verified against the official list yet**, and the UI says so.

## Tamper evidence, honestly

Each raw record gets a hash, chained to the previous one: `hash = sha256(canonical_json(record) || previous_hash)`. Each record also names the hashes of the content it stored, so stored content can't be swapped unnoticed. An Ed25519 signature over the chain head (a *checkpoint*) is written regularly and at the end of every import.

`glassbox verify` detects edited, deleted or reordered records, altered or missing stored content, forged checkpoints, and a replaced signing key.

**Limits:**
- The signing key lives on the same machine. Someone with full control of the machine can rewrite the whole chain and re-sign it. This detects accidental or partial tampering, not a determined local attacker.
- Records newer than the latest checkpoint can be deleted without detection until the next checkpoint; `verify` tells you how many there are.

External witnesses (timestamping or transparency logs) are on the roadmap to close the first gap. Details: [docs/event-schema.md](docs/event-schema.md#tamper-evident-ledger).

## Supported agents

| Agent | Status |
|---|---|
| Claude Code | Supported: transcripts, plus an optional hook (`glassbox setup claude-code`) for sub-second live updates. The two sources merge into one event per action. |
| Codex CLI | Planned (documented adapter stub) |
| Cursor | Planned (documented adapter stub) |

## Roadmap

v0.1 milestones (details in [docs/plan.md](docs/plan.md)):

- [x] **M1** Workspace, event model, storage schema
- [x] **M2** Claude Code transcript import (incremental, live)
- [x] **M3** Local API with sign-in and request guards
- [x] **M4** Sessions list and session replay UI
- [x] **M5** Tamper-evident ledger, signed checkpoints, `verify`
- [x] **M6** Risk rules (secret reads, destructive commands, remote code execution, …) and secret redaction
- [x] **M7** Search, risk feed, files view, live updates in the UI, export, browser tests
- [x] **M8** Claude Code hook, `setup claude-code`, `doctor`
- [ ] **M9** `demo`, packaged releases (installers), docs, performance

After v0.1: Codex and Cursor adapters, an OpenTelemetry receiver, a team server, external witnesses, alerts, SIEM export.

## Development

All development happens in an isolated dev container (Rust, Node 24, pnpm, and a default-deny firewall). It works with local Docker and in GitHub Codespaces; see [docs/dev-environment.md](docs/dev-environment.md). Inside it, run `cargo run -p glassbox-agent -- up --port 7777 --no-open` and open the printed link through VS Code's port forwarding.

| Doc | What it covers |
|---|---|
| [docs/plan.md](docs/plan.md) | The approved v0.1 plan and milestones |
| [docs/status.md](docs/status.md) | Current progress, findings, what's next |
| [DECISIONS.md](DECISIONS.md) | Every design decision, with reasons |
| [docs/architecture.md](docs/architecture.md) | How the pieces fit: ingest, storage, ledger, risk engine, server security |
| [docs/event-schema.md](docs/event-schema.md) | The event model, dedupe keys, the ledger |
| [docs/api.md](docs/api.md) | The local HTTP API and its security rules |
| [docs/PUBLIC_REPO_SAFETY.md](docs/PUBLIC_REPO_SAFETY.md) | Rules every commit must follow (no secrets, no personal data) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute, and the public-repo rules (no secrets, no personal data, no real transcripts) |
| [MAINTAINERS.md](MAINTAINERS.md) | Extra rules for maintainers: reviews, sensitive changes, incidents, releases |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability privately, and what's in scope |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [docs/MAINTAINER_TODO.md](docs/MAINTAINER_TODO.md) | What the maintainers still need to do to release (accounts, repo settings, tagging) |
| [docs/RENAMING.md](docs/RENAMING.md) | The name, and compatibility with the old working name |

Before each milestone commit: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`.

## License

[Apache License 2.0](LICENSE). Copyright 2026 The glassbox authors (see [NOTICE](NOTICE)).
