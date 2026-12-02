# glassbox

**A local-first flight recorder and session replay for AI coding agents.**

glassbox imports everything your coding agent did (prompts, replies, tool calls, shell commands, file edits, subagents) into a local database, and lets you replay, search and verify it in a web UI on your own machine. Nothing leaves your computer.

> **Status: v0.1 is feature-complete but not published yet.** Everything below works from source. Once released, install with `npx glassbox-agent`, `brew install momo774/tap/glassbox`, or the shell/PowerShell installers on the GitHub release; the command is `glassbox`.

## What it does

- **Imports Claude Code sessions** from `~/.claude/projects` (macOS, Linux, Windows), past and live. It keeps history even after Claude Code deletes old transcripts.
- **Replays sessions:** tool calls with their results, shell output and exit codes, inline diffs, and nested subagents. Keyboard: `j`/`k`, `g`/`G`, `n`/`N`, Ctrl/Cmd+K.
- **Highlights risky actions** (never blocks them): secret reads, `rm -rf` outside the project, `curl | sh`, force pushes, package installs and publishes, CI and shell-startup edits, and prompt injection in tool output.
- **Search, risk feed, files view, live updates.**
- **Export:** a self-contained offline HTML file, Markdown or JSON, all redacted.
- **Redacts secrets** in everything it shows.
- **Makes tampering evident:** a hash chain with signed checkpoints, checked by `glassbox verify`.

## Quickstart

Two ways to run it before the first release. **Option A** needs only Docker; **option B** installs the toolchain on your machine.

### Option A: Docker (no toolchain installs)

Needs [Docker Desktop](https://www.docker.com/products/docker-desktop/), [VS Code](https://code.visualstudio.com) with the **Dev Containers** extension, and Git. Rust, Node and pnpm all live inside the container.

1. Clone the repo and open the folder in VS Code.
2. **To see your own sessions** (optional; the demo works without this): copy `.devcontainer/local.env.example` to `.devcontainer/local.env` and set `GLASSBOX_HOST_CLAUDE_PROJECTS` to your Claude Code `projects` folder, e.g. `/Users/<you>/.claude/projects` (macOS) or `/home/<you>/.claude/projects` (Linux). The folder is mounted read-only.
3. Run **Dev Containers: Reopen in Container** (the first build takes a few minutes).
4. In the container's terminal:
   ```bash
   pnpm -C web install --frozen-lockfile && pnpm -C web build
   cargo run -p glassbox-agent -- demo --no-open --port 7777   # synthetic data
   cargo run -p glassbox-agent -- up --no-open --port 7777     # your real sessions
   ```
5. Open the printed sign-in link (VS Code forwards the port; see the **Ports** tab).

The container has an outbound firewall; if a download fails, see [docs/dev-environment.md](docs/dev-environment.md), which also covers Windows paths and GitHub Codespaces (the demo works there, but Codespaces can't see your local sessions).

### Option B: install from source

Needs Rust 1.89+, Node.js **24** (not 25+), pnpm (`corepack enable pnpm`), and a C compiler for the bundled SQLite: `xcode-select --install` on macOS, `build-essential` on Linux, Visual Studio Build Tools (C++) on Windows (the Rust installer offers it).

```bash
git clone https://github.com/momo774/glassbox-agent.git
cd glassbox-agent
pnpm -C web install --frozen-lockfile
pnpm -C web build
cargo install --path crates/cli
glassbox demo     # try it on synthetic data first
glassbox          # your real sessions: import, open the UI, keep recording
```

If `glassbox` isn't found afterwards, open a new terminal (it's installed to `~/.cargo/bin`).

## Commands

| Command | What it does |
|---|---|
| `glassbox` / `up [--port N] [--no-open]` | Import, serve the UI on 127.0.0.1, and keep recording. |
| `import [--path DIR]` | Import only. |
| `search "<query>"` | Search from the terminal, e.g. `'.env risk:high'` ([syntax](docs/api.md)). |
| `export <session> [--format html\|md\|json]` | Export a session (redacted). |
| `verify` | Check the tamper-evident ledger. |
| `setup claude-code [--remove]` | Optional hook for sub-second live updates. It only touches its own entries and keeps a backup. |
| `doctor` | Diagnose setup problems. |
| `demo` | Five synthetic sessions in a throwaway temp folder. Your data is never touched. |
| `purge [--yes]` | Delete glassbox's own data after a typed confirmation. |

Environment: `GLASSBOX_CLAUDE_DIR` (default `~/.claude`), `GLASSBOX_DATA_DIR`, `GLASSBOX_LOG`.

## Privacy and security

- **Local only.** No telemetry; the server listens only on `127.0.0.1` and needs a per-launch sign-in link.
- **The data directory holds a full copy of your transcripts**, including any secrets in them, so treat it like your shell history. It's private to your user account.
  - Linux: `~/.local/share/glassbox`
  - macOS: `~/Library/Application Support/dev.glassbox.glassbox`
  - Windows: `%LOCALAPPDATA%\glassbox\glassbox\data`
- **What redaction covers:** previews, the UI, search and exports. Redaction is pattern-based, and session titles and paths are shown as recorded.
- **Transcript content is treated as hostile:** it's never rendered as HTML, and a strict CSP is in place.
- **Known limitation:** the first import of a large history is slow (it can take many minutes); later runs only read what's new.
- **Tamper evidence has limits:** the signing key is on the same machine, so this detects accidental or partial tampering, not a determined local attacker. Details: [docs/event-schema.md](docs/event-schema.md).

### Custom risk rules

Create `rules.toml` in the data directory to add, override or switch off rules (format: header of [`crates/core/rules/default.toml`](crates/core/rules/default.toml)):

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

The OWASP mappings on built-in rules aren't verified yet.

## Roadmap

- [x] M1–M8: import, API, replay UI, ledger, risk rules and redaction, search and export, hook, setup and doctor
- [x] M9: `demo`, `purge`, docs, release packaging (cargo-dist; nothing published yet), fuzzing, performance check

After v0.1: Codex and Cursor adapters, OpenTelemetry, a team server.

## Development

Develop in the dev container ([docs/dev-environment.md](docs/dev-environment.md)).
- Before each commit, run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`.
- Docs: [architecture](docs/architecture.md), [plan](docs/plan.md), [status](docs/status.md), [decisions](DECISIONS.md), [API](docs/api.md), [contributing](CONTRIBUTING.md), [maintainers](MAINTAINERS.md), [security](SECURITY.md), [public-repo safety](docs/PUBLIC_REPO_SAFETY.md), [maintainer to-do](docs/MAINTAINER_TODO.md).

## License

[Apache 2.0](LICENSE). Copyright 2026 The glassbox authors.
