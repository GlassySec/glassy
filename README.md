# helmlock

**Security and audit for AI coding agents: prove what they did, flag what matters, explain why it happened.**

[helmlock.dev](https://helmlock.dev) · [Docs](https://helmlock.dev/docs) · [Security](SECURITY.md)

helmlock records everything your coding agents do (prompts, tool calls, shell commands, file edits, web fetches, MCP calls, subagents) in a tamper-evident local log. Its home screen is a security overview: risky actions, secrets the agents read, outside content that tried to steer them, new hosts and tools, and whether the log itself is intact. Every finding links to the exact moment in a replay. Nothing leaves your computer.

> **Status: 0.2.0 is ready but not published yet** ([CHANGELOG](CHANGELOG.md)); the self-hosted team server (v1.0) is feature-complete and not yet released ([docs/team-server.md](docs/team-server.md)), and so are enforcement, approvals and SIEM export (Phase C, [docs/phase-c-dod.md](docs/phase-c-dod.md)). Everything below works from source. Once released, install with `npx helmlock`, `brew install helmlock/tap/helmlock`, or the shell/PowerShell installers on the GitHub release; the command is `helmlock`. The team server image will be `ghcr.io/helmlock/helmlock`.

<!-- GIF placeholder: the security overview, then a replay of a risky session from `helmlock demo` -->

## What it does

- **Secret exposure tracking:** a secret the agent read (a `.env` file, command output, a web page) and later sent over the network, to an MCP server or into a file is flagged, tracked by fingerprint, never by value ([docs/secrets.md](docs/secrets.md)).
- **Causal chain:** from any risky event, trace back to the prompt, the outside content the agent read (possible injection highlighted, with the web page or file it came from) and the reasoning before it.
- **Security overview** (the home screen): one plain-language status line, counts by severity, the top findings, first contact with new domains and MCP servers, and a live check of the log's integrity. Every number links to the matching findings, and every finding to the exact moment in the session.
- **Highlights risky actions, and can stop them before they run** if you choose (every rule observes by default; Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI, [docs/enforcement.md](docs/enforcement.md)): secret reads, `rm -rf` outside the project, `curl | sh`, force pushes, package installs and publishes, CI and shell-startup edits, large database reads, and prompt injection in tool output. Each finding says what matched and which **SOC 2 and OWASP Agentic Top 10 controls** it is evidence for ([docs/controls.md](docs/controls.md)).
- **Makes tampering evident:** a hash chain with signed checkpoints, checked by `helmlock verify` and on the overview.
- **Replays sessions:** tool calls with their results, shell output and exit codes, inline diffs, nested subagents, and a filter for actions, reasoning and inputs. Keyboard: `j`/`k`, `g`/`G`, `n`/`N`, Ctrl/Cmd+K.
- **Imports sessions from Claude Code, OpenAI Codex CLI, Gemini CLI and Cursor** (macOS, Linux, Windows), past and live, and keeps history after an agent deletes old transcripts.
- **Tool and MCP inventory:** every server and tool the agents used; a tool whose description changes after first use is flagged ([docs/inventory.md](docs/inventory.md)).
- **Findings, search, files and live updates.** Findings are filterable by severity, rule, control and time window, with plain-language advice on each; the files view shows which files were linked to findings. Events carry OpenTelemetry-compatible trace and span ids.
- **Export:** a self-contained offline HTML file, Markdown or JSON, all redacted.
- **Redacts secrets** in everything it shows.

## How is this different?

| If you want… | Use… | helmlock instead… |
|---|---|---|
| To browse sessions, usage and cost | Local session viewers (claude-view, Agentlytics, AgentsView, ccsight, …) | Leads with security: findings, secrets, injection, new tools, and a log you can verify. Usage numbers are a side note. |
| To improve agents: traces, evals, prompt iteration | Observability and eval platforms (Phoenix, Langfuse, LangSmith, …) | Doesn't evaluate quality. It proves what an agent *did* on your machine, flags what matters for security, and explains why, with evidence mapped to SOC 2 and OWASP controls. |

## What it is and isn't

- **It is** a security and audit record of what your coding agents did: what ran, what was read and changed, what looks risky and why, kept locally and verifiable.
- **It isn't** a usage or cost dashboard, an observability or eval tool for improving agents, or a sandbox: it records and flags, and it only warns, asks or blocks for the rules you switch on.
- **It isn't** a compliance verdict: findings are evidence that may be relevant to SOC 2 or OWASP controls; an auditor decides compliance.
- **It isn't** a cloud service: the local app needs no account, sends no telemetry, and nothing leaves your machine. The optional team server runs on your own infrastructure.

## Supported agents

| Agent | Status |
|---|---|
| Claude Code | Supported: transcripts, plus an optional hook for sub-second live updates |
| OpenAI Codex CLI | Supported: rollout transcripts (`~/.codex/sessions`) |
| Agents built with SDKs | Supported through OpenTelemetry (OTel GenAI and OpenInference spans) |
| Gemini CLI | Supported: recorded chats (`~/.gemini/tmp/*/chats`), including the legacy JSON format |
| Cursor | Supported: CLI agent transcripts and the IDE's chat history (read-only) |

Locations, formats and limits: [docs/agents.md](docs/agents.md).

## Quickstart

Two ways to run it before the first release. **Option A** needs only Docker; **option B** installs the toolchain on your machine.

### Option A: Docker (no toolchain installs)

Needs [Docker Desktop](https://www.docker.com/products/docker-desktop/), [VS Code](https://code.visualstudio.com) with the **Dev Containers** extension, and Git. Rust, Node and pnpm all live inside the container.

1. Clone the repo and open the folder in VS Code.
2. **To see your own sessions** (optional; the demo works without this): copy `.devcontainer/local.env.example` to `.devcontainer/local.env` and set `HELMLOCK_HOST_CLAUDE_PROJECTS` to your Claude Code `projects` folder, e.g. `/Users/<you>/.claude/projects` (macOS) or `/home/<you>/.claude/projects` (Linux). The folder is mounted read-only.
3. Run **Dev Containers: Reopen in Container** (the first build takes a few minutes).
4. In the container's terminal:
   ```bash
   pnpm -C web install --frozen-lockfile && pnpm -C web build
   cargo run -p helmlock -- demo --no-open --port 7777   # synthetic data
   cargo run -p helmlock -- up --no-open --port 7777     # your real sessions
   ```
5. Open the printed sign-in link (VS Code forwards the port; see the **Ports** tab).

The container has an outbound firewall; if a download fails, see [docs/dev-environment.md](docs/dev-environment.md), which also covers Windows paths and GitHub Codespaces (the demo works there, but Codespaces can't see your local sessions).

### Option B: install from source

Needs Rust 1.89+, Node.js **24** (not 25+), pnpm (`corepack enable pnpm`), and a C compiler for the bundled SQLite: `xcode-select --install` on macOS, `build-essential` on Linux, Visual Studio Build Tools (C++) on Windows (the Rust installer offers it).

```bash
git clone https://github.com/helmlock/helmlock.git
cd helmlock
pnpm -C web install --frozen-lockfile
pnpm -C web build
cargo install --path crates/cli
helmlock demo     # try it on synthetic data first
helmlock          # your real sessions: import, open the UI, keep recording
```

If `helmlock` isn't found afterwards, open a new terminal (it's installed to `~/.cargo/bin`).

## Commands

| Command | What it does |
|---|---|
| `helmlock` / `up [--port N] [--no-open] [--otlp-port N] [--no-otlp]` | Import every agent found, serve the UI on 127.0.0.1, keep recording, and receive OpenTelemetry on 127.0.0.1:4318 ([docs/otel.md](docs/otel.md)). |
| `import [--path DIR]` | Import only. |
| `search "<query>"` | Search from the terminal, e.g. `'.env risk:high'` ([syntax](docs/api.md)). |
| `export <session> [--format html\|md\|json]` | Export a session (redacted). |
| `verify` | Check the tamper-evident ledger. |
| `setup claude-code [--remove]` | Optional hook for sub-second live updates. It only touches its own entries and keeps a backup. |
| `setup claude-code --otel [--remove]` | Send Claude Code's OpenTelemetry events to helmlock's receiver. Refuses if OpenTelemetry is already configured. |
| `doctor` | Diagnose setup problems, including each agent's hooks (`--fix` reinstalls missing or outdated ones). |
| `demo` | Six synthetic sessions in a throwaway temp folder. Your data is never touched. |
| `purge [--yes]` | Delete helmlock's own data after a typed confirmation. |
| `policy test '<command>'` | Show what your policy would decide for an action (also `--read PATH`, `--url URL`), without running it ([docs/enforcement.md](docs/enforcement.md)). |
| `policy simulate [--preset X] [--set rule=decision]` | Replay your recorded history through a candidate policy: what each rule would have done ([docs/enforcement.md](docs/enforcement.md)). |
| `policy preset [NAME]` / `policy set RULE DECISION` | Switch to a preset (`observe-everything`, `developer-safe`, `strict`) or set one rule, after showing the simulation. Hooks already installed in your agents are updated to match (fail-closed, and time to wait for approvals). |
| `pause [--for 30m]` / `resume` | Suspend enforcement (not recording) for a while, at most 24 hours. |
| `approve [ID] [--deny] [--scope once\|session\|window]` | Answer an approval request, with the code `helmlock up` shows ([docs/approvals.md](docs/approvals.md)). Needs your own terminal. |
| `install [--agent X] [--dry-run] [--remove]` | Install helmlock's hooks in Claude Code, Codex CLI, Cursor, Gemini CLI and Copilot CLI, so your policy decides before tool calls. `--managed` (as root or administrator) is the system-wide install for MDM ([docs/managed-install.md](docs/managed-install.md)); check it with `doctor --managed`. |
| `uninstall [--agent X] [--restore-backup]` | Take helmlock's hooks out again; `--restore-backup` puts back the file as it was before install, if it hasn't changed since. |
| `coverage [--markdown\|--json]` | What helmlock sees and can do in each agent ([docs/enforcement-coverage.md](docs/enforcement-coverage.md)). |
| `discover [--json]` | AI agents on this machine, which are running, their MCP servers, and whether helmlock's hooks are in place (read-only). |
| `evidence export --session ID\|--days N` / `evidence verify FILE` | A signed evidence bundle, verifiable offline with `helmlock-verify` or `crates/verify/verify.html` ([docs/evidence-format.md](docs/evidence-format.md)). |
| `canary add [--kind aws\|env\|ssh\|npm]` | Write a decoy credential file: reading or sending it is a critical finding. |
| `hook-fields [--agent X]` | List the event and field names (never values) helmlock received from an agent's hooks; safe to share. |
| `sinks list\|test ID\|flush` | SIEM export: delivery state, a test event, or deliver now ([docs/siem.md](docs/siem.md)). |
| `server run\|add-user\|add-org\|add-member\|…` | Preview: run and administer a team server on Postgres, with encryption at rest and retention ([docs/team-server.md](docs/team-server.md)). `server policy push` and `server exemptions` manage an organization's signed policy ([docs/team-policy.md](docs/team-policy.md)). |
| `login <server>` / `logout` | Preview: connect this computer to a team server (browser approval), or disconnect and revoke it ([docs/team-server.md](docs/team-server.md)). Login pins the organization's policy key. |
| `sync` | Upload new activity to the team server now (redacted; `up` does it every 30 s while logged in), and fetch the organization's signed policy. |
| `exempt request --rule R [--for 7d] --reason …` / `exempt list` | Ask your organization for a time-limited exemption from one of its rules, or list those in force ([docs/team-policy.md](docs/team-policy.md)). |

Environment: `HELMLOCK_CLAUDE_DIR` (default `~/.claude`), `HELMLOCK_DATA_DIR`, `HELMLOCK_LOG`.

## Privacy and security

- **Local only.** No telemetry; the server listens only on `127.0.0.1` and needs a per-launch sign-in link.
- **The data directory holds a full copy of your transcripts**, including any secrets in them, so treat it like your shell history. It's private to your user account.
  - Linux: `~/.local/share/helmlock`
  - macOS: `~/Library/Application Support/dev.helmlock.helmlock`
  - Windows: `%LOCALAPPDATA%\helmlock\helmlock\data`
- **What redaction covers:** previews, the UI, search and exports. Redaction is pattern-based, and session titles and paths are shown as recorded.
- **Transcript content is treated as hostile:** it's never rendered as HTML, and a strict CSP is in place.
- **First import:** a few MB per second; large histories can take a minute or two. Later runs only read what's new.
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

Every built-in rule is tagged with the SOC 2 and OWASP Agentic Top 10 controls its findings are evidence for, verified against the official sources ([docs/controls.md](docs/controls.md)). Add `controls = [...]` to your own rules. helmlock provides evidence; compliance is determined by an auditor.

## Roadmap

What comes next is a plan, not a promise; priorities may change. Details: [docs/plan-v1.md](docs/plan-v1.md).

**v0.2: security core and more agents (done, not yet released)**
- [x] Security overview home screen; causal chains; prompt-injection detection with confidence; secret exposure tracking; MCP and tool inventory.
- [x] Verified SOC 2 and OWASP Agentic Top 10 control tags on every rule ([docs/controls.md](docs/controls.md)).
- [x] OpenAI Codex CLI, Gemini CLI and Cursor; an OpenTelemetry receiver for SDK-based agents.
- [x] Event model v2: OpenTelemetry trace and span ids, AgentTrace surfaces, a published JSON Schema.
- [x] About 18× faster first import.
- [ ] First public release: binaries for macOS, Linux and Windows, `npx helmlock`, Homebrew (the maintainers publish it).
- [ ] `setup` for the Codex, Gemini CLI and Cursor hooks; gRPC and compressed OTLP.
- [ ] Redact session titles, project paths and branch names too.
- [ ] Signed and notarized binaries for macOS and Windows; a demo GIF.

**v1.0: self-hostable team server (Phase B, feature-complete, not yet released; see [docs/team-server.md](docs/team-server.md) and the [definition-of-done check](docs/v1-dod.md))**
- [x] Decisions: Apache-2.0, raw records never sync, visibility rules, the [threat model](docs/threat-model.md).
- [x] Storage: Postgres (one schema per organization) and S3-compatible blobs, behind the same interfaces as SQLite ([docs/storage.md](docs/storage.md)).
- [x] `helmlock server`: accounts, organizations, roles, projects, per-user visibility enforced by Postgres, an append-only access log.
- [x] Encryption at rest with per-organization keys.
- [x] Retention policies per organization.
- [x] `helmlock login` / `logout` (browser device approval, revocable per-device tokens).
- [x] Client-side-redacted sync (`helmlock sync`, and in the background while `helmlock up` runs).
- [x] Per-device chain verification on the server (gaps, breaks, rewrites and later edits are reported).
- [x] The team UI: sign-in, org switcher, every page scoped to what you may see, your computers, the access log for admins.
- [x] Filtering by developer and project in the team UI.
- [x] A Docker image (distroless, non-root) and `compose.yaml`; CI runs two laptops syncing through it and scans the image.
- [x] Slack and signed-webhook alerts; OTLP exports with trace and span ids and control tags.

**Enforcement, approvals and SIEM export (Phase C, feature-complete, not yet released; see [docs/plan-phase-c.md](docs/plan-phase-c.md) and the [definition-of-done check](docs/phase-c-dod.md))**
- [x] Policy decisions (observe, warn, guide, ask, block) in Claude Code, with receipts in the ledger, fail modes, `pause`, and `policy test` ([docs/enforcement.md](docs/enforcement.md)). Observe stays the default.
- [x] The same decisions in Codex CLI, Cursor and Gemini CLI, with `helmlock install` for all four agents (formats from their docs; confirming against the real agents is in progress).
- [x] GitHub Copilot CLI (decisions and replay from its hooks), `helmlock uninstall --restore-backup`, a coverage table generated from the code, and `helmlock discover` for agents running without helmlock.
- [x] Measured hook latency: p99 under 5 ms on the fast path and under 12 ms with every rule blocking (Linux); macOS and Windows measured in CI.
- [x] Presets (`developer-safe`, `strict`), each listing what it doesn't stop, and a policy simulator that replays your history before you change anything.
- [x] Provenance-aware rules, for example "no secret leaves after a prompt injection" ([docs/provenance.md](docs/provenance.md)); tampering with a session's history is detected.
- [x] Informed approvals: the agent's own prompt where it has one, otherwise helmlock asks (an Approvals page, announced on every page of the UI and in the tab title, desktop notifications, `helmlock approve`), each showing why the agent wants to act, with grants and signed receipts; the session replay shows every decision on its event ([docs/approvals.md](docs/approvals.md)).
- [x] Self-protection: agents can't read helmlock's data, change your policy, remove its hooks or run its state-changing commands, even while paused ([docs/self-protection.md](docs/self-protection.md)).
- [x] Hook integrity in `helmlock doctor` (with `--fix`), a settings watcher in `helmlock up`, and findings for tool calls that ran without a decision ([bypass catalog](docs/bypass-catalog.md)).
- [x] SIEM export framework: OCSF (file, HTTP), S3 archive, OTLP and Standard Webhooks, durable and off the hook path ([docs/siem.md](docs/siem.md)).
- [x] SIEM destinations: Splunk HEC, Microsoft Sentinel (ASIM, with a DCR template), Elastic (ECS), Datadog, and syslog over TLS with CEF.
- [x] A tested Sigma detection pack (`content/`), with pipelines for Splunk, Sentinel and Elastic.
- [x] Signed evidence bundles with a standalone verifier (`helmlock-verify`, `verify.html`), canary files, and an AARM self-assessment ([docs/aarm.md](docs/aarm.md)).
- [x] Signed team policy: an organization's policy floor (signed, pinned at login, verified at sync), exemptions with expiry, decisions and approvals synced, and checkpoint anchoring that detects a chain cut back after a sync ([docs/team-policy.md](docs/team-policy.md)).
- [x] Team approvals: a rule can send an `ask` to the team; an owner or admin other than the requester answers on the team server (Slack gets a link), and the requester's computer accepts only the server's signed answer ([docs/approvals.md](docs/approvals.md)).
- [x] Managed installs for MDM: `helmlock install --managed` writes each agent's managed hooks, a root-owned binary and a pinned `managed.toml` (with sample Jamf, Kandji, Intune and Linux scripts); `helmlock doctor --managed` checks it ([docs/managed-install.md](docs/managed-install.md)).

**Later**
- [ ] External witnesses for the ledger (timestamping or transparency logs).
- [ ] SSO/SAML, compliance report packs and a hosted service are possible enterprise features, not planned.

## Development

Develop in the dev container ([docs/dev-environment.md](docs/dev-environment.md)).
- Before each commit, run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`.
- Docs: [architecture](docs/architecture.md), [plan](docs/plan.md), [V1 plan](docs/plan-v1.md), [status](docs/status.md), [decisions](DECISIONS.md), [API](docs/api.md), [controls](docs/controls.md), [detection](docs/detection.md), [secrets](docs/secrets.md), [agents](docs/agents.md), [OpenTelemetry](docs/otel.md), [inventory](docs/inventory.md), [threat model](docs/threat-model.md), [storage](docs/storage.md), [team server](docs/team-server.md), [V1 done check](docs/v1-dod.md), [Phase C done check](docs/phase-c-dod.md), [enforcement](docs/enforcement.md), [coverage](docs/enforcement-coverage.md), [self-protection](docs/self-protection.md), [provenance](docs/provenance.md), [approvals](docs/approvals.md), [SIEM](docs/siem.md), [evidence format](docs/evidence-format.md), [AARM self-assessment](docs/aarm.md), [team policy](docs/team-policy.md), [managed install](docs/managed-install.md), [bypass catalog](docs/bypass-catalog.md), [Phase C plan](docs/plan-phase-c.md), [Phase C research](docs/research/phase-c.md), [contributing](CONTRIBUTING.md), [maintainers](MAINTAINERS.md), [security](SECURITY.md), [public-repo safety](docs/PUBLIC_REPO_SAFETY.md), [maintainer to-do](docs/MAINTAINER_TODO.md).

## License

[Apache 2.0](LICENSE). Copyright 2026 The helmlock authors.
