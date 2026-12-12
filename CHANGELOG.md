# Changelog

All notable changes to helmlock are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Renamed to helmlock
- The product, command, packages and data directory are now **helmlock** (helmlock.dev; repository github.com/helmlock/helmlock). Environment variables are `HELMLOCK_*`.
- Nothing breaks for an existing install: the previous environment variable names still work (with a one-line deprecation warning), an existing data directory is detected and you're told how to move it, older database files are used as is, `install`, `setup` and `doctor` replace older hook entries, self-protection still covers older data directories, and evidence bundles exported before the rename still verify. The details are in `docs/RENAMING.md`.

### Enforcement (Phase C, feature-complete; see docs/enforcement.md and docs/phase-c-dod.md)
- Decisions before the action in Claude Code: every rule can `observe` (the default), `warn`, `guide`, `ask` or `block`, switched per rule in `rules.toml` (`[decisions]`). Every built-in rule has a written message and guidance telling the agent what to do instead.
- `helmlock setup claude-code` now installs a synchronous `PreToolUse` hook (re-run it after upgrading); the other hooks stay in the background.
- Receipts: every decision above observe is recorded, chained in the ledger, and stored in a new `decisions` table; `ask` and `block` receipts are signed, and a checkpoint is forced after each block.
- Fail modes (open for observe/warn/guide, closed for ask/block, configurable in `[fail]`); a broken `rules.toml` falls back to the last good policy.
- `helmlock pause` / `resume` (enforcement only; recording continues) and `helmlock policy test`.
- Codex CLI, Cursor and Gemini CLI: the same decisions through each agent's hooks (exit 2 with a reason to block; Cursor's native ask for shell and MCP), and `helmlock install` to set up all four agents (backed up, idempotent, `--dry-run`, `--remove`; pre-tool hooks fail closed once a rule enforces). Formats follow the agents' docs; `helmlock hook-fields` helps confirm them without sharing data.
- Hooks called by another agent through Claude Code's settings (Cursor, Devin CLI) are recorded under the right agent.
- Hook latency: patterns compile only when a rule is checked, and only rules above observe are checked in the hook. p99 4.8 ms with the default policy and about 11 ms with every rule blocking (Linux); a `bench-hook` benchmark and a CI job measure macOS and Windows.
- Self-protection, always on and enforced during a pause: agents can't read helmlock's data, change the policy, remove or switch off helmlock's hooks (edits to agent settings are simulated and allowed only if the hooks survive), replace the binary, or run helmlock's state-changing commands. Commands are read through `sh -c`, `eval`, PowerShell `-EncodedCommand`, `cmd /c`, base64 piped to a shell, and Windows and macOS path forms. `install` pins the data directory into each hook command.
- Detecting what self-protection can't stop: `helmlock doctor` checks every agent's hooks (each event hooked, nothing switching them off, entries current) and `doctor --fix` reinstalls them; `helmlock up` watches the agents' settings and records `integrity.hook_removed`; Claude Code tool calls that ran without reaching the hook while it was installed become `integrity.enforcement_gap` findings. `setup claude-code` now pins the data directory like `install`. Every known technique is listed with its outcome and test in docs/bypass-catalog.md.
- Fix: `${VAR}` in a command no longer splits it at the braces (affected every rule).
- Provenance rules: a rule can decide on what happened earlier in the session (`[rule.context]`: `after_injection`, `untrusted_input`, `secret_destination`, `first_contact`). The new built-in `exfil.secret-after-injection` flags a secret sent somewhere other than its own service after a possible prompt injection; at `block`, the hook stops it. Secrets sent by reference (`curl -d @.env`, `$TOKEN`) count. The session's history is folded into a MAC-protected state; rewriting the spool is detected (`session_context_reset`) and fails closed. `helmlock demo` shows the scenario. See docs/provenance.md.
- Informed approvals (part 1): when a rule asks and the agent can't prompt (Codex CLI, Gemini CLI, Cursor outside shell and MCP, Claude Code sessions that never prompt), the hook asks you through `helmlock up` and waits; answer with `helmlock approve` (a real terminal and a short code, never anything the agent sees). Answers are MAC-signed; approvals can cover one call, the session, or a time window; a late approval lets the retry through; every step is a signed receipt (new `approvals` table). Re-run `helmlock install` after a rule asks, for a long enough hook timeout. See docs/approvals.md.
- Informed approvals (part 2): an Approvals page in the local UI (live; the only state-changing local endpoint, with a CSRF token and same-origin checks, refusing automated browsers), desktop notifications from `helmlock up`, answers at the agent's own prompt recorded as inferred, and `ask_via = "helmlock"` per rule.
- Presets and the policy simulator: `helmlock policy preset` (`observe-everything`, `developer-safe`, `strict`, each listing what it doesn't stop), `helmlock policy set`, and `helmlock policy simulate`, which replays your recorded history through a candidate policy with the hook's own logic (a test checks hook and simulator agree). Each rule's page shows what it would have done at another decision; the UI never changes policy.
- SIEM export (framework): `sinks.toml` with OCSF 1.10/1.8 (file, HTTP), an S3-compatible archive, OTLP logs and Standard Webhooks; at-least-once delivery from the store with per-type cursors, backoff, pausing on configuration errors, quarantine of refused events and a bounded backlog; `helmlock sinks list|test|flush`; never on the hook path. See docs/siem.md.
- SIEM destinations: Splunk HEC (sourcetypes, CIM-style fields), Elastic (`_bulk` create with the event id, ECS, per-item errors), Datadog (logs intake v2, the 18-hour limit handled), Microsoft Sentinel (Logs Ingestion API with Entra client credentials, ASIM-shaped records, a DCR and table template in `content/sentinel/`), and syslog (RFC 5424 over TLS by default, octet counting, JSON or CEF, an optional private CA).
- Detection content pack (`content/`, versioned on its own): Sigma rules for exfiltration after prompt injection, self-protection, removed hooks, enforcement gaps, history reset, policy probing and first contact after a secret read, and fast approvals, each with positive and negative fixtures checked in CI; pySigma pipelines, a Splunk dashboard, Sentinel hunting queries, and a manual workflow that generates per-SIEM queries.
- GitHub Copilot CLI: `helmlock install --agent copilot-cli` writes helmlock's own `~/.copilot/hooks/helmlock.json` (its PascalCase hooks take Claude-style payloads, so decisions use the Claude Code protocol), and its sessions are replayed from those hook payloads.
- `helmlock uninstall [--restore-backup]` (restores the pre-install file only if it's unchanged since, otherwise shows what changed), `helmlock coverage` (per-agent coverage as data; `docs/enforcement-coverage.md` is generated from it and tested), and `helmlock discover` (agents installed and running, their MCP servers, hook status; read-only).
- Evidence bundles: `helmlock evidence export --session|--days` writes one signed JSON file (manifest over section hashes, a contiguous run of ledger records ending at a signed checkpoint, raw receipts, context events); `helmlock-verify` (a new standalone crate with three dependencies) and an offline `verify.html` (WebCrypto) check it; the format is docs/evidence-format.md.
- Canary files: `helmlock canary add` writes a decoy credential (generated at run time, never committed); reading it is a critical `canary.read` finding and sending its value is `canary.sent`, both blockable, detected locally.
- `docs/aarm.md`: a partial AARM self-assessment, every requirement mapped to a component and a test (kept in sync by a test).
- Claude Code's pre-tool hook now fails closed (`onFailure: block`) once a rule asks or blocks, like Codex and Cursor.
- Fix: on Windows, every hook call waited about 2 s for a file lock it could never get (the spool file is now opened so it can be locked).
- Signed team policy: `helmlock server policy push` publishes an organization's policy floor, signed with a per-organization key that `helmlock login` pins (fingerprint shown); sync fetches and verifies it, and the hook layers it so no local setting can weaken a rule it decides on (or disable it, fail it open, or pause enforcement when the org forbids it). A policy that doesn't verify is never used and is recorded as `org_policy_invalid`.
- Exemptions: `helmlock exempt request --rule … --for 7d --reason …`, granted or denied with `helmlock server exemptions`; a grant ships in the next signed version, expires on its own, and every affected decision names it.
- Sync now carries decision, approval and integrity receipts, and signed checkpoints with the device's key: the server pins the key, verifies checkpoints, and reports a chain cut back and rewritten below a signed head (`truncated`), forged checkpoints and key changes.
- `helmlock policy test` now layers the organization's policy, canaries and exemptions exactly as the hook does (it used to read only `rules.toml`). Decision receipts record the org policy version.
- Team approvals: `ask_via = "team"` sends an ask to the team server, forwarded by `helmlock up` (the hook never touches the network). Owners and admins other than the requester answer on the server's new Approvals page (Slack destinations get a link); the answer is signed with the organization's key and the requester's computer accepts nothing else for that request. `helmlock server policy push -` reads the policy from standard input.
- Fix: `helmlock sync` on a computer with nothing imported yet now still fetches the organization's policy.
- Tests: the S3 archive sink has its own mock-receiver test, and every destination test now checks that blocked actions arrive.
- Managed install for MDM: `helmlock install --managed` (as root or administrator) writes each agent's managed or system hook configuration (Claude Code's managed-settings drop-in, optionally `allowManagedHooksOnly`; Codex, Cursor, Gemini CLI and Copilot CLI system files), a root-owned binary, `managed.toml` (team server, organization, pinned policy key, `allow_pause`) and a signed policy copy. The floor then holds without a login and can't be re-pinned by a user; `helmlock login` is pinned to the managed server. `helmlock doctor --managed` checks completeness, signatures and root ownership along every path. Sample scripts for Jamf, Kandji, Intune and Linux are in docs/mdm/.

### Fixed after hands-on testing
- An `ask` rule added after the hooks were installed could let the action run unasked: the agent killed the hook at its short timeout while it waited for an approval, and allowed the call. The hook now knows its time limit (`--pre-timeout`, written by `install`) and never waits past it; a cut-short wait denies and keeps the request open, so a later approval lets the retry through. `helmlock policy set` and `policy preset` now update the hooks already installed (fail-closed and the longer timeout), keeping their binary and a backup. `policy set` also creates the data directory on a new machine instead of failing.
- Self-protection fills in variables a command line assigns literal values, so `G=helm; B=lock; …/${G}${B} pause` is blocked like `helmlock pause`. Values computed at runtime are still missed (docs/bypass-catalog.md).
- The data directory is created owner-only even when `helmlock install` is the first command run (it was 755), and `doctor` no longer also calls a world-readable directory private.
- `helmlock policy test --read <path>` and `helmlock search` no longer count as reading the path they ask about, so a `block` on SSH keys doesn't stop an agent from checking the policy (`--payload FILE` is still a read).
- `Cargo.lock` no longer pins yanked crates (`serde` 1.0.230, `sha2` 0.11.3, `pin-project-lite` 0.2.19).
- The local UI says when an approval is waiting: a banner on every page with what the agent wants and a link to answer, a count on the Approvals item in the sidebar, and the count in the tab title.
- The session replay shows what helmlock decided on each event (blocked, asked and how it ended, warned, guided, paused, or helmlock failing), with the rule, reason and guidance; a line under the session header counts them and lists the session's integrity events. The overview lists the latest integrity events, such as a pause. New read endpoints: `GET /api/v1/sessions/{id}/decisions` and `GET /api/v1/integrity` (local mode).

### Team server (V1, feature-complete; see docs/team-server.md and docs/v1-dod.md)
- Storage interfaces, so the same API and UI read from SQLite or Postgres; a Postgres backend (one schema per organization) tested for identical results against SQLite; S3-compatible blob storage (AWS S3, R2, MinIO) with integrity checks on every read.
- `helmlock server`: local accounts (argon2id), organizations, owner/admin/member roles and projects; members see their own and their projects' sessions, owners and admins see everything, enforced by Postgres row-level security; an append-only access log of every view and export.
- Encryption at rest of full content with per-organization keys (crypto-shredding on deletion), and per-organization retention.
- `helmlock login` / `logout`: connect a computer with a browser approval (RFC 8628 device flow); revocable per-device tokens, stored hashed.
- Sync: `helmlock sync`, and every 30 s while `helmlock up` runs after `helmlock login`. Redacted previews and redacted full outputs only (never raw records or secret values); the server decides who owns the data; idempotent, resumes after being offline.
- Per-device chain verification: the server checks every synced ledger record and reports gaps, breaks, rewrites and later edits.
- Docker: a distroless, non-root image and `compose.yaml` (server and Postgres); CI tests two laptops syncing through it and scans the image.
- Team UI: sign in on the server, switch organizations, see every page scoped to what you may see, manage your computers, and (admins) read the access log.
- Alerts and exports: Slack and HMAC-signed webhooks for serious new findings, OTLP/HTTP log export of every finding with trace/span ids and control tags; destination URLs encrypted, private addresses refused.
- Team UI: sessions show who they belong to, with filters by developer and team project.

## [0.2.0] - not released yet (draft)

The first public release. 0.1.0 was never published, so 0.2.0 includes everything below. The maintainers tag and publish it (docs/MAINTAINER_TODO.md).

### Security and audit (new in 0.2)
- Event model v2: OpenTelemetry-compatible trace and span ids, AgentTrace surfaces (operational, cognitive, contextual) and derived context (domains, SQL) on every event; a published JSON Schema, with invalid events quarantined. A surface filter in the replay and `surface:` in search. Rule `data.large-sql-read`.
- Verified SOC 2 and OWASP Agentic Top 10 control tags on every risk rule; filter findings by control (Risks page, API, `control:` search); `docs/controls.md`.
- The home screen is now a security overview (risky actions, secret reads, prompt injection, new domains and MCP servers, log integrity); sessions moved to `/sessions`.
- Causal chains: from any risky event, "Trace it back" shows the prompt, the outside content read before it (with possible prompt injection and its source highlighted) and the reasoning that led to it.
- Prompt-injection detection with low/medium/high confidence (instruction overrides, fake role turns, hidden characters, encoded payloads, hidden HTML); measured false-positive rate in `docs/detection.md`.
- Secret exposure tracking: a secret the agent read and later sent over the network, to an MCP server or into a file is flagged (high/medium), tracked by keyed fingerprint only; the causal chain shows where it was first seen.
- Tools page: MCP servers and tools the agents used, with changed tool descriptions (tool poisoning) and server versions flagged.
- OpenAI Codex CLI, Gemini CLI and Cursor (CLI and IDE) sessions import and replay alongside Claude Code's (`docs/agents.md`).
- OpenTelemetry input: `helmlock up` receives OTLP/HTTP (protobuf or JSON) on 127.0.0.1:4318, so SDK-based agents (OTel GenAI, OpenInference) show up in the same UI; `setup claude-code --otel` sends Claude Code's telemetry there without ever overwriting existing OTEL settings.
- First imports are about 18x faster.

### Foundations
- **Import of Claude Code sessions:** past and live, from `~/.claude/projects` on macOS, Linux and Windows. It covers subagents, edits with diffs, spilled long outputs and best-effort exit codes. Raw records are kept compressed, so history survives Claude Code's transcript cleanup.
- **Optional Claude Code hook** (`helmlock setup claude-code`) for sub-second live updates. Hook and transcript reports of the same action merge into one event.
- **Local web UI** on `127.0.0.1`:
  - a sessions list, and a session replay with tool cards, inline diffs and nested subagents;
  - keyboard navigation and a command palette (Ctrl/Cmd+K);
  - full-text search with filters, a risk feed, a files view, and live updates.
- **Risk highlighting:** user-extensible TOML rules for secret reads, destructive commands, remote code execution, network uploads, new domains and MCP servers, package installs and publishes, and changes to CI, agent or shell-startup files, plus prompt-injection heuristics. Findings explain what matched.
- **Secret redaction** in everything the timeline shows, search, risk explanations and exports.
- **Tamper-evident ledger:** a hash chain over every ingested record, Ed25519-signed checkpoints, and `helmlock verify`.
- **Export:** a self-contained, offline HTML report (strict CSP, no network), Markdown and JSON.
- **Commands:** `helmlock` / `up`, `import`, `search`, `export`, `verify`, `setup claude-code`, `doctor`, `hook`, `demo` (synthetic sessions in a throwaway folder) and `purge` (deletes only helmlock's own files, after confirmation).
- Security policy, contribution and maintainer guides, and public-repo safety checks in CI.
- Release packaging (cargo-dist): binaries for macOS, Linux and Windows, shell and PowerShell installers, the npm package `helmlock` and a Homebrew formula. Fuzz targets for the parsers that read hostile input.
- `docs/architecture.md`: how the pieces fit together.

### Changed
- The project is named **helmlock** (package `helmlock`, website helmlock.dev). Hook entries, data directories, database files and environment variables from its earlier working names keep working, and evidence bundles exported under them still verify; see `docs/RENAMING.md`.
