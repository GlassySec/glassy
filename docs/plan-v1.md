# V1 plan: from local tool to self-hostable security and audit platform

_Status: approved; **Phase A (V0, A1–A10) done** 2026-12-03 (0.2.0, unpublished; DECISIONS #92–#102). **Phase B waits** for the decisions in "Open decisions" and the B0 threat model._

V1 turns helmlock from a single-user local tool into a free, open-source, self-hostable team platform for agent security and audit. Local use stays exactly as it is today. It's the same codebase, UI, event schema and security model throughout, with security first.

## Positioning

helmlock **proves what agents did, flags what matters, and explains why it happened.**

- It is **not a session viewer or usage/cost dashboard.** Many local `npx` viewers exist for that, such as claude-view, Agentlytics, AgentsView and ccsight.
- It is **not an observability or eval tool for improving agents,** like Phoenix, Langfuse or LangSmith.
- Every screen should make the security purpose obvious within five seconds: what was risky, what was exposed, why it happened, and whether the record can be trusted.
- The README opening and a "How is this different?" section will say this for both groups (milestone A3).

## Research summary

Sources were checked on 2026-12-03. Agent transcript formats are undocumented and change often, so every adapter is defensive and covered by fixtures.

- **AgentTrace** ([arXiv:2602.10133](https://arxiv.org/abs/2602.10133), AAAI 2026 workshop):
  - It describes structured agent logging across three **surfaces**:
    - *operational:* method and tool calls, arguments, results, timing, status;
    - *cognitive:* prompts, completions, reasoning;
    - *contextual:* interactions with external systems such as HTTP APIs and data stores.
  - Records share an envelope with `trace_id`, `span_id` and `surface`, exported to OpenTelemetry.
  - **We adopt** the surfaces and the trace/span envelope.
  - **We skip** its confidence estimates, regex-based reasoning extraction and Python auto-instrumentation.
- **OpenTelemetry GenAI semantic conventions** ([registry](https://opentelemetry.io/docs/specs/semconv/registry/attributes/gen-ai/); now maintained in [open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai)):
  - All of it is still **Development** status, so our mapping is versioned and isolated in one module.
  - Operations: `chat`, `invoke_agent`, `execute_tool`, `embeddings`, `create_agent`.
  - Attributes we map: `gen_ai.conversation.id`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.type`, `gen_ai.tool.call.arguments`/`.result`, `gen_ai.provider.name`, `gen_ai.agent.id`/`.name`.
- **OpenInference** ([Arize-ai/openinference spec](https://github.com/Arize-ai/openinference/tree/main/spec)):
  - The required attribute `openinference.span.kind` (LLM, CHAIN, AGENT, TOOL, RETRIEVER, EMBEDDING, RERANKER, GUARDRAIL, …) classifies each span.
  - Common attributes: `input.value`, `output.value`, `session.id`, `tool.name`, `tool.id`, `tool.parameters`, `tool.description`.
- **IETF Agent Audit Trail** ([draft-sharif-agent-audit-trail](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/)):
  - An individual Internet-Draft (rev. -10, Nov 2026) with no IETF standing.
  - It defines JSON records (agent identity, authorizing principal, action classification, outcome, trust level) with hash chaining.
  - We document a field mapping and may export this shape; we don't adopt it as our model.
- **SOC 2** ([AICPA 2017 Trust Services Criteria, revised points of focus 2022](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022)):
  - Relevant criteria:
    - CC6.1 (logical access);
    - CC6.6 (threats from outside the system boundary);
    - CC6.7 (transmission and removal of information);
    - CC6.8 (unauthorized or malicious software);
    - CC7.2 (monitoring for anomalies);
    - CC7.3 (evaluating security events);
    - CC7.4 (incident response);
    - CC8.1 (change management).
  - The exact criterion text is quoted from the AICPA document in `docs/controls.md` before any rule is tagged.
- **OWASP Top 10 for Agentic Applications 2026** ([OWASP GenAI Security Project](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)):
  - The list: ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
  - The ids are confirmed by several sources. The primary page must be checked again before rules are tagged (it may need the domain allowlisted in the dev container).
- **Codex CLI:**
  - **Transcripts:** rollout files at `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl` (default `~/.codex`). Each line is `{timestamp, type, payload}`, with these line types:
    - `session_meta` (always first);
    - `turn_context`;
    - `response_item`: message, `function_call` / `custom_tool_call` and their `*_output` lines (linked by `call_id`), and reasoning;
    - `event_msg`: `token_count`, `user_message`, `agent_message`, …
  - **No parent links:** order within a turn implies causality.
  - **Hooks** in `~/.codex/hooks.json` or `[hooks]` in `config.toml` mirror Claude Code's (PreToolUse/PostToolUse with `tool_use_id`, SessionStart, Stop, …) and must be trusted by the user in `/hooks`.
  - Upstream doesn't document the format (writer: `codex-rs/rollout`).
- **Gemini CLI:**
  - **Transcripts:** `~/.gemini/tmp/<project_hash>/chats/session-*.jsonl` since about v0.39 (April 2026), or legacy `session-*.json`. `GEMINI_CLI_HOME` overrides the location.
  - The first line is `session_metadata`; messages are `user`/`gemini` with an `id`.
  - `$patch`, `$rewindTo` and `$set` lines must be applied in order, and a message is rewritten as its token counts arrive.
  - **Hooks** are in `~/.gemini/settings.json`.
- **Cursor:**
  - **CLI transcripts:** JSONL under `~/.cursor/projects/*/agent-transcripts/`.
  - **IDE history:** SQLite `state.vscdb` (`globalStorage/` and `workspaceStorage/<id>/`), table `cursorDiskKV`, keys `composerData:<id>` and `bubbleId:<composer>:<bubble>`. Message content moved into bubble rows in early 2026.
  - **Hooks:** `~/.cursor/hooks.json` (`beforeShellExecution`, `afterShellExecution`, `beforeMCPExecution`, `afterMCPExecution`, `afterFileEdit`, `beforeSubmitPrompt`, `stop`, …), with `conversation_id` in payloads.
  - It's all reverse-engineered: always read-only, from a snapshot copy.
- **Claude Code OpenTelemetry** ([docs](https://code.claude.com/docs/en/monitoring-usage)):
  - Off by default (`CLAUDE_CODE_ENABLE_TELEMETRY=1`).
  - Events are sent as **logs**: `claude_code.user_prompt`, `tool_result`, `tool_decision`, `api_request`, `api_error`, `mcp_server_connection`. They correlate by `prompt.id` and `event.sequence`.
  - Content is opt-in (`OTEL_LOG_USER_PROMPTS`, `OTEL_LOG_TOOL_DETAILS`, `OTEL_LOG_TOOL_CONTENT`); traces are in beta.
  - Configuration lives in environment variables or the settings.json `env` block. `setup` must detect both and never overwrite either.

## Architecture

```
 local (unchanged by default)                         team server (opt-in, Phase B)
 adapters: claude_code, claude_hook, codex, gemini,   helmlock server (same binary)
   cursor (cli+ide), otlp receiver (127.0.0.1)          axum API + the same React UI
        │ Observations                                  auth (local accounts; Auth trait)
        ▼                                               orgs / projects / roles, access log
 IngestWriter → validate (JSON Schema) → redact →       sync ingest (idempotent, per-device chains)
   enrich (surface, trace/span, context metadata,       Storage trait:
   secret fingerprints, MCP inventory) → rules →          SQLite | Postgres  +  blobs: FS | S3
   search index → ledger                                envelope encryption (per-org data key)
        │                                               alerts (Slack/webhook), exports (OTLP/webhook)
        ├─► local UI/API (127.0.0.1)                    retention jobs
        └─► sync outbox (only after `helmlock login`) ──TLS──►
```

- **One binary.**
  - `helmlock server` is a separate subcommand.
  - Local mode never listens beyond `127.0.0.1` and never needs an account.
  - Local mode doesn't get slower: new enrichment is measured against the v0.1 import benchmark.
- **Storage trait** (`crates/store`), with `EventStore`, `BlobStore`, `LedgerStore` and `SearchIndex` documented in `docs/storage.md` so others can add backends:
  - **SQLite** implements all of them (today's code, moved behind the trait).
  - **Postgres** implements events, ledger and search (`pg_trgm`). Search is its own trait, so a dedicated search backend can be added later without a migration.
  - **Blobs** go to the local file system or S3-compatible storage (AWS S3, R2, MinIO).
- **Sync/async:** local stays synchronous (rusqlite); the server uses async Postgres. The traits allow both without changing local code.

## Data model changes

These come with migration 0004 onwards and `docs/event-schema.md` v2.

- **New fields on every event:**
  - `trace_id`: 32 hex characters. For transcript sources it's `sha256("trace:" + session_id)[..32]`; it's preserved from OTLP sources.
  - `span_id`: 16 hex characters, `sha256("span:" + dedupe_key)[..16]`.
  - `parent_span_id`: the parent event's span, or the turn's prompt.
  - `surface`: `operational` (tool calls, commands, edits), `cognitive` (prompts, assistant text, thinking) or `contextual` (external inputs: web fetches, files read, MCP and tool results, database reads).
  - `context` (JSON): URL and domain for web requests; query type, tables and row counts for SQL, derived from `psql`/`mysql`/`sqlite3` commands where parseable.
  - `schema_version`.
- **Backfill:** existing databases are backfilled on open, like the risk refresh. The ids are deterministic, so the backfill is idempotent.
- **Event validation:** the event model is published as JSON Schema (`schemas/event.v2.json`) and validated on ingest. Invalid observations go to a `quarantine` table with a reason; they are counted, and ingest never crashes.
- **`secret_sightings`** (`fingerprint`, `event_id`, `direction` seen/sent, `channel`, `kind`):
  - fingerprint = HMAC-SHA256(per-install key, secret) truncated to 128 bits;
  - **secret values are never stored**;
  - on the server, fingerprints are re-keyed per organization so they can't be correlated across tenants.
- **`mcp_servers` / `tools`** (`agent`, `server`, `name`, `version`, `description_hash`, `first_seen`, `last_seen`, `changed_at`).
- **Findings** gain `confidence` (heuristic findings only) and `controls`.
- **`chain_links`** (`event_id`, `cause_event_id`, `relation`), where `relation` is one of `parent`, `tool_call`, `preceding_context`, `injection_source`, `secret_source`.
- **Rules TOML** gain `controls = ["SOC2:CC8.1", "ISO27001:A.8.32", "OWASP-ASI:ASI02"]`. The framework catalog lives in `crates/core/rules/controls.toml`, and the citations in `docs/controls.md`.
- **Standards mappings:** `docs/event-schema.md` maps the model to OTel GenAI, OpenInference, the IETF Agent Audit Trail draft and AgentTrace's surfaces, citing the paper.

## Compliance wording

- helmlock provides **evidence**: a finding is "relevant to SOC 2 CC8.1". It never says "compliant" or "violation".
- `docs/controls.md` and the UI carry the disclaimer: *helmlock provides evidence; whether controls are met is determined by an auditor.*

## Threat model (summary)

The full `docs/threat-model.md` is written in milestone B0, before any server code.

- **Assets:**
  - transcripts (code and any secrets in them);
  - secret fingerprints;
  - device and user credentials;
  - ledger integrity;
  - per-org data keys;
  - the access log.
- **Attackers:**
  - a malicious org member;
  - a compromised laptop (forged or deleted records, stolen device credential);
  - a compromised server or operator;
  - other tenants;
  - hostile transcript content (XSS, prompt injection aimed at reviewers or downstream LLM tools);
  - network attackers;
  - the supply chain.
- **Mitigations:**
  - Redaction runs on the client, and secrets sync only as fingerprints.
  - All sync is TLS-only.
  - Device credentials are scoped and revocable per device, stored in the OS keychain (or a file with mode 0600 as a fallback).
  - Every row carries `org_id`, enforced in the query layer **and** by Postgres row-level security, and tested.
  - Each org has its own AES-256-GCM data key, wrapped by the server master key. Deleting an org destroys its key, then its data.
  - Every endpoint has size limits, rate limits and strict validation.
  - Hostile-content rendering rules apply everywhere: UI, exports, alert messages.
  - The server verifies each device's hash chain and flags gaps or breaks.
  - An access log records who viewed or exported what.
  - There is no telemetry.
  - The container image is scanned.

## Milestones

### V0: close the v0.1 gaps

1. Measure the first import on a real history in release mode, then optimize. Target: under 60 s typical, and under 1 s for incremental runs.
2. CI green on all three OSes, confirmed.
3. A demo screenshot check in a real browser.

### Phase A → v0.2 (local only; releasable on its own)

| # | Milestone | Done when |
|---|---|---|
| A1 | Event model v2: trace/span/surface/context, JSON Schema, validation and quarantine, backfill, standards mappings | Every event has the new fields and validates; invalid fixtures are quarantined; v0.1 tests pass |
| A2 | Control tags: catalog, every rule tagged and verified against the official sources, OWASP mapping reviewed, `docs/controls.md` with disclaimer; UI filters, grouping and tags on risk cards | Filtering by SOC 2 CC8.1 works; every rule has controls with cited sources |
| A3 | **Security overview** as the home screen (risky actions, secret reads and exposures, new domains and MCP servers, prompt-injection findings, ledger status; sessions and replay one click away); README positioning and "How is this different?" | A five-second clarity check with the maintainers; e2e test |
| A4 | **Causal chain view:** links from parents, tool call to result, earlier contextual inputs in the same turn, and injection and secret sources; `GET /api/v1/events/{id}/chain`; reachable from any event | Synthetic fixture: web fetch → injected text → risky command shows the full chain |
| A5 | **Prompt-injection detection** in contextual inputs: instruction-like text, zero-width and bidi characters, encoded payloads, role markers, "ignore previous instructions" patterns; low/medium/high confidence, labeled heuristic; linked into the chain | Malicious fixtures flagged at the expected confidence; false-positive rate measured on benign fixtures and documented |
| A6 | **Secret exposure tracking:** fingerprints of secrets seen in inputs and in outbound commands, web requests, file writes and MCP calls; "secret seen → secret sent" is high severity | Synthetic "read `.env` → secret sent in curl" flagged high; tests prove no secret value is in the DB, index, UI, exports or sync payloads |
| A7 | **MCP and tool inventory:** servers and tools per agent; new servers, version changes and tool-description changes flagged | Fixtures with a new server and a changed description are flagged |
| A8 | **Adapters:** Codex CLI, Gemini CLI, Cursor (CLI and IDE), each with `setup` for its hooks; the same rigor as Claude Code (tolerant parsing, fixtures, snapshots, fuzz targets, never crash) | Each agent's sessions import and replay as well as Claude Code's |
| A9 | **OTLP receiver** on 127.0.0.1 (HTTP, protobuf and JSON): Claude Code's OTel events, OTel GenAI spans, OpenInference spans; `setup` detects existing OTEL settings and never overwrites them | A synthetic SDK agent's spans appear in the same UI |
| A10 | v0.2 hardening, docs, release prep | All checks pass on all three OSes |

### Phase B → v1.0 (team server)

| # | Milestone | Done when |
|---|---|---|
| B0 | `docs/threat-model.md` and the license decision: **done 2026-12-04** (DECISIONS #104) | Approved |
| B1 | Storage traits; SQLite unchanged; Postgres; S3-compatible blobs; `docs/storage.md`. **Done** (B1a #105, B1b #107, B1c #108) | The same suite passes on SQLite and Postgres |
| B2 | `helmlock server`: local accounts, orgs, projects, roles (owner/admin/member), `Auth` trait (SSO-ready, not built), envelope encryption, row-level security, access log, retention. **B2a done** (accounts, orgs, roles, projects, RLS visibility, access log: #109); **B2b done** (encryption at rest: #112); **B2c done** (retention: #113) | Tenant-isolation tests pass; org deletion destroys its key |
| B3 | `helmlock login [--server URL]` / `logout`: browser device-authorization flow (RFC 8628), per-device credential. **Done** (#114, #115) | Login, revoke and logout tested end to end |
| B4 | Sync: **done** (#116, #117: redacted upload, cursor, idempotent, owned, per-device chain checks). A client outbox with redaction before upload (fingerprints, never values); at-least-once delivery with idempotent ingest (dedupe keys); backoff; bounded local disk; per-device chain-continuity checks | Offline then online loses nothing; gaps and breaks are flagged |
| B5 | Team UI: team security overview, org-wide search, filters by developer/project/agent/surface/control, team risk feed, causal chain. **Done** (#119, #121: sign-in, org switcher, computers, access log, all pages scoped, developer and project filters) | e2e against the compose stack |
| B6 | Alerts (Slack, generic webhook; secret exposure and high-confidence injection) and exports (OTLP and webhooks, with trace/span ids and control tags). **Done** (#120) | Alert reaches a test Slack webhook; export reaches a test OTLP collector |
| B7 | Docker image (non-root, minimal), `docker-compose.yml` (server, Postgres, MinIO), image scanning in CI. **Done** (#118; compose.yaml with Postgres; MinIO left out) | `docker compose up` works; two clients sync within seconds |
| B8 | V1 definition-of-done verification | Every item below passes. **Done** (#123, `docs/v1-dod.md`) |

## Dependencies

Each is justified when it's added (CLAUDE.md rule 2) and recorded in DECISIONS.

- **Phase A:**
  - a JSON Schema validator (or a small hand-written validator generated from the schema);
  - `prost` + `opentelemetry-proto` for OTLP protobuf;
  - `hmac` (RustCrypto, same family as the current hashing).
- **Phase B:**
  - a Postgres driver;
  - an S3 client;
  - `argon2`, `aes-gcm`, `rustls`;
  - an OS keychain crate.

## Test strategy

- **Every milestone:** fmt, clippy, all Rust and web tests, the public-safety scan. **All v0.1 tests stay green on all three OSes.**
- **Synthetic fixtures per feature:**
  - malicious and benign injection sets (with the false-positive rate documented);
  - a secret-flow scenario;
  - MCP changes;
  - per-agent transcripts, including Gemini patch/rewind sequences and a Cursor `state.vscdb` built inside the test.
  - Never real transcripts.
- **Property tests:** id determinism, idempotent backfill, idempotent sync.
- **Fuzz targets:** each new parser (Codex, Gemini, Cursor, OTLP).
- **No-secret-leak tests:** scan the database file, search index, API responses, exports and sync payloads for fixture secret values.
- **Server tests:**
  - Postgres via CI service containers;
  - a tenant-isolation suite (query layer and row-level security);
  - auth and rate limits;
  - a compose-based e2e with two clients (offline/online, tampering on client and server).
- **Supply chain:** the existing checks, plus container image scanning.

## Not building (future enterprise features)

SSO/SAML, SCIM, auditor-ready compliance report packs, the external witness service, fleet-wide policy enforcement, billing, a hosted cloud.

**Future idea (not planned):** a launcher mode (`helmlock <agent> [-- args]`) that starts the agent inside helmlock for per-run capture, optional sandboxing and network visibility, without proxying model traffic. Its name and command shape will be revisited.

## Open decisions (needed before Phase B)

1. **Server license:** Apache-2.0 vs AGPL-3.0. See [license-decision.md](license-decision.md).
2. **Raw records never sync** (recommended): the server receives redacted events and secret fingerprints only. Trade-off: there's no "view raw record" on the server, but the server can never leak a secret.
3. **Visibility inside an org:** recommended default is that members see their own sessions and their projects' sessions; admins and owners see the whole org; every view is logged.
4. **Server master key:** an environment variable or key file (recommended default), with KMS integration later.
5. **Server storage:** Postgres for teams, plus SQLite for small single-node servers? Recommended: support and test both.

## Definition of done for V1

- The default home screen is the security overview, and a new user understands within five seconds that helmlock is a security tool.
- Clicking a risky event shows its causal chain back to the input that triggered it, tested with a synthetic prompt-injection fixture.
- **Prompt injection:** detection flags the synthetic fixtures with the expected confidence and links them into the causal chain. The false-positive rate is measured on benign fixtures and documented.
- **Secret exposure:** tracking flags a synthetic "secret read → secret sent in curl" as high severity, and no secret values appear in the database, index, UI, exports or synced data.
- **MCP inventory:** flags a new server and a changed tool description in fixtures.
- **Controls:** every risk rule has verified control tags, filtering by SOC 2 control works, and the docs carry the evidence-not-compliance disclaimer.
- **Agents:** Codex, Cursor and Gemini CLI sessions import and replay as well as Claude Code's.
- **SDK agents:** an SDK-based agent sending OTel traces shows up in the same UI.
- **Event model:** every event has `trace_id`, `span_id` and `surface`, and validates against the published JSON Schema.
- **Team server:** `docker compose up` starts it with Postgres and MinIO. Two laptops run `helmlock login`, record sessions, and both appear on the server within seconds. Going offline and coming back loses nothing.
- **Tamper checks:** modifying or deleting a record on the client or the server is detected and shown.
- **Tenant isolation:** the isolation tests pass.
- **Alerts and exports:** an alert fires to a Slack webhook on a risky action, and exporting to an OTLP destination works.
- **Local experience:** unchanged, and all v0.1 tests still pass on all three OSes.
