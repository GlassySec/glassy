# V1 definition of done: verification (milestone B8)

Each item from `docs/plan-v1.md` ("Definition of done for V1"), with the evidence that checks it. All tests run in CI on every push, the Postgres ones against a real Postgres 17, and the team flow against the real Docker image.

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | The home screen is the security overview, understood as a security tool within five seconds | **Done; the five-second check needs a person** | Overview is `/` (`web/src/App.tsx`); e2e `web/e2e/app.e2e.ts`; overview tests in `web/src/pages/views.test.tsx`. The five-second check is a human judgment: see "Still open" below. |
| 2 | Clicking a risky event shows its causal chain back to the triggering input (synthetic injection fixture) | Done | `crates/store/tests/chain.rs`; `ChainPage` UI tests |
| 3 | Prompt injection flagged at the expected confidence, linked into the chain; false-positive rate measured and documented | Done | `crates/core/tests/injection_corpus.rs` (malicious and benign corpus); rate in `docs/detection.md`; chain links in `chain.rs` |
| 4 | "Secret read → sent in curl" is high severity; no secret value in the database, index, UI, exports or synced data | Done (see note) | `crates/store/tests/secrets.rs` (database columns, full-text index, API JSON); export redaction tests in `crates/server/tests/api.rs`; `pg_parity.rs::sync_uploads_redacted_data_idempotently_and_owned` (synced batches and server blobs); `crates/server/tests/alerts.rs` (alert payloads) | **Note:** on the laptop, raw records and full outputs are kept as recorded, by design (README "Privacy and security"); the claim holds for everything indexed, shown, exported or synced.
| 5 | MCP inventory flags a new server and a changed tool description | Done | `crates/store/tests/inventory.rs` |
| 6 | Every rule has verified control tags; SOC 2 filtering works; evidence-not-compliance disclaimer | Done | `crates/core` controls tests; `risk_feed` control filter in parity and API tests; `docs/controls.md` |
| 7 | Codex, Cursor and Gemini CLI import and replay as well as Claude Code | Done | `crates/store/tests/agents.rs`; adapter tests and fuzz targets in `crates/ingest` |
| 8 | An SDK agent's OTel traces show up in the same UI | Done | `crates/server/tests/otlp.rs` (GenAI and OpenInference spans) |
| 9 | Every event has `trace_id`, `span_id`, `surface` and validates against the JSON Schema | Done | `crates/store/tests/import.rs` (`every_event_gets_trace_span_and_surface`, schema validation and quarantine) |
| 10 | `docker compose up` starts the server; two laptops `helmlock login`, record, and appear within seconds; offline then online loses nothing | **Done, with one deviation** | `scripts/compose-e2e.sh` in CI: two laptops log in with the image's binary, sync in under a second, and each user sees the right sessions. Offline: `crates/cli/tests/login.rs` syncs against an unreachable server (fails, loses nothing), then syncs everything when back. **Deviation:** the stack has no MinIO, because synced content is stored encrypted in Postgres (DECISIONS #118); S3-compatible storage is implemented and tested (`crates/store/tests/s3_blobs.rs`) but not wired into `server run`. |
| 11 | Modifying or deleting a record on the client or the server is detected and shown | Done | Client: `crates/store/tests/ledger.rs` and `helmlock verify`. Server: `pg_parity.rs::device_chains_are_verified_per_device` (gap, rewrite, forged hash, later database edit) and the parity tamper checks. Shown on the overview and in `/api/v1/verify`. |
| 12 | Tenant isolation tests pass | Done | `pg_parity.rs::postgres_enforces_who_sees_what` (fails if the role switch is removed), second-org checks, `crates/server/tests/team.rs`, and sync ownership refusals |
| 13 | An alert reaches a Slack webhook on a risky action; export to an OTLP destination works | Done (against mock receivers) | `crates/server/tests/alerts.rs`: Slack text (escaped), signed webhook, and OTLP logs with trace ids, exactly once |
| 14 | Local experience unchanged; all v0.1 tests pass on all three OSes | Done | CI `rust` matrix (Linux, macOS, Windows) and end-to-end UI tests; the local API's JSON is unchanged (new fields are omitted when empty) |

## Still open

- **The five-second check (item 1)** needs a person who hasn't seen helmlock. It's the maintainer's call.
- **Real-service smoke tests:**
  - The alert and export tests use mock receivers that check exact payloads. One manual run against a real Slack workspace and a real OpenTelemetry collector would confirm their formats end to end.
  - The same goes for S3: AWS S3, R2 or MinIO, since the SigV4 signing is verified against AWS's published examples.
- **Deferred by decision, documented:**
  - MinIO in compose (#118);
  - signed-checkpoint verification on the server (#117);
  - S3 object deletion by retention (#113);
  - connection pooling and a shared sign-in throttle for multi-process servers (#109).
