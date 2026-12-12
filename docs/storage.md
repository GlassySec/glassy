# Storage interfaces

helmlock's API and UI don't depend on a particular database. They read through two traits in `crates/store/src/backend.rs`, and anything that implements them can serve the same UI:

| Trait | Role |
|---|---|
| `ReadStore` | Every read the API makes: sessions, events, search, findings, controls, files, the overview, causal chains, the tool inventory, the change token for live updates, ledger verification, blobs. |
| `Backend` | `Send + Sync`, shared by all request handlers. `reader()` returns a `Box<dyn ReadStore>` per request (readers needn't be thread-safe), and `kind()` names it for logs. |
| `helmlock_ingest::ObservationSink` | The write side: `cursor`, `accept`, `commit`. Adapters push `Observation`s; `IngestWriter` is the SQLite implementation. |

The server is built with `AppState::with_backend(Arc<dyn Backend>, …)`; `AppState::new(db_path, …)` is the local SQLite shortcut.

## Implementations

| Backend | Status | Use |
|---|---|---|
| **SQLite** (`SqliteBackend`, `Store`) | Done | Local installs (`helmlock up`), and small single-node team servers. |
| **Postgres** (`pg::PostgresBackend`) | Done (B1b): reads, search, verification, blobs; one schema per organization | Team servers. Parity-tested against SQLite in CI and locally (`crates/store/tests/pg_parity.rs`). |
| **Team visibility** (team mode) | Done (B2a): per-org role plus row-level security; see `docs/team-server.md` | Members see their own and their projects' sessions. |
| **S3-compatible blobs** (`blobs::S3Blobs`: AWS S3, R2, MinIO) | Done (B1c): a `BlobStore` the Postgres backend falls back to | Team servers' blob store, keeping the database small. Tested against a signature-checking mock S3 server. |

## Contract for a new backend

1. **Same results:** return the same structs (`crates/store/src/read.rs`) with the same meaning. Previews are already redacted on ingest, and a backend must never return unredacted content except through `read_blob` / `raw_record_blobs`.
2. **Scoping is the backend's job:** callers pass no organization or user. A reader returns only what its holder may see, and must return `None` / empty, not an error, for anything outside that scope. The API then answers 404, revealing nothing. `crates/server/tests/api.rs` (`the_api_serves_any_backend_and_its_scoping`) shows the pattern with a test backend.
3. **Raw records:** `raw_record_blobs` may return nothing. The team server never stores raw records (DECISIONS #104).
4. **Search:** `search(&Query, …)` gets a parsed query (`search::parse`). A backend may use any index that gives substring matching over the redacted previews (SQLite: FTS5 trigram; Postgres: `pg_trgm`). A dedicated search service can be added later without changing callers.
5. **Verification:** `verify()` checks the backend's tamper-evident record. The team server verifies each device's chain (see `docs/threat-model.md`).
6. **Tests:** run the store and API test suites against the new backend; CI must cover it.

## How the Postgres backend works

- **One query layer.** All reads (`read.rs`, search, ledger verification, blobs) run through a small `Db` interface (`crates/store/src/db.rs`). The SQL is written once, in SQLite's dialect; `pg::translate` converts the few differences: `?N` placeholders, `json_each` → `jsonb_array_elements_text`, `instr` → `strpos`, `LIKE` → `ILIKE` (SQLite's `LIKE` ignores ASCII case). Rows are decoded by the same code for both databases, so results are identical by construction, and the parity test checks the SQL.
- **One schema per organization** (`org_<id>`, from `crates/store/migrations-pg/0001_org.sql`). A reader's connection `search_path` points at its org's schema, so queries never name an org and can't reach another org by accident. B2 adds a database role per org, so Postgres privileges enforce this too.
- **Matching behavior:** text columns use the `"C"` collation, so sorting matches SQLite. Search uses a `search_body` column (the same redacted text SQLite indexes) with a `pg_trgm` GIN index; snippets are built in Rust, so their exact wording can differ from SQLite's FTS5 snippets.
- **Testing:** `cargo test -p helmlock-store --test pg_parity` starts a throwaway Postgres in a temp directory (the dev container has the binaries), or uses `HELMLOCK_TEST_PG_URL`. CI runs it against a Postgres 17 service with `HELMLOCK_REQUIRE_PG=1`, so it can't silently skip.

## Blob storage (S3-compatible)

`BlobStore` (`crates/store/src/blobs.rs`) has `get` and `put`; `S3Blobs` implements it for AWS S3, Cloudflare R2 and MinIO.

- **Layout:** `<prefix>blobs/<first two hex chars>/<sha256>`, one zstd frame per object, path-style URLs, AWS Signature V4.
- **Integrity:** blobs are addressed by the SHA-256 of their content. Every read is re-hashed and a mismatch is an error, so a swapped object is never served. Writes are idempotent.
- **Postgres:** `PostgresBackend::with_blobs(store)` serves blobs missing from the database from the store; `blobs::copy_db_blobs` moves a database's blobs into one.
- **Transport:** HTTPS (rustls). Plain HTTP is accepted only on loopback, or with `allow_insecure_http` for a private network such as a Docker compose MinIO.
- **Not yet:** server configuration (B2) and per-org envelope encryption of objects (B2).
