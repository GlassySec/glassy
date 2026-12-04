# Storage interfaces

glassbox's API and UI don't depend on a particular database. They read through two traits in `crates/store/src/backend.rs`, and anything that implements them can serve the same UI:

| Trait | Role |
|---|---|
| `ReadStore` | Every read the API makes: sessions, events, search, findings, controls, files, the overview, causal chains, the tool inventory, the change token for live updates, ledger verification, blobs. |
| `Backend` | `Send + Sync`, shared by all request handlers. `reader()` returns a `Box<dyn ReadStore>` per request (readers needn't be thread-safe), and `kind()` names it for logs. |
| `glassbox_ingest::ObservationSink` | The write side: `cursor`, `accept`, `commit`. Adapters push `Observation`s; `IngestWriter` is the SQLite implementation. |

The server is built with `AppState::with_backend(Arc<dyn Backend>, …)`; `AppState::new(db_path, …)` is the local SQLite shortcut.

## Implementations

| Backend | Status | Use |
|---|---|---|
| **SQLite** (`SqliteBackend`, `Store`) | Done; the only one so far | Local installs (`glassbox up`), and small single-node team servers. |
| **Postgres** | Planned (V1 B1b) | Team servers. Tested in CI against a Postgres service. |
| **S3-compatible blobs** (AWS S3, R2, MinIO) | Planned (V1 B1c) | Team servers' blob store. |

## Contract for a new backend

1. **Same results:** return the same structs (`crates/store/src/read.rs`) with the same meaning. Previews are already redacted on ingest, and a backend must never return unredacted content except through `read_blob` / `raw_record_blobs`.
2. **Scoping is the backend's job:** callers pass no organization or user. A reader returns only what its holder may see, and must return `None` / empty, not an error, for anything outside that scope. The API then answers 404, revealing nothing. `crates/server/tests/api.rs` (`the_api_serves_any_backend_and_its_scoping`) shows the pattern with a test backend.
3. **Raw records:** `raw_record_blobs` may return nothing. The team server never stores raw records (DECISIONS #104).
4. **Search:** `search(&Query, …)` gets a parsed query (`search::parse`). A backend may use any index that gives substring matching over the redacted previews (SQLite: FTS5 trigram; Postgres: `pg_trgm`). A dedicated search service can be added later without changing callers.
5. **Verification:** `verify()` checks the backend's tamper-evident record. The team server verifies each device's chain (see `docs/threat-model.md`).
6. **Tests:** run the store and API test suites against the new backend; CI must cover it.
