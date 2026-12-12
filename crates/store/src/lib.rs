//! Storage for helmlock: SQLite (WAL) with FTS5, a content-addressed blob
//! store, and the append-only hash-chained ledger.
#![forbid(unsafe_code)]

pub mod backend;
pub mod blobs;
pub mod canary;
mod context;
pub mod crypto;
pub mod db;
pub mod decisions;
mod enrich;
pub mod evidence;
pub mod facts;
pub mod gaps;
pub mod ingest;
mod inventory;
pub mod ledger;
pub mod managed;
pub mod migrate;
pub mod org;
pub mod paths;
pub mod pg;
pub mod read;
pub mod risk;
pub mod search;
mod secrets;
pub mod siem;
pub mod simulate;
pub mod sync;
pub mod team;

use std::path::Path;

use rusqlite::Connection;

pub use backend::{Backend, ReadStore, SqliteBackend};
pub use ingest::IngestWriter;
pub use paths::DataDir;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database: {0}")]
    Db(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "database schema version {found} is newer than this build supports ({supported}); upgrade helmlock"
    )]
    SchemaTooNew { found: i64, supported: i64 },
    #[error(
        "database schema version {found} is older than this build ({supported}); run `helmlock import` to upgrade it"
    )]
    SchemaTooOld { found: i64, supported: i64 },
    #[error("the checkpoint signing key file is unreadable or corrupt")]
    BadSigningKey,
    #[error(
        "the checkpoint signing key doesn't match the public key recorded in this database; restore the original key file"
    )]
    SigningKeyMismatch,
    #[error("risk rules: {0} (fix or remove rules.toml in the data directory)")]
    Rules(String),
    #[error("blob storage: {0}")]
    Blob(String),
    #[error("ledger: {0}")]
    Ledger(String),
    #[error("could not determine a data directory for this platform; set HELMLOCK_DATA_DIR")]
    NoDataDir,
}

/// An open, migrated database.
pub struct Store {
    conn: Connection,
    /// Chain id and signing key; `None` for read-only stores.
    identity: Option<ledger::Identity>,
    /// Risk rules; `None` for read-only stores.
    rules: Option<helmlock_core::risk::RuleSet>,
    /// Secret fingerprint key; `None` for read-only stores.
    secret_key: Option<Vec<u8>>,
}

impl Store {
    /// Open (creating if needed) and migrate the database at `path`.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let existed = path.exists();
        let conn = Connection::open(path)?;
        if !existed {
            paths::restrict_file(path)?;
        }
        let key = path.with_file_name(paths::SIGNING_KEY_FILE);
        Self::init(conn, Some(&key))
    }

    /// Open the database in the resolved data directory, creating and
    /// restricting the directory first.
    pub fn open_data_dir(dir: &DataDir) -> Result<Self, Error> {
        dir.ensure()?;
        Self::open(&dir.db_path())
    }

    /// Open an existing database read-only (API readers). It is never
    /// migrated; a database at a different schema version is refused.
    pub fn open_read_only(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let found = migrate::current_version(&conn)?;
        let supported = migrate::latest_version();
        if found > supported {
            return Err(Error::SchemaTooNew { found, supported });
        }
        if found < supported {
            return Err(Error::SchemaTooOld { found, supported });
        }
        Ok(Self {
            conn,
            identity: None,
            rules: None,
            secret_key: None,
        })
    }

    /// In-memory database for tests.
    pub fn open_in_memory() -> Result<Self, Error> {
        Self::init(Connection::open_in_memory()?, None)
    }

    fn init(mut conn: Connection, key_path: Option<&Path>) -> Result<Self, Error> {
        // WAL: readers (the UI) never block the ingest writer.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        // A 64 MiB page cache (default: 2 MiB) keeps index pages in memory
        // while large imports grow them; ~15-20% faster first imports.
        conn.pragma_update(None, "cache_size", -65_536)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate::migrate(&mut conn)?;
        let identity = Some(ledger::load_identity(&conn, key_path)?);
        let user_rules = match key_path.map(|k| k.with_file_name(paths::RULES_FILE)) {
            Some(p) if p.exists() => Some(std::fs::read_to_string(&p)?),
            _ => None,
        };
        // Canary rules (C9) come from the protected registry, never the file.
        let user_rules = match key_path.and_then(Path::parent) {
            Some(root) => canary::with_canaries(root, user_rules),
            None => user_rules,
        };
        // The organization's policy (C8a), when it verifies.
        let org = key_path
            .and_then(Path::parent)
            .and_then(|root| org::load(root).ok().flatten());
        let rules = helmlock_core::risk::RuleSet::load_layers(
            org.as_ref().map(|o| o.policy.as_str()),
            user_rules.as_deref(),
        )
        .map_err(|e| Error::Rules(e.to_string()))?;
        enrich::backfill(&conn)?;
        let secret_key = secrets::load_or_create_key(&conn, true)?;
        risk::refresh(&conn, &rules)?;
        Ok(Self {
            conn,
            identity,
            rules: Some(rules),
            secret_key,
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn schema_version(&self) -> Result<i64, Error> {
        migrate::current_version(&self.conn)
    }

    /// The decompressed bytes of a blob, if present.
    pub fn read_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, Error> {
        ingest::read_blob(&self.conn, hash)
    }

    /// The saved ingest cursor for a source file.
    pub fn cursor(&self, path: &str) -> Result<Option<helmlock_ingest::FileCursor>, Error> {
        ingest::get_cursor(&self.conn, path)
    }

    /// Run a parsed search query (newest first).
    pub fn search(
        &self,
        q: &search::Query,
        limit: i64,
        offset: i64,
    ) -> Result<search::Results, Error> {
        search::run(&self.conn, q, limit, offset)
    }

    /// Verify the ledger, its blobs and its checkpoints.
    pub fn verify(&self) -> Result<ledger::VerifyReport, Error> {
        ledger::verify(&self.conn)
    }

    pub(crate) fn identity(&self) -> Option<&ledger::Identity> {
        self.identity.as_ref()
    }

    pub(crate) fn rules(&self) -> Option<&helmlock_core::risk::RuleSet> {
        self.rules.as_ref()
    }

    pub(crate) fn secret_key(&self) -> Option<&[u8]> {
        self.secret_key.as_deref()
    }

    pub fn session_count(&self) -> Result<i64, Error> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?)
    }

    pub fn event_count(&self) -> Result<i64, Error> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))?)
    }

    /// A signed evidence bundle for a session or time range (Phase C, C9).
    /// Signs a checkpoint at the head first, so the bundle's last records
    /// are covered.
    pub fn evidence(
        &mut self,
        scope: &evidence::Scope,
        now: i64,
    ) -> Result<serde_json::Value, Error> {
        let Some(id) = &self.identity else {
            return Err(Error::Ledger("this store is read-only".into()));
        };
        ledger::maybe_checkpoint(&self.conn, id, now, true)?;
        evidence::build(&self.conn, &id.key, scope, now)
    }

    /// Flag tool calls that ran without a pre-execution decision while
    /// helmlock's hooks were installed (Phase C, C4b; see `gaps`). Run after
    /// each import pass. Returns the number of new findings.
    pub fn check_enforcement_gaps(&mut self, now: i64) -> Result<u64, Error> {
        let tx = self.conn.transaction()?;
        let n = gaps::check(&tx, now, gaps::GRACE_MS)?;
        tx.commit()?;
        Ok(n)
    }

    /// Events that failed schema validation at ingest (event model v2).
    pub fn quarantine_count(&self) -> Result<i64, Error> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM quarantine", [], |r| r.get(0))?)
    }
}

/// Wall-clock milliseconds since the Unix epoch (bookkeeping columns only).
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_in_memory_at_latest_schema() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        assert_eq!(s.schema_version()?, migrate::latest_version());
        Ok(())
    }

    #[test]
    fn opens_on_disk_in_wal_mode() -> Result<(), Error> {
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("data"));
        let s = Store::open_data_dir(&dd)?;
        let mode: String = s
            .conn()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        assert_eq!(mode.to_lowercase(), "wal");
        assert!(dd.db_path().exists());
        Ok(())
    }

    #[test]
    fn fts5_trigram_substring_search_works() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        s.conn().execute(
            "INSERT INTO events_fts (event_id, session_id, body) VALUES (?1, ?2, ?3)",
            ["e1", "s1", "cat ~/.ssh/id_rsa && cp .env.local /tmp"],
        )?;
        for needle in ["id_rsa", ".env", "ssh/id"] {
            let n: i64 = s.conn().query_row(
                "SELECT count(*) FROM events_fts WHERE events_fts MATCH ?1",
                [format!("\"{needle}\"")],
                |r| r.get(0),
            )?;
            assert_eq!(n, 1, "needle {needle}");
        }
        Ok(())
    }

    #[test]
    fn ledger_rejects_update_and_delete() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        s.conn().execute(
            "INSERT INTO ledger (seq, ts, source, record, prev_hash, hash) VALUES (1, 0, 'transcript', '{}', '00', 'aa')",
            [],
        )?;
        assert!(
            s.conn()
                .execute("UPDATE ledger SET record = '{\"x\":1}'", [])
                .is_err()
        );
        assert!(s.conn().execute("DELETE FROM ledger", []).is_err());
        Ok(())
    }

    #[test]
    fn deleting_a_session_cascades() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        s.conn().execute_batch(
            "INSERT INTO sessions (id, agent, updated_at) VALUES ('s1', 'claude-code', 0);
             INSERT INTO events (id, dedupe_key, session_id, seq, ts, kind, sources)
               VALUES ('e1', 'k1', 's1', 1, 0, 'user_prompt', '[\"transcript\"]');
             INSERT INTO risk_tags (event_id, rule_id, severity, title, explanation)
               VALUES ('e1', 'r', 4, 't', 'x');
             DELETE FROM sessions WHERE id = 's1';",
        )?;
        let n: i64 = s.conn().query_row(
            "SELECT (SELECT count(*) FROM events) + (SELECT count(*) FROM risk_tags)",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(n, 0);
        Ok(())
    }
}
