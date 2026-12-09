//! Storage interfaces (V1 milestone B1): what the server and UI need from
//! storage, independent of the database behind it.
//!
//! - [`ReadStore`]: every read the API and UI make (sessions, events, search,
//!   findings, controls, files, overview, causal chains, inventory, ledger
//!   verification, blobs).
//! - The write side is `glassbox_ingest::ObservationSink`, which the
//!   ingest writer implements.
//! - [`Backend`]: hands out a reader per request (readers needn't be shared
//!   across threads).
//!
//! SQLite implements both today ([`SqliteBackend`], [`Store`]); the team
//! server adds Postgres. Return types are the same plain structs for every
//! backend, so the API and UI don't change. See `docs/storage.md`.

use std::path::{Path, PathBuf};

use glassbox_core::Severity;

use crate::read::{
    Chain, ControlSummary, EventPage, FileSummary, FileTouch, Inventory, Overview, RiskItem,
    RuleSummary, SessionSummary,
};
use crate::{Error, Store, ledger, read, search};

/// Read access to recorded data. Implementations must apply any access
/// restrictions themselves (e.g. organization scoping on the team server):
/// callers pass no scope and get only what the reader may see.
pub trait ReadStore {
    fn list_sessions(&self, limit: i64, offset: i64) -> Result<Vec<SessionSummary>, Error>;
    fn get_session(&self, id: &str) -> Result<Option<SessionSummary>, Error>;
    fn session_events(
        &self,
        session_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Option<EventPage>, Error>;
    fn search(&self, q: &search::Query, limit: i64, offset: i64) -> Result<search::Results, Error>;
    fn risk_summary(&self) -> Result<Vec<RuleSummary>, Error>;
    fn control_summary(&self) -> Result<Vec<ControlSummary>, Error>;
    fn risk_feed(
        &self,
        rule: Option<&str>,
        min_severity: Option<Severity>,
        control: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RiskItem>, Error>;
    fn files(
        &self,
        filter: Option<&str>,
        recent: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<FileSummary>, Error>;
    fn file_touches(&self, path: &str, limit: i64) -> Result<Vec<FileTouch>, Error>;
    fn overview(&self, since: i64) -> Result<Overview, Error>;
    fn event_chain(&self, event_id: &str) -> Result<Option<Chain>, Error>;
    fn inventory(&self) -> Result<Inventory, Error>;
    /// Changes whenever anything visible changes (for live updates).
    fn change_token(&self) -> Result<String, Error>;
    /// Verify the tamper-evident record.
    fn verify(&self) -> Result<ledger::VerifyReport, Error>;
    /// A stored blob (full outputs, raw records where kept).
    fn read_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, Error>;
    /// `(event id, raw record blob)` pairs of a session, for raw exports.
    /// Only the local store keeps raw records; the team server returns none
    /// (raw records never sync).
    fn raw_record_blobs(&self, session_id: &str) -> Result<Vec<(String, String)>, Error>;
    /// glassbox's decisions about a session's actions, and its integrity
    /// events. The team server keeps synced receipts in `team_receipts` and
    /// doesn't serve them here yet: none, as before.
    fn session_decisions(
        &self,
        _session_id: &str,
    ) -> Result<crate::decisions::SessionDecisions, Error> {
        Ok(crate::decisions::SessionDecisions::default())
    }
    /// The most recent integrity events (none on the team server yet).
    fn recent_integrity(&self, _limit: i64) -> Result<Vec<crate::decisions::IntegrityItem>, Error> {
        Ok(Vec::new())
    }
}

/// Opens readers. Shared by all request handlers.
pub trait Backend: Send + Sync {
    /// A short name for logs and `doctor` (e.g. `sqlite`).
    fn kind(&self) -> &'static str;
    fn reader(&self) -> Result<Box<dyn ReadStore>, Error>;
}

/// The local SQLite database (one file in the data directory).
#[derive(Debug, Clone)]
pub struct SqliteBackend {
    path: PathBuf,
}

impl SqliteBackend {
    pub fn new(db_path: &Path) -> Self {
        Self {
            path: db_path.to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Backend for SqliteBackend {
    fn kind(&self) -> &'static str {
        "sqlite"
    }
    fn reader(&self) -> Result<Box<dyn ReadStore>, Error> {
        Ok(Box::new(Store::open_read_only(&self.path)?))
    }
}

impl ReadStore for Store {
    fn session_decisions(
        &self,
        session_id: &str,
    ) -> Result<crate::decisions::SessionDecisions, Error> {
        crate::decisions::session_decisions(self.conn(), session_id)
    }
    fn recent_integrity(&self, limit: i64) -> Result<Vec<crate::decisions::IntegrityItem>, Error> {
        crate::decisions::recent_integrity(self.conn(), limit)
    }
    fn list_sessions(&self, limit: i64, offset: i64) -> Result<Vec<SessionSummary>, Error> {
        read::list_sessions(self.conn(), limit, offset)
    }
    fn get_session(&self, id: &str) -> Result<Option<SessionSummary>, Error> {
        read::get_session(self.conn(), id)
    }
    fn session_events(
        &self,
        session_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Option<EventPage>, Error> {
        read::session_events(self.conn(), session_id, limit, offset)
    }
    fn search(&self, q: &search::Query, limit: i64, offset: i64) -> Result<search::Results, Error> {
        search::run(self.conn(), q, limit, offset)
    }
    fn risk_summary(&self) -> Result<Vec<RuleSummary>, Error> {
        read::risk_summary(self.conn())
    }
    fn control_summary(&self) -> Result<Vec<ControlSummary>, Error> {
        read::control_summary(self.conn())
    }
    fn risk_feed(
        &self,
        rule: Option<&str>,
        min_severity: Option<Severity>,
        control: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RiskItem>, Error> {
        read::risk_feed(self.conn(), rule, min_severity, control, limit, offset)
    }
    fn files(
        &self,
        filter: Option<&str>,
        recent: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<FileSummary>, Error> {
        read::files(self.conn(), filter, recent, limit, offset)
    }
    fn file_touches(&self, path: &str, limit: i64) -> Result<Vec<FileTouch>, Error> {
        read::file_touches(self.conn(), path, limit)
    }
    fn overview(&self, since: i64) -> Result<Overview, Error> {
        read::overview(self.conn(), since)
    }
    fn event_chain(&self, event_id: &str) -> Result<Option<Chain>, Error> {
        read::event_chain(self.conn(), event_id)
    }
    fn inventory(&self) -> Result<Inventory, Error> {
        read::inventory(self.conn())
    }
    fn change_token(&self) -> Result<String, Error> {
        read::change_token(self.conn())
    }
    fn verify(&self) -> Result<ledger::VerifyReport, Error> {
        Store::verify(self)
    }
    fn read_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, Error> {
        Store::read_blob(self, hash)
    }
    fn raw_record_blobs(&self, session_id: &str) -> Result<Vec<(String, String)>, Error> {
        read::raw_record_blobs(self.conn(), session_id)
    }
}
