//! Postgres backend for the team server (V1 B1b).
//!
//! - One schema per organization (`org_<id>`), created from
//!   `migrations-pg/0001_org.sql`. A connection's `search_path` points at
//!   one org's schema, so the shared queries never name an org. (B2 adds a
//!   database role per org so this is enforced by Postgres privileges, not
//!   just by the search path.)
//! - [`PgDb`] implements [`Db`]: it translates the shared SQLite-dialect SQL
//!   ([`translate`]) and converts values, so `read.rs`, search, verification
//!   and blob reads run unchanged.
//! - [`copy_from`] copies a SQLite store's rows into an org (tests now; the
//!   basis for server-side sync ingest in B4).

use std::cell::RefCell;
use std::sync::Arc;

use postgres::types::{ToSql, Type};
use postgres::{Client, NoTls};

use crate::backend::{Backend, ReadStore};
use crate::blobs::BlobStore;
use crate::crypto::OrgCipher;
use crate::db::{Db, Dialect, Row, Value};
use crate::{Error, ledger, read, search};

const ORG_DDL: &str = include_str!("../migrations-pg/0001_org.sql");
const VISIBILITY_DDL: &str = include_str!("../migrations-pg/0002_visibility.sql");
/// Additions applied to every org schema, new or existing (idempotent).
const UPGRADE_DDL: &str = include_str!("../migrations-pg/0003_anchoring.sql");

/// Apply [`UPGRADE_DDL`] to an org's schema (search path already set),
/// once per process and organization.
fn upgrade_once(client: &mut Client, org: &str) -> Result<(), Error> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static DONE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let done = DONE.get_or_init(Default::default);
    if done.lock().map(|d| d.contains(org)).unwrap_or(false) {
        return Ok(());
    }
    let exists = client
        .query_opt(
            "SELECT 1 FROM information_schema.schemata WHERE schema_name = $1",
            &[&org_schema(org)?],
        )?
        .is_some();
    if !exists {
        return Ok(());
    }
    upgrade(client, org)?;
    if let Ok(mut d) = done.lock() {
        d.insert(org.to_owned());
    }
    Ok(())
}

fn upgrade(client: &mut Client, org: &str) -> Result<(), Error> {
    let schema = org_schema(org)?;
    let role = org_role(org)?;
    let mut tx = client.transaction()?;
    tx.batch_execute(&format!("SET LOCAL search_path TO \"{schema}\";"))?;
    tx.batch_execute(UPGRADE_DDL)?;
    if tx
        .query_opt("SELECT 1 FROM pg_roles WHERE rolname = $1", &[&role])?
        .is_some()
    {
        tx.batch_execute(&format!(
            "GRANT SELECT ON ALL TABLES IN SCHEMA \"{schema}\" TO \"{role}\";"
        ))?;
    }
    tx.commit()?;
    Ok(())
}
/// Version of the per-org schema (`meta.pg_schema_version`).
pub const PG_SCHEMA_VERSION: i64 = 1;

impl From<postgres::Error> for Error {
    fn from(e: postgres::Error) -> Self {
        Error::Db(format!("postgres: {e}"))
    }
}

/// The schema name of an organization. Org ids are `[a-z0-9_]{1,40}`.
pub fn org_schema(org: &str) -> Result<String, Error> {
    let ok = !org.is_empty()
        && org.len() <= 40
        && org
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(format!("org_{org}"))
    } else {
        Err(Error::Db(format!(
            "invalid organization id {org:?} (use a-z, 0-9 and _)"
        )))
    }
}

/// The database role team-mode readers of `org` run as.
pub fn org_role(org: &str) -> Result<String, Error> {
    // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
    Ok(format!("glassbox_{}", org_schema(org)?))
}

/// Who is reading, for team mode's visibility rules
/// (`migrations-pg/0002_visibility.sql`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Viewer {
    pub user_id: String,
    /// Owners and admins see the whole organization.
    pub see_all: bool,
    /// Git repos of the projects the user belongs to.
    pub repos: Vec<String>,
}

/// Translate shared (SQLite-dialect) SQL to Postgres:
/// `?N` → `$N`; `json_each(x) a` → `LATERAL jsonb_array_elements_text((x)::jsonb) AS a(value)`;
/// `instr(` → `strpos(`; `LIKE` → `ILIKE` (SQLite's LIKE ignores ASCII case).
pub fn translate(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 32);
    let b = sql.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let rest = &sql[i..];
        if b[i] == b'?' && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
            out.push('$');
            i += 1;
            continue;
        }
        if rest.starts_with("json_each(") {
            // json_each(<expr without parens>) <alias>
            if let Some(close) = rest.find(')') {
                let expr = &rest["json_each(".len()..close];
                let after = &rest[close + 1..];
                let alias_len = after
                    .trim_start()
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.trim_start().len());
                let ws = after.len() - after.trim_start().len();
                let alias = &after.trim_start()[..alias_len];
                if !alias.is_empty() && !expr.contains('(') {
                    out.push_str(&format!(
                        "LATERAL jsonb_array_elements_text(({expr})::jsonb) AS {alias}(value)"
                    ));
                    i += close + 1 + ws + alias_len;
                    continue;
                }
            }
        }
        if rest.starts_with("instr(") {
            out.push_str("strpos(");
            i += "instr(".len();
            continue;
        }
        if rest.starts_with(" LIKE ") {
            out.push_str(" ILIKE ");
            i += " LIKE ".len();
            continue;
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// A Postgres connection scoped to one organization's schema.
pub struct PgDb {
    client: RefCell<Client>,
    /// The org's data key: blobs are sealed on write and opened on read.
    cipher: Option<Arc<OrgCipher>>,
}

/// Codec prefix of blobs encrypted at rest.
pub const ENC_PREFIX: &str = "enc-";

impl PgDb {
    /// Connect and point the search path at `org`'s schema.
    pub fn connect(url: &str, org: &str) -> Result<Self, Error> {
        let schema = org_schema(org)?;
        let mut client = Client::connect(url, NoTls)?;
        client.batch_execute(&format!("SET search_path TO \"{schema}\""))?;
        upgrade_once(&mut client, org)?;
        Ok(Self {
            client: RefCell::new(client),
            cipher: None,
        })
    }

    /// Connect as a team-mode reader: the org's own role, with `viewer`'s
    /// visibility. Postgres enforces it (row-level security), so every
    /// shared query is filtered without knowing about users.
    pub fn connect_as(url: &str, org: &str, viewer: &Viewer) -> Result<Self, Error> {
        let db = Self::connect(url, org)?;
        {
            let mut c = db.client.borrow_mut();
            c.batch_execute(&format!("SET ROLE \"{}\"", org_role(org)?))?;
            c.execute(
                // The setting names are storage identifiers from before the rename (the row-level
                // security policies in existing schemas read them). Never rename.
                "SELECT set_config('glassbox.see_all', $1, false),
                        set_config('glassbox.viewer', $2, false),
                        set_config('glassbox.repos', $3, false)",
                &[
                    &if viewer.see_all { "on" } else { "off" },
                    &viewer.user_id,
                    &viewer.repos.join("\n"),
                ],
            )?;
        }
        Ok(db)
    }

    /// Encrypt a blob for storage with this org's key (required: the team
    /// server never stores content unencrypted).
    pub fn seal_blob(&self, hash: &str, plain: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.cipher {
            Some(c) => c.seal("blob", hash, plain),
            None => Err(Error::Db("no organization key on this connection".into())),
        }
    }

    /// Encrypt blobs written through this connection and decrypt those read.
    pub fn with_cipher(mut self, cipher: Arc<OrgCipher>) -> Self {
        self.cipher = Some(cipher);
        self
    }

    /// Run statements without results (DDL, maintenance).
    pub fn batch(&self, sql: &str) -> Result<(), Error> {
        Ok(self.client.borrow_mut().batch_execute(sql)?)
    }

    fn to_param(v: &Value, ty: &Type) -> Result<Box<dyn ToSql + Sync>, Error> {
        let bad = || Error::Db(format!("can't bind {v:?} as {ty}"));
        Ok(match (v, ty) {
            (Value::Null, t) if *t == Type::INT8 => Box::new(None::<i64>),
            (Value::Null, t) if *t == Type::INT4 => Box::new(None::<i32>),
            (Value::Null, t) if *t == Type::FLOAT8 => Box::new(None::<f64>),
            (Value::Null, t) if *t == Type::BYTEA => Box::new(None::<Vec<u8>>),
            (Value::Null, t) if *t == Type::BOOL => Box::new(None::<bool>),
            (Value::Null, _) => Box::new(None::<String>),
            (Value::Int(n), t) if *t == Type::INT8 => Box::new(*n),
            (Value::Int(n), t) if *t == Type::INT4 => {
                Box::new(i32::try_from(*n).map_err(|_| bad())?)
            }
            (Value::Int(n), t) if *t == Type::FLOAT8 => Box::new(*n as f64),
            (Value::Int(n), t) if *t == Type::BOOL => Box::new(*n != 0),
            (Value::Int(n), _) => Box::new(n.to_string()),
            (Value::Real(f), t) if *t == Type::FLOAT8 => Box::new(*f),
            (Value::Real(f), _) => Box::new(f.to_string()),
            (Value::Text(s), t) if *t == Type::INT8 => {
                Box::new(s.parse::<i64>().map_err(|_| bad())?)
            }
            (Value::Text(s), t) if *t == Type::BYTEA => Box::new(s.clone().into_bytes()),
            (Value::Text(s), _) => Box::new(s.clone()),
            (Value::Blob(b), t) if *t == Type::BYTEA => Box::new(b.clone()),
            (Value::Blob(b), _) => Box::new(String::from_utf8_lossy(b).into_owned()),
        })
    }

    fn from_row(r: &postgres::Row) -> Result<Row, Error> {
        let mut out = Vec::with_capacity(r.len());
        for (i, col) in r.columns().iter().enumerate() {
            let t = col.type_();
            let v = if *t == Type::INT8 {
                r.try_get::<_, Option<i64>>(i)?
                    .map_or(Value::Null, Value::Int)
            } else if *t == Type::INT4 {
                r.try_get::<_, Option<i32>>(i)?
                    .map_or(Value::Null, |n| Value::Int(n.into()))
            } else if *t == Type::INT2 {
                r.try_get::<_, Option<i16>>(i)?
                    .map_or(Value::Null, |n| Value::Int(n.into()))
            } else if *t == Type::FLOAT8 {
                r.try_get::<_, Option<f64>>(i)?
                    .map_or(Value::Null, Value::Real)
            } else if *t == Type::FLOAT4 {
                r.try_get::<_, Option<f32>>(i)?
                    .map_or(Value::Null, |f| Value::Real(f.into()))
            } else if *t == Type::BOOL {
                r.try_get::<_, Option<bool>>(i)?
                    .map_or(Value::Null, |b| Value::Int(b.into()))
            } else if *t == Type::BYTEA {
                r.try_get::<_, Option<Vec<u8>>>(i)?
                    .map_or(Value::Null, Value::Blob)
            } else {
                r.try_get::<_, Option<String>>(i)
                    .map_err(|e| Error::Db(format!("column {} ({t}): {e}", col.name())))?
                    .map_or(Value::Null, Value::Text)
            };
            out.push(v);
        }
        Ok(Row(out))
    }
}

impl Db for PgDb {
    fn dialect(&self) -> Dialect {
        Dialect::Postgres
    }

    fn unseal_blob(&self, hash: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.cipher {
            Some(c) => c.open("blob", hash, sealed),
            None => Err(Error::Db(format!(
                "blob {hash} is encrypted and this reader has no key"
            ))),
        }
    }

    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Error> {
        let mut client = self.client.borrow_mut();
        let stmt = client.prepare(&translate(sql))?;
        let bound: Vec<Box<dyn ToSql + Sync>> = params
            .iter()
            .zip(stmt.params())
            .map(|(v, t)| Self::to_param(v, t))
            .collect::<Result<_, _>>()?;
        let refs: Vec<&(dyn ToSql + Sync)> = bound.iter().map(|b| b.as_ref()).collect();
        client
            .query(&stmt, &refs)?
            .iter()
            .map(Self::from_row)
            .collect()
    }
}

/// Create an organization's schema (idempotent). Needs a role allowed to
/// create schemas and the `pg_trgm` extension.
pub fn create_org(url: &str, org: &str) -> Result<(), Error> {
    let schema = org_schema(org)?;
    let mut client = Client::connect(url, NoTls)?;
    client.batch_execute("CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public")?;
    let exists = client
        .query_opt(
            "SELECT 1 FROM information_schema.schemata WHERE schema_name = $1",
            &[&schema],
        )?
        .is_some();
    if exists {
        return Ok(());
    }
    let mut tx = client.transaction()?;
    tx.batch_execute(&format!(
        "CREATE SCHEMA \"{schema}\"; SET LOCAL search_path TO \"{schema}\";"
    ))?;
    tx.batch_execute(ORG_DDL)?;
    tx.batch_execute(VISIBILITY_DDL)?;
    tx.batch_execute(UPGRADE_DDL)?;
    // The role team-mode readers switch to: this schema only, read only,
    // subject to the visibility policies.
    let role = org_role(org)?;
    let role_exists = tx
        .query_opt("SELECT 1 FROM pg_roles WHERE rolname = $1", &[&role])?
        .is_some();
    if !role_exists {
        tx.batch_execute(&format!("CREATE ROLE \"{role}\" NOLOGIN NOINHERIT"))?;
    }
    tx.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA \"{schema}\" TO \"{role}\";
         GRANT SELECT ON ALL TABLES IN SCHEMA \"{schema}\" TO \"{role}\";
         GRANT \"{role}\" TO CURRENT_USER;"
    ))?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('pg_schema_version', $1)",
        &[&PG_SCHEMA_VERSION.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

/// Delete an organization and all its data.
pub fn drop_org(url: &str, org: &str) -> Result<(), Error> {
    let schema = org_schema(org)?;
    let mut client = Client::connect(url, NoTls)?;
    client.batch_execute(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))?;
    client.batch_execute(&format!("DROP ROLE IF EXISTS \"{}\"", org_role(org)?))?;
    Ok(())
}

/// Tables copied by [`copy_from`], in dependency order.
const TABLES: &[&str] = &[
    "meta",
    "blobs",
    "sessions",
    "events",
    "risk_tags",
    "file_touches",
    "message_usage",
    "seen_entities",
    "secret_sightings",
    "mcp_servers",
    "tools",
    "inventory_changes",
    "quarantine",
    "ledger",
    "checkpoints",
];

/// Copy every row of a SQLite store into `dst` (an org's schema). Existing
/// rows are kept (`ON CONFLICT DO NOTHING`). Fills `events.search_body`.
/// Returns the number of rows inserted.
pub fn copy_from(src: &dyn Db, dst: &PgDb) -> Result<u64, Error> {
    let mut inserted = 0u64;
    dst.batch("BEGIN")?;
    let result = (|| -> Result<(), Error> {
        for table in TABLES {
            let cols: Vec<String> = src
                .query(
                    &format!("SELECT name FROM pragma_table_info('{table}') ORDER BY cid"),
                    &[],
                )?
                .iter()
                .map(|r| r.text(0))
                .collect::<Result<_, _>>()?;
            if cols.is_empty() {
                continue;
            }
            let mut names = cols.clone();
            if *table == "events" {
                names.push("search_body".into());
            }
            let insert = format!(
                "INSERT INTO {table} ({}) VALUES ({}) ON CONFLICT DO NOTHING",
                names.join(", "),
                crate::db::placeholders(1, names.len())
            );
            let col_index = |n: &str| cols.iter().position(|c| c == n);
            for row in src.query(&format!("SELECT {} FROM {table}", cols.join(", ")), &[])? {
                let mut values = row.0.clone();
                if *table == "events" {
                    let get = |n: &str| col_index(n).and_then(|i| row.opt_text(i).ok().flatten());
                    let body = search::search_body(&[
                        get("tool_name").as_deref(),
                        get("file_path").as_deref(),
                        get("text_preview").as_deref(),
                        get("input_preview").as_deref(),
                        get("output_preview").as_deref(),
                    ]);
                    values.push(Value::Text(body));
                }
                if *table == "blobs"
                    && let Some(c) = &dst.cipher
                {
                    // Full content is encrypted at rest (codec "enc-<codec>").
                    if let (Some(hi), Some(ci), Some(di)) =
                        (col_index("hash"), col_index("codec"), col_index("data"))
                    {
                        let hash = row.text(hi)?;
                        let codec = row.text(ci)?;
                        let data = row.opt_blob(di)?.unwrap_or_default();
                        values[ci] = Value::Text(format!("{ENC_PREFIX}{codec}"));
                        values[di] = Value::Blob(c.seal("blob", &hash, &data)?);
                    }
                }
                dst.query(&format!("{insert} RETURNING 1"), &values)?
                    .first()
                    .inspect(|_| inserted += 1);
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            dst.batch("COMMIT")?;
            Ok(inserted)
        }
        Err(e) => {
            let _ = dst.batch("ROLLBACK");
            Err(e)
        }
    }
}

/// What a retention pass removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RetentionReport {
    pub sessions: u64,
    pub blobs: u64,
}

/// Delete sessions that ended before `cutoff_ms` (ms since the epoch), with
/// their events, findings, file touches, usage, secret sightings and
/// quarantined records, then blobs nothing references any more. Ledger
/// records (hashes and ids only) stay, so the chain still verifies; deleted
/// blobs are listed in `pruned_blobs`. One transaction.
pub fn apply_retention(db: &PgDb, cutoff_ms: i64) -> Result<RetentionReport, Error> {
    db.batch("BEGIN")?;
    let result = (|| -> Result<RetentionReport, Error> {
        db.batch(&format!(
            "CREATE TEMP TABLE gone ON COMMIT DROP AS
               SELECT id FROM sessions WHERE COALESCE(ended_at, started_at, updated_at) < {cutoff_ms};
             DELETE FROM file_touches WHERE session_id IN (SELECT id FROM gone);
             DELETE FROM message_usage WHERE session_id IN (SELECT id FROM gone);
             DELETE FROM secret_sightings WHERE session_id IN (SELECT id FROM gone);
             DELETE FROM quarantine WHERE session_id IN (SELECT id FROM gone);"
        ))?;
        // Events and their findings go with the session (ON DELETE CASCADE).
        let sessions = db
            .query(
                "DELETE FROM sessions WHERE id IN (SELECT id FROM gone) RETURNING 1",
                &[],
            )?
            .len() as u64;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        db.batch(&format!(
            "CREATE TEMP TABLE unused ON COMMIT DROP AS
               SELECT b.hash FROM blobs b WHERE NOT EXISTS (
                 SELECT 1 FROM events e
                 WHERE e.input_blob = b.hash OR e.output_blob = b.hash OR e.raw_blob = b.hash)
               AND NOT EXISTS (SELECT 1 FROM quarantine q WHERE q.raw_blob = b.hash);
             INSERT INTO pruned_blobs (hash, pruned_at) SELECT hash, {now} FROM unused
               ON CONFLICT DO NOTHING;"
        ))?;
        let blobs = db
            .query(
                "DELETE FROM blobs WHERE hash IN (SELECT hash FROM unused) RETURNING 1",
                &[],
            )?
            .len() as u64;
        Ok(RetentionReport { sessions, blobs })
    })();
    match result {
        Ok(r) => {
            db.batch("COMMIT")?;
            Ok(r)
        }
        Err(e) => {
            let _ = db.batch("ROLLBACK");
            Err(e)
        }
    }
}

/// The team server's storage: one Postgres database, one schema per org.
#[derive(Debug, Clone)]
pub struct PostgresBackend {
    url: String,
    org: String,
    cipher: Option<Arc<OrgCipher>>,
    viewer: Option<Viewer>,
    blobs: Option<Arc<dyn BlobStore>>,
}

impl PostgresBackend {
    /// `url`: a libpq-style connection string (`host=… user=… dbname=…` or
    /// `postgresql://…`). Readers see only `org`.
    pub fn new(url: &str, org: &str) -> Result<Self, Error> {
        org_schema(org)?;
        Ok(Self {
            url: url.to_owned(),
            org: org.to_owned(),
            blobs: None,
            viewer: None,
            cipher: None,
        })
    }

    /// Readers decrypt blobs with the org's key (team mode).
    pub fn with_cipher(mut self, cipher: Arc<OrgCipher>) -> Self {
        self.cipher = Some(cipher);
        self
    }

    /// Readers see only what `viewer` may see (team mode).
    pub fn for_viewer(mut self, viewer: Viewer) -> Self {
        self.viewer = Some(viewer);
        self
    }

    /// Read blobs missing from the database from `blobs` (e.g. [`crate::blobs::S3Blobs`]).
    pub fn with_blobs(mut self, blobs: Arc<dyn BlobStore>) -> Self {
        self.blobs = Some(blobs);
        self
    }
}

impl Backend for PostgresBackend {
    fn kind(&self) -> &'static str {
        "postgres"
    }
    fn reader(&self) -> Result<Box<dyn ReadStore>, Error> {
        Ok(Box::new(PgStore {
            db: {
                let db = match &self.viewer {
                    Some(v) => PgDb::connect_as(&self.url, &self.org, v)?,
                    None => PgDb::connect(&self.url, &self.org)?,
                };
                match &self.cipher {
                    Some(c) => db.with_cipher(c.clone()),
                    None => db,
                }
            },
            blobs: self.blobs.clone(),
        }))
    }
}

/// A reader over one organization's data.
pub struct PgStore {
    db: PgDb,
    blobs: Option<Arc<dyn BlobStore>>,
}

impl PgStore {
    pub fn db(&self) -> &PgDb {
        &self.db
    }
}

impl ReadStore for PgStore {
    fn list_sessions(&self, limit: i64, offset: i64) -> Result<Vec<read::SessionSummary>, Error> {
        read::list_sessions(&self.db, limit, offset)
    }
    fn get_session(&self, id: &str) -> Result<Option<read::SessionSummary>, Error> {
        read::get_session(&self.db, id)
    }
    fn session_events(
        &self,
        session_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Option<read::EventPage>, Error> {
        read::session_events(&self.db, session_id, limit, offset)
    }
    fn search(&self, q: &search::Query, limit: i64, offset: i64) -> Result<search::Results, Error> {
        search::run(&self.db, q, limit, offset)
    }
    fn risk_summary(&self) -> Result<Vec<read::RuleSummary>, Error> {
        read::risk_summary(&self.db)
    }
    fn control_summary(&self) -> Result<Vec<read::ControlSummary>, Error> {
        read::control_summary(&self.db)
    }
    fn risk_feed(
        &self,
        rule: Option<&str>,
        min_severity: Option<helmlock_core::Severity>,
        control: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<read::RiskItem>, Error> {
        read::risk_feed(&self.db, rule, min_severity, control, limit, offset)
    }
    fn files(
        &self,
        filter: Option<&str>,
        recent: bool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<read::FileSummary>, Error> {
        read::files(&self.db, filter, recent, limit, offset)
    }
    fn file_touches(&self, path: &str, limit: i64) -> Result<Vec<read::FileTouch>, Error> {
        read::file_touches(&self.db, path, limit)
    }
    fn overview(&self, since: i64) -> Result<read::Overview, Error> {
        read::overview(&self.db, since)
    }
    fn event_chain(&self, event_id: &str) -> Result<Option<read::Chain>, Error> {
        read::event_chain(&self.db, event_id)
    }
    fn inventory(&self) -> Result<read::Inventory, Error> {
        read::inventory(&self.db)
    }
    fn change_token(&self) -> Result<String, Error> {
        read::change_token(&self.db)
    }
    fn verify(&self) -> Result<ledger::VerifyReport, Error> {
        // A team server verifies the chains its devices synced.
        match verify_devices(&self.db)? {
            Some(report) => Ok(report),
            None => ledger::verify(&self.db),
        }
    }
    fn read_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, Error> {
        if let Some(b) = crate::ingest::read_blob(&self.db, hash)? {
            return Ok(Some(b));
        }
        match &self.blobs {
            Some(store) if crate::blobs::valid_hash(hash) => store.get(hash),
            _ => Ok(None),
        }
    }
    fn raw_record_blobs(&self, session_id: &str) -> Result<Vec<(String, String)>, Error> {
        read::raw_record_blobs(&self.db, session_id)
    }
}

/// Verify every synced device chain visible to this reader (team server):
/// recompute each stored record's hash and its link to the previous one,
/// and report problems found when records arrived (gaps, breaks,
/// rewrites). `None` when no device has synced a ledger yet.
pub fn verify_devices(db: &PgDb) -> Result<Option<ledger::VerifyReport>, Error> {
    use helmlock_core::ledger::{GENESIS, chain_hash};
    let total = db
        .query_one("SELECT count(*) FROM device_ledger", &[])?
        .map(|r| r.int(0))
        .transpose()?
        .unwrap_or(0);
    if total == 0 {
        return Ok(None);
    }
    let mut report = ledger::VerifyReport {
        records: total as u64,
        ..Default::default()
    };
    let device_problem =
        |device_id: String, seq: i64, kind: &str, detail: String| ledger::Problem::Device {
            device_id,
            seq: seq.max(0) as u64,
            kind: kind.to_owned(),
            detail,
        };
    // Problems recorded at sync time.
    if let Some(r) = db.query_one(
        "SELECT device_id, seq, kind, detail FROM device_chain_problems ORDER BY at, device_id, seq LIMIT 1",
        &[],
    )? {
        report.problem = Some(device_problem(r.text(0)?, r.int(1)?, &r.text(2)?, r.text(3)?));
        return Ok(Some(report));
    }
    // Recheck what is stored (catches edits made in the database since).
    let (mut after_dev, mut after_seq) = (String::new(), 0_i64);
    let (mut prev_dev, mut prev_seq, mut prev_hash) = (String::new(), 0_i64, String::new());
    loop {
        let rows = db.query(
            "SELECT device_id, seq, record, prev_hash, hash FROM device_ledger
             WHERE device_id > ?1 OR (device_id = ?1 AND seq > ?2)
             ORDER BY device_id, seq LIMIT 5000",
            &[after_dev.clone().into(), after_seq.into()],
        )?;
        let Some(last) = rows.last() else {
            return Ok(Some(report));
        };
        (after_dev, after_seq) = (last.text(0)?, last.int(1)?);
        for r in &rows {
            let (dev, seq, record, prev, hash) =
                (r.text(0)?, r.int(1)?, r.text(2)?, r.text(3)?, r.text(4)?);
            let bad = if chain_hash(&record, &prev) != hash {
                Some((
                    "altered",
                    "the stored record doesn't match its hash".to_owned(),
                ))
            } else if dev != prev_dev {
                (seq != 1 || prev != GENESIS)
                    .then(|| ("gap", format!("the chain starts at record {seq}")))
            } else if seq != prev_seq + 1 {
                Some((
                    "gap",
                    format!("records {}..{} are missing", prev_seq + 1, seq - 1),
                ))
            } else if prev != prev_hash {
                Some((
                    "break",
                    "the record doesn't link to the previous one".to_owned(),
                ))
            } else {
                None
            };
            if let Some((kind, detail)) = bad {
                report.problem = Some(device_problem(dev, seq, kind, detail));
                return Ok(Some(report));
            }
            (prev_dev, prev_seq, prev_hash) = (dev, seq, hash);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translation() {
        assert_eq!(
            translate("WHERE a = ?1 AND b = ?12"),
            "WHERE a = $1 AND b = $12"
        );
        assert_eq!(
            translate("FROM risk_tags t, json_each(t.controls) c, events e"),
            "FROM risk_tags t, LATERAL jsonb_array_elements_text((t.controls)::jsonb) AS c(value), events e"
        );
        assert_eq!(
            translate("instr(lower(path), x) > 0"),
            "strpos(lower(path), x) > 0"
        );
        assert_eq!(
            translate("rule_id LIKE ?1 || '%'"),
            "rule_id ILIKE $1 || '%'"
        );
        assert_eq!(translate("é ?"), "é ?");
    }

    #[test]
    fn org_ids_are_validated() {
        assert_eq!(org_schema("acme_1").ok().as_deref(), Some("org_acme_1"));
        for bad in ["", "Acme", "a-b", "a;drop", "x\"y", &"a".repeat(41)] {
            assert!(org_schema(bad).is_err(), "{bad}");
        }
    }
}
