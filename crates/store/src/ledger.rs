//! Ledger storage: appending observations to the hash chain, signing
//! checkpoints, and verifying both (see `helmlock_core::ledger`).
//!
//! The signing key is a 32-byte seed in `checkpoint-signing.key` next to the
//! database (mode 0600 / a single-user ACL). Its public key is recorded in
//! `meta` on first use, so a swapped key file is reported. As the docs say
//! plainly, a local key doesn't protect against someone who controls the
//! machine; checkpoints exist so external witnesses can be added later.

use std::io::Write as _;
use std::path::Path;

use ed25519_dalek::SigningKey;
use helmlock_core::ids::sha256_hex;
use helmlock_core::ledger::{
    self, ChainBreak, ChainVerifier, Checkpoint, GENESIS, LedgerRecord, RECORD_VERSION,
    StoredRecord,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::Error;
#[cfg(windows)]
use crate::paths;

/// Sign a checkpoint after this many new records…
pub const CHECKPOINT_EVERY_RECORDS: u64 = 1000;
/// …or when this much time has passed since the last one (and there are new
/// records).
pub const CHECKPOINT_EVERY_MS: i64 = 10 * 60 * 1000;

const META_CHAIN_ID: &str = "ledger_chain_id";
const META_PUBLIC_KEY: &str = "checkpoint_public_key";

/// The chain id and signing key a writer uses.
pub struct Identity {
    pub chain_id: String,
    pub key: SigningKey,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(buf)
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<String>, Error> {
    Ok(conn
        .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
        .query_row([key], |r| r.get(0))
        .optional()?)
}

fn meta_set(conn: &Connection, key: &str, value: &str) -> Result<(), Error> {
    conn.prepare_cached("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value")?
        .execute([key, value])?;
    Ok(())
}

/// Create `path` with owner-only permissions *before* writing the secret.
fn create_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    // Unix: mode 0600 was set atomically at creation. Windows: protect the
    // ACL before any secret bytes are written.
    #[cfg(windows)]
    paths::restrict_file(path)?;
    f.write_all(contents)?;
    f.sync_all()
}

/// The signing key, if it already exists (never creates one). The hook uses
/// it to sign ask and block receipts; before the first import there is none.
pub fn read_signing_key(path: &Path) -> Option<SigningKey> {
    let text = std::fs::read_to_string(path).ok()?;
    let seed = hex::decode(text.trim()).ok()?;
    let seed = <[u8; 32]>::try_from(seed.as_slice()).ok()?;
    Some(ledger::signing_key_from_seed(&seed))
}

fn load_or_create_key(path: &Path) -> Result<SigningKey, Error> {
    if !path.exists() {
        let seed = random_bytes::<32>()?;
        create_private(path, hex::encode(seed).as_bytes())?;
    }
    let text = std::fs::read_to_string(path)?;
    let seed = hex::decode(text.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or(Error::BadSigningKey)?;
    Ok(ledger::signing_key_from_seed(&seed))
}

/// Load (creating on first use) the chain id and signing key. `key_path`
/// `None` uses a throwaway key (in-memory databases, tests).
pub fn load_identity(conn: &Connection, key_path: Option<&Path>) -> Result<Identity, Error> {
    let chain_id = match meta_get(conn, META_CHAIN_ID)? {
        Some(id) => id,
        None => {
            let id = hex::encode(random_bytes::<16>()?);
            meta_set(conn, META_CHAIN_ID, &id)?;
            id
        }
    };
    let key = match key_path {
        Some(p) => load_or_create_key(p)?,
        None => ledger::signing_key_from_seed(&random_bytes::<32>()?),
    };
    let public = hex::encode(key.verifying_key().as_bytes());
    match meta_db(conn, META_PUBLIC_KEY)? {
        None => meta_set(conn, META_PUBLIC_KEY, &public)?,
        Some(recorded) if recorded == public => {}
        Some(_) => return Err(Error::SigningKeyMismatch),
    }
    Ok(Identity { chain_id, key })
}

/// The current chain head: `(seq, hash)`, `(0, GENESIS)` when empty.
pub fn head(conn: &Connection) -> Result<(u64, String), Error> {
    let row: Option<(i64, String)> = conn
        .prepare_cached("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(row
        .map(|(s, h)| (u64::try_from(s).unwrap_or(0), h))
        .unwrap_or_else(|| (0, GENESIS.to_owned())))
}

pub fn is_chained(conn: &Connection, raw_hash: &str) -> Result<bool, Error> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM ledger WHERE raw_blob = ?1 LIMIT 1")?
        .exists([raw_hash])?)
}

/// Append one record after `head`, returning the new head.
pub fn append(
    conn: &Connection,
    head: &(u64, String),
    mut record: LedgerRecord,
) -> Result<(u64, String), Error> {
    let seq = head.0 + 1;
    record.v = RECORD_VERSION;
    record.seq = seq;
    let canonical = record
        .canonical()
        .map_err(|e| Error::Ledger(e.to_string()))?;
    let hash = ledger::chain_hash(&canonical, &head.1);
    conn.prepare_cached(
        "INSERT INTO ledger (seq, ts, source, record, prev_hash, hash, raw_blob)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        i64::try_from(seq).unwrap_or(i64::MAX),
        record.ts,
        record.source,
        canonical,
        head.1,
        hash,
        record.raw,
    ])?;
    Ok((seq, hash))
}

fn last_checkpoint(conn: &Connection) -> Result<Option<(u64, i64)>, Error> {
    let row: Option<(i64, i64)> = conn
        .prepare_cached("SELECT seq, created_at FROM checkpoints ORDER BY seq DESC LIMIT 1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(row.map(|(s, t)| (u64::try_from(s).unwrap_or(0), t)))
}

/// Sign a checkpoint of the current head if policy says so (or `force`, as
/// long as there are uncovered records). Returns whether one was written.
pub fn maybe_checkpoint(
    conn: &Connection,
    id: &Identity,
    now: i64,
    force: bool,
) -> Result<bool, Error> {
    let (seq, hash) = head(conn)?;
    let (last_seq, last_time) = last_checkpoint(conn)?.unwrap_or((0, i64::MIN));
    if seq <= last_seq {
        return Ok(false);
    }
    let due = force
        || last_seq == 0
        || seq - last_seq >= CHECKPOINT_EVERY_RECORDS
        || now.saturating_sub(last_time) >= CHECKPOINT_EVERY_MS;
    if !due {
        return Ok(false);
    }
    let cp = Checkpoint::sign(&id.key, &id.chain_id, seq, &hash, now)
        .map_err(|e| Error::Ledger(e.to_string()))?;
    conn.prepare_cached("INSERT INTO checkpoints (seq, created_at, body) VALUES (?1, ?2, ?3)")?
        .execute(params![
            i64::try_from(seq).unwrap_or(i64::MAX),
            now,
            serde_json::to_string(&cp)?
        ])?;
    Ok(true)
}

/// The first problem `verify` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Chain(ChainBreak),
    MissingBlob {
        seq: u64,
        hash: String,
    },
    BlobMismatch {
        seq: u64,
        hash: String,
    },
    BadCheckpoint {
        seq: u64,
        reason: &'static str,
    },
    /// A checkpoint covers records that no longer exist.
    Truncated {
        checkpoint_seq: u64,
        records: u64,
    },
    NoPublicKey,
    /// A synced device's chain (team server): a gap, a break, a rewrite
    /// or a record that doesn't match its hash.
    Device {
        device_id: String,
        seq: u64,
        kind: String,
        detail: String,
    },
}

impl Problem {
    /// The first broken ledger seq, where there is one.
    pub fn seq(&self) -> Option<u64> {
        match self {
            Problem::Chain(b) => Some(b.seq()),
            Problem::MissingBlob { seq, .. } | Problem::BlobMismatch { seq, .. } => Some(*seq),
            Problem::BadCheckpoint { seq, .. } => Some(*seq),
            Problem::Truncated { records, .. } => Some(records + 1),
            Problem::NoPublicKey => None,
            Problem::Device { seq, .. } => Some(*seq),
        }
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Problem::Chain(b) => write!(f, "{b}"),
            Problem::MissingBlob { seq, hash } => {
                write!(f, "record {seq}: stored content {hash} is missing")
            }
            Problem::BlobMismatch { seq, hash } => {
                write!(
                    f,
                    "record {seq}: stored content {hash} was altered (hash mismatch)"
                )
            }
            Problem::BadCheckpoint { seq, reason } => {
                write!(f, "checkpoint at record {seq}: {reason}")
            }
            Problem::Truncated {
                checkpoint_seq,
                records,
            } => write!(
                f,
                "a signed checkpoint covers {checkpoint_seq} records but only {records} remain (records deleted)"
            ),
            Problem::NoPublicKey => {
                write!(f, "the checkpoint public key is missing from the database")
            }
            Problem::Device {
                device_id,
                seq,
                kind,
                detail,
            } => write!(f, "device {device_id}, record {seq} ({kind}): {detail}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub records: u64,
    pub blobs_checked: u64,
    /// Blobs the ledger references that were deleted by a retention policy
    /// (team server); recorded, so not a problem.
    pub blobs_pruned: u64,
    pub checkpoints: u64,
    pub last_checkpoint: Option<Checkpoint>,
    /// Records after the last checkpoint (not yet covered by a signature).
    pub uncovered: u64,
    pub problem: Option<Problem>,
}

/// Was `hash` deleted by a retention policy? (Team server only.)
fn is_pruned(conn: &dyn crate::db::Db, hash: &str) -> Result<bool, Error> {
    if conn.dialect() != crate::db::Dialect::Postgres {
        return Ok(false);
    }
    Ok(conn
        .query_one("SELECT 1 FROM pruned_blobs WHERE hash = ?1", &[hash.into()])?
        .is_some())
}

fn check_blob(conn: &dyn crate::db::Db, seq: u64, hash: &str) -> Result<Option<Problem>, Error> {
    match crate::ingest::read_blob(conn, hash)? {
        None => Ok(Some(Problem::MissingBlob {
            seq,
            hash: hash.to_owned(),
        })),
        Some(bytes) if sha256_hex(&bytes) != hash => Ok(Some(Problem::BlobMismatch {
            seq,
            hash: hash.to_owned(),
        })),
        Some(_) => Ok(None),
    }
}

/// Verify the whole chain, every referenced blob, and every checkpoint.
/// Stops at the first problem.
pub fn verify(conn: &dyn crate::db::Db) -> Result<VerifyReport, Error> {
    let mut report = VerifyReport::default();

    // Checkpoints first, so their heads can be compared while walking.
    let mut checkpoints: Vec<Checkpoint> = Vec::new();
    {
        for row in conn.query("SELECT seq, body FROM checkpoints ORDER BY seq", &[])? {
            let (seq, body) = (row.int(0)?, row.text(1)?);
            let seq = u64::try_from(seq).unwrap_or(0);
            match serde_json::from_str::<Checkpoint>(&body) {
                Ok(cp) if cp.seq == seq => checkpoints.push(cp),
                _ => {
                    report.problem = Some(Problem::BadCheckpoint {
                        seq,
                        reason: "unreadable checkpoint",
                    });
                    return Ok(report);
                }
            }
        }
    }
    report.checkpoints = checkpoints.len() as u64;
    if !checkpoints.is_empty() {
        let Some(public) =
            meta_db(conn, META_PUBLIC_KEY)?.and_then(|k| ledger::verifying_key_from_hex(&k))
        else {
            report.problem = Some(Problem::NoPublicKey);
            return Ok(report);
        };
        let chain_id = meta_db(conn, META_CHAIN_ID)?;
        for cp in &checkpoints {
            if !cp.verify_signature(&public) {
                report.problem = Some(Problem::BadCheckpoint {
                    seq: cp.seq,
                    reason: "invalid signature",
                });
                return Ok(report);
            }
            if chain_id.as_deref() != Some(cp.chain_id.as_str()) {
                report.problem = Some(Problem::BadCheckpoint {
                    seq: cp.seq,
                    reason: "belongs to a different chain",
                });
                return Ok(report);
            }
        }
    }

    let mut verifier = ChainVerifier::default();
    let mut next_cp = checkpoints.iter().peekable();
    // In pages, so a huge ledger never has to fit in memory.
    let mut after: i64 = i64::MIN;
    let mut page = conn.query(
        "SELECT seq, record, prev_hash, hash FROM ledger WHERE seq > ?1 ORDER BY seq LIMIT 10000",
        &[after.into()],
    )?;
    let mut idx = 0usize;
    loop {
        if idx == page.len() {
            if page.len() < 10_000 {
                break;
            }
            page = conn.query(
                "SELECT seq, record, prev_hash, hash FROM ledger WHERE seq > ?1 ORDER BY seq LIMIT 10000",
                &[after.into()],
            )?;
            idx = 0;
            if page.is_empty() {
                break;
            }
        }
        let r = &page[idx];
        idx += 1;
        after = r.int(0)?;
        let stored = StoredRecord {
            seq: u64::try_from(r.int(0)?).unwrap_or(0),
            record: r.text(1)?,
            prev_hash: r.text(2)?,
            hash: r.text(3)?,
        };
        let record = match verifier.check(&stored) {
            Ok(rec) => rec,
            Err(b) => {
                report.problem = Some(Problem::Chain(b));
                return Ok(report);
            }
        };
        for hash in std::iter::once(&record.raw).chain(record.blobs.iter()) {
            report.blobs_checked += 1;
            match check_blob(conn, record.seq, hash)? {
                Some(Problem::MissingBlob { .. }) if is_pruned(conn, hash)? => {
                    report.blobs_pruned += 1;
                }
                Some(p) => {
                    report.problem = Some(p);
                    return Ok(report);
                }
                None => {}
            }
        }
        while let Some(cp) = next_cp.peek() {
            if cp.seq != record.seq {
                break;
            }
            if cp.head_hash != verifier.head() || cp.count != verifier.count() {
                report.problem = Some(Problem::BadCheckpoint {
                    seq: cp.seq,
                    reason: "signed head doesn't match the ledger",
                });
                return Ok(report);
            }
            next_cp.next();
        }
    }
    report.records = verifier.count();
    if let Some(cp) = next_cp.next() {
        report.problem = Some(Problem::Truncated {
            checkpoint_seq: cp.seq,
            records: report.records,
        });
        return Ok(report);
    }
    report.last_checkpoint = checkpoints.last().cloned();
    report.uncovered = report.records - report.last_checkpoint.as_ref().map_or(0, |c| c.seq);
    Ok(report)
}

fn meta_db(db: &dyn crate::db::Db, key: &str) -> Result<Option<String>, Error> {
    db.query_one("SELECT value FROM meta WHERE key = ?1", &[key.into()])?
        .map(|r| r.text(0))
        .transpose()
}
