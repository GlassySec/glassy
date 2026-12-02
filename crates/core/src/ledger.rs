//! The tamper-evident ledger: a hash chain over ingested **observations**
//! (raw source records), plus signed checkpoints of its head.
//!
//! ```text
//! hash(n) = sha256( JCS(record(n)) || hash(n-1) )     hash(0) = GENESIS
//! ```
//!
//! `hash(n-1)` enters as its lowercase hex text. Each record names the
//! SHA-256 of the raw bytes it describes and of any other blobs (full
//! outputs, spilled files), so a stored blob can't be swapped without
//! breaking verification.
//!
//! Checkpoints sign `{v, chain_id, seq, head_hash, count, time, key_id}`
//! (canonical JSON) with Ed25519. **A key kept on the same machine doesn't
//! stop someone with full control of that machine**: they can rewrite the
//! chain and re-sign it. Checkpoints are groundwork for external witnesses
//! (`witnesses[]`), which can.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::ids::sha256_hex;
use crate::jcs::{self, JcsError};

/// `prev_hash` of the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Ledger record format version.
pub const RECORD_VERSION: u64 = 1;

/// One observation as it is chained. Field names are part of the format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRecord {
    pub v: u64,
    pub seq: u64,
    /// When blackbox ingested it (ms since the epoch).
    pub ts: i64,
    /// `transcript`, `hook`, …
    pub source: String,
    /// Display origin (path relative to the source root, …).
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    pub session: Option<String>,
    /// SHA-256 of the raw record bytes.
    pub raw: String,
    /// SHA-256 of other blobs this observation stored.
    pub blobs: Vec<String>,
    /// Ids of the events derived from it.
    pub events: Vec<String>,
}

impl LedgerRecord {
    /// Canonical JSON of this record, the bytes that get hashed.
    pub fn canonical(&self) -> Result<String, JcsError> {
        let v = serde_json::to_value(self).unwrap_or(Value::Null);
        jcs::canonicalize(&v)
    }
}

/// `sha256(canonical || prev_hash)`, lowercase hex.
pub fn chain_hash(canonical: &str, prev_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    h.update(prev_hash.as_bytes());
    hex::encode(h.finalize())
}

/// A signed statement of the ledger head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub v: u64,
    pub chain_id: String,
    /// Ledger seq covered (inclusive).
    pub seq: u64,
    pub head_hash: String,
    /// Number of records covered; equals `seq` for an intact chain.
    pub count: u64,
    pub time: i64,
    /// First 16 hex digits of SHA-256(public key).
    pub key_id: String,
    /// Ed25519 signature (hex) over [`Checkpoint::signed_bytes`].
    pub sig: String,
    /// Reserved for external witnesses (TSA, transparency logs). Not signed.
    #[serde(default)]
    pub witnesses: Vec<Value>,
}

impl Checkpoint {
    /// The canonical bytes covered by `sig`.
    pub fn signed_bytes(&self) -> Result<String, JcsError> {
        jcs::canonicalize(&json!({
            "v": self.v,
            "chain_id": self.chain_id,
            "seq": self.seq,
            "head_hash": self.head_hash,
            "count": self.count,
            "time": self.time,
            "key_id": self.key_id,
        }))
    }

    /// Build and sign a checkpoint.
    pub fn sign(
        key: &SigningKey,
        chain_id: &str,
        seq: u64,
        head_hash: &str,
        time: i64,
    ) -> Result<Self, JcsError> {
        let mut cp = Checkpoint {
            v: 1,
            chain_id: chain_id.to_owned(),
            seq,
            head_hash: head_hash.to_owned(),
            count: seq,
            time,
            key_id: key_id(&key.verifying_key()),
            sig: String::new(),
            witnesses: Vec::new(),
        };
        let sig = key.sign(cp.signed_bytes()?.as_bytes());
        cp.sig = hex::encode(sig.to_bytes());
        Ok(cp)
    }

    /// Check the signature against `key`.
    pub fn verify_signature(&self, key: &VerifyingKey) -> bool {
        let Ok(bytes) = hex::decode(&self.sig) else {
            return false;
        };
        let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
            return false;
        };
        let Ok(payload) = self.signed_bytes() else {
            return false;
        };
        self.key_id == key_id(key)
            && key
                .verify(payload.as_bytes(), &Signature::from_bytes(&arr))
                .is_ok()
    }
}

/// Short id of a public key.
pub fn key_id(key: &VerifyingKey) -> String {
    sha256_hex(key.as_bytes())[..16].to_owned()
}

/// A signing key from a 32-byte seed (the store generates the seed with the
/// OS CSPRNG and keeps it in a private file).
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

pub fn verifying_key_from_hex(hex_key: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(hex_key).ok()?;
    let arr = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

/// Why a chain failed verification, at the first broken record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainBreak {
    /// A record's seq is not the previous seq + 1 (deletion or reordering).
    SeqGap { expected: u64, found: u64 },
    /// `prev_hash` doesn't equal the previous record's hash.
    PrevMismatch { seq: u64 },
    /// The stored record text isn't valid canonical JSON of a record.
    NotCanonical { seq: u64 },
    /// The record's own `seq` field disagrees with its position.
    SeqFieldMismatch { seq: u64 },
    /// The stored hash doesn't match the recomputed one (record edited).
    HashMismatch { seq: u64 },
}

impl ChainBreak {
    pub fn seq(&self) -> u64 {
        match self {
            ChainBreak::SeqGap { found, .. } => *found,
            ChainBreak::PrevMismatch { seq }
            | ChainBreak::NotCanonical { seq }
            | ChainBreak::SeqFieldMismatch { seq }
            | ChainBreak::HashMismatch { seq } => *seq,
        }
    }
}

impl std::fmt::Display for ChainBreak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainBreak::SeqGap { expected, found } => {
                write!(
                    f,
                    "expected record {expected} but found {found} (records deleted or reordered)"
                )
            }
            ChainBreak::PrevMismatch { seq } => {
                write!(f, "record {seq} doesn't link to the previous record")
            }
            ChainBreak::NotCanonical { seq } => {
                write!(f, "record {seq} isn't a canonical ledger record")
            }
            ChainBreak::SeqFieldMismatch { seq } => {
                write!(f, "record {seq} claims a different sequence number")
            }
            ChainBreak::HashMismatch { seq } => {
                write!(f, "record {seq} was modified (hash mismatch)")
            }
        }
    }
}

/// One stored ledger row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    pub seq: u64,
    pub record: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Incrementally verifies stored rows in seq order.
#[derive(Debug, Clone)]
pub struct ChainVerifier {
    expected_seq: u64,
    prev_hash: String,
}

impl Default for ChainVerifier {
    fn default() -> Self {
        Self {
            expected_seq: 1,
            prev_hash: GENESIS.to_owned(),
        }
    }
}

impl ChainVerifier {
    /// Check the next row. On success returns the parsed record.
    pub fn check(&mut self, row: &StoredRecord) -> Result<LedgerRecord, ChainBreak> {
        if row.seq != self.expected_seq {
            return Err(ChainBreak::SeqGap {
                expected: self.expected_seq,
                found: row.seq,
            });
        }
        if row.prev_hash != self.prev_hash {
            return Err(ChainBreak::PrevMismatch { seq: row.seq });
        }
        let parsed: LedgerRecord = serde_json::from_str(&row.record)
            .map_err(|_| ChainBreak::NotCanonical { seq: row.seq })?;
        if parsed.canonical().ok().as_deref() != Some(row.record.as_str()) {
            return Err(ChainBreak::NotCanonical { seq: row.seq });
        }
        if parsed.seq != row.seq {
            return Err(ChainBreak::SeqFieldMismatch { seq: row.seq });
        }
        if chain_hash(&row.record, &row.prev_hash) != row.hash {
            return Err(ChainBreak::HashMismatch { seq: row.seq });
        }
        self.expected_seq += 1;
        self.prev_hash = row.hash.clone();
        Ok(parsed)
    }

    /// Hash of the last verified record (GENESIS if none).
    pub fn head(&self) -> &str {
        &self.prev_hash
    }

    /// Number of records verified so far.
    pub fn count(&self) -> u64 {
        self.expected_seq - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64, raw: &str) -> LedgerRecord {
        LedgerRecord {
            v: RECORD_VERSION,
            seq,
            ts: 1_700_000_000_000 + seq as i64,
            source: "transcript".into(),
            origin: "p/s.jsonl".into(),
            line: Some(seq),
            session: Some("s".into()),
            raw: sha256_hex(raw.as_bytes()),
            blobs: vec![],
            events: vec![format!("e{seq}")],
        }
    }

    /// Build a valid chain of `n` stored rows.
    fn chain(n: u64) -> Vec<StoredRecord> {
        let mut prev = GENESIS.to_owned();
        (1..=n)
            .map(|seq| {
                let canonical = record(seq, &format!("line {seq}"))
                    .canonical()
                    .unwrap_or_default();
                let hash = chain_hash(&canonical, &prev);
                let row = StoredRecord {
                    seq,
                    record: canonical,
                    prev_hash: prev.clone(),
                    hash: hash.clone(),
                };
                prev = hash;
                row
            })
            .collect()
    }

    fn verify(rows: &[StoredRecord]) -> Result<u64, ChainBreak> {
        let mut v = ChainVerifier::default();
        for r in rows {
            v.check(r)?;
        }
        Ok(v.count())
    }

    #[test]
    fn intact_chain_verifies() {
        assert_eq!(verify(&chain(25)), Ok(25));
        assert_eq!(verify(&[]), Ok(0));
    }

    // Exhaustive, not sampled (DECISIONS.md): every position of every kind of
    // tampering on a 25-record chain is detected, at the right seq.

    #[test]
    fn every_single_record_edit_is_detected() {
        let base = chain(25);
        for i in 0..base.len() {
            let target = base[i].seq;
            // Edit a field inside the record (keeps it canonical).
            let mut rows = base.clone();
            rows[i].record = rows[i].record.replace("transcript", "transcripT");
            assert_eq!(
                verify(&rows).map_err(|b| b.seq()),
                Err(target),
                "edit at {target}"
            );
            // Edit and re-hash the record itself: the next link breaks instead.
            let mut rows = base.clone();
            rows[i].record = rows[i].record.replace("p/s.jsonl", "p/x.jsonl");
            rows[i].hash = chain_hash(&rows[i].record, &rows[i].prev_hash);
            let expect = if i + 1 < base.len() {
                Err(target + 1)
            } else {
                Ok(25)
            };
            assert_eq!(
                verify(&rows).map_err(|b| b.seq()),
                expect,
                "re-hashed edit at {target}"
            );
            // Non-canonical rewrite (same content, different whitespace).
            let mut rows = base.clone();
            rows[i].record = rows[i].record.replacen(':', ": ", 1);
            assert!(
                matches!(verify(&rows), Err(ChainBreak::NotCanonical { seq }) if seq == target)
            );
        }
    }

    #[test]
    fn every_deletion_is_detected() {
        let base = chain(25);
        for i in 0..base.len() - 1 {
            let mut rows = base.clone();
            rows.remove(i);
            assert!(verify(&rows).is_err(), "deleting record {}", i + 1);
        }
        // Deleting the tail can only be caught by a checkpoint (see store).
        let mut rows = base.clone();
        rows.pop();
        assert_eq!(verify(&rows), Ok(24));
    }

    #[test]
    fn every_adjacent_swap_is_detected() {
        let base = chain(25);
        for i in 0..base.len() - 1 {
            let mut rows = base.clone();
            rows.swap(i, i + 1);
            assert!(verify(&rows).is_err(), "swap {} and {}", i + 1, i + 2);
            // Even with seq numbers renumbered to look contiguous.
            let (a, b) = (rows[i].seq, rows[i + 1].seq);
            rows[i].seq = b;
            rows[i + 1].seq = a;
            assert!(
                verify(&rows).is_err(),
                "renumbered swap {} and {}",
                i + 1,
                i + 2
            );
        }
    }

    #[test]
    fn checkpoint_sign_and_verify() -> Result<(), JcsError> {
        let key = signing_key_from_seed(&[7u8; 32]);
        let cp = Checkpoint::sign(&key, "chain1", 25, &"ab".repeat(32), 1_700_000_000_000)?;
        assert!(cp.verify_signature(&key.verifying_key()));
        let other = signing_key_from_seed(&[8u8; 32]);
        assert!(!cp.verify_signature(&other.verifying_key()));
        let mut forged = cp.clone();
        forged.head_hash = "cd".repeat(32);
        assert!(!forged.verify_signature(&key.verifying_key()));
        let mut witnessed = cp.clone();
        witnessed.witnesses.push(json!({"kind": "tsa"}));
        assert!(
            witnessed.verify_signature(&key.verifying_key()),
            "witnesses are unsigned"
        );
        Ok(())
    }
}
