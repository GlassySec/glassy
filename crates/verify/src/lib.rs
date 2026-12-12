//! Verify a helmlock evidence bundle (`docs/evidence-format.md`) without
//! helmlock: only SHA-256, Ed25519 and JSON. The canonical JSON code (RFC
//! 8785) is the same file helmlock itself uses.
//!
//! What a successful verification shows:
//! - the manifest was signed by the bundle's device key, and every section
//!   is exactly what the manifest committed to;
//! - the ledger records form one unbroken chain (nothing edited, removed
//!   or reordered), ending at a checkpoint signed by the same key;
//! - every receipt is the raw bytes of a record in that chain, and every
//!   signed receipt's signature is valid.
//!
//! What it can't show: that the device key belongs to who you think it does
//! (compare its id out of band, or use the team server's anchored key), or
//! that a machine's owner didn't rewrite and re-sign everything before
//! exporting (see the threat model).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "../../core/src/jcs.rs"]
mod jcs;

pub const FORMAT: &str = "helmlock-evidence";
/// Format identifiers of earlier names, still accepted: bundles exported
/// before the rename keep verifying (docs/RENAMING.md).
pub const LEGACY_FORMATS: &[&str] = &["glassbox-evidence"];

/// What a valid bundle contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub key_id: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub records: usize,
    pub checkpoints: usize,
    pub receipts: usize,
    pub signed_receipts: usize,
    pub events: usize,
    pub sessions: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn canon(v: &Value) -> Result<String, String> {
    jcs::canonicalize(v).map_err(|e| format!("not canonicalizable: {e:?}"))
}

fn key_id(key: &VerifyingKey) -> String {
    sha256(key.as_bytes())[..16].to_owned()
}

fn verify_sig(key: &VerifyingKey, message: &str, sig_hex: &str) -> bool {
    let Some(bytes) = unhex(sig_hex) else {
        return false;
    };
    let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    key.verify(message.as_bytes(), &Signature::from_bytes(&arr))
        .is_ok()
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing `{k}`"))
}

/// Verify a parsed bundle.
pub fn verify(bundle: &Value) -> Result<Report, String> {
    let manifest = bundle.get("manifest").ok_or("no manifest")?;
    let format = manifest.get("format").and_then(Value::as_str);
    if !format.is_some_and(|f| f == FORMAT || LEGACY_FORMATS.contains(&f)) {
        return Err("not a helmlock evidence bundle".into());
    }
    if manifest.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported bundle version".into());
    }
    // 1. The manifest's signature, by the device key it names.
    let key_hex = s(manifest, "device_key")?;
    let key_bytes = unhex(key_hex).ok_or("bad device key")?;
    let key = <[u8; 32]>::try_from(key_bytes.as_slice())
        .ok()
        .and_then(|b| VerifyingKey::from_bytes(&b).ok())
        .ok_or("bad device key")?;
    let sig = bundle.get("signature").ok_or("no signature")?;
    if s(sig, "key_id")? != key_id(&key) {
        return Err("the signature names a different key".into());
    }
    if !verify_sig(&key, &canon(manifest)?, s(sig, "ed25519")?) {
        return Err("the manifest's signature is invalid".into());
    }
    // 2. Every section is what the manifest committed to.
    for name in ["ledger", "checkpoints", "receipts", "policies", "events"] {
        let section = bundle
            .get(name)
            .ok_or_else(|| format!("no `{name}` section"))?;
        let want = manifest["sections"][name]
            .as_str()
            .ok_or_else(|| format!("manifest lacks `{name}`"))?;
        if sha256(canon(section)?.as_bytes()) != want {
            return Err(format!("the `{name}` section was changed after signing"));
        }
    }
    // 3. The ledger: one unbroken chain.
    let chain = &manifest["chain"];
    let first_seq = chain["first_seq"]
        .as_u64()
        .ok_or("manifest lacks chain.first_seq")?;
    let last_seq = chain["last_seq"]
        .as_u64()
        .ok_or("manifest lacks chain.last_seq")?;
    let mut prev = s(chain, "first_prev_hash")?.to_owned();
    let mut expected = first_seq;
    let mut raws = BTreeSet::new();
    let mut events_in_chain = BTreeSet::new();
    let mut hash_at = std::collections::BTreeMap::new();
    let ledger = bundle["ledger"].as_array().ok_or("`ledger` isn't a list")?;
    for row in ledger {
        let seq = row["seq"].as_u64().ok_or("a record has no seq")?;
        if seq != expected {
            return Err(format!("record {expected} is missing (found {seq})"));
        }
        if s(row, "prev_hash")? != prev {
            return Err(format!("record {seq} doesn't link to the previous record"));
        }
        let record = s(row, "record")?;
        let parsed: Value =
            serde_json::from_str(record).map_err(|_| format!("record {seq} isn't JSON"))?;
        if canon(&parsed)? != record {
            return Err(format!("record {seq} isn't canonical"));
        }
        if parsed["seq"].as_u64() != Some(seq) {
            return Err(format!("record {seq} claims another sequence number"));
        }
        let hash = sha256(format!("{record}{prev}").as_bytes());
        if hash != s(row, "hash")? {
            return Err(format!("record {seq} was modified"));
        }
        if let Some(r) = parsed["raw"].as_str() {
            raws.insert(r.to_owned());
        }
        for e in parsed["events"].as_array().into_iter().flatten() {
            if let Some(e) = e.as_str() {
                events_in_chain.insert(e.to_owned());
            }
        }
        hash_at.insert(seq, hash.clone());
        prev = hash;
        expected += 1;
    }
    if expected != last_seq + 1 {
        return Err(format!(
            "the chain ends at {} but the manifest says {last_seq}",
            expected - 1
        ));
    }
    // 4. Signed checkpoints, one of them at the end of the chain.
    let checkpoints = bundle["checkpoints"]
        .as_array()
        .ok_or("`checkpoints` isn't a list")?;
    let mut covered = false;
    for cp in checkpoints {
        let signed = serde_json::json!({
            "v": cp["v"], "chain_id": cp["chain_id"], "seq": cp["seq"], "head_hash": cp["head_hash"],
            "count": cp["count"], "time": cp["time"], "key_id": cp["key_id"],
        });
        if s(cp, "key_id")? != key_id(&key) || !verify_sig(&key, &canon(&signed)?, s(cp, "sig")?) {
            return Err("a checkpoint's signature is invalid".into());
        }
        let seq = cp["seq"].as_u64().ok_or("a checkpoint has no seq")?;
        if let Some(h) = hash_at.get(&seq) {
            if Some(h.as_str()) != cp["head_hash"].as_str() {
                return Err(format!("checkpoint {seq} doesn't match the chain"));
            }
            covered |= seq == last_seq;
        }
    }
    if !covered {
        return Err("no signed checkpoint covers the end of the chain".into());
    }
    // 5. Receipts: raw records of this chain; signed ones verify.
    let receipts = bundle["receipts"]
        .as_array()
        .ok_or("`receipts` isn't a list")?;
    let mut signed_receipts = 0;
    for r in receipts {
        let line = r.as_str().ok_or("a receipt isn't a string")?;
        if !raws.contains(&sha256(line.as_bytes())) {
            return Err("a receipt isn't part of the chain".into());
        }
        let mut v: Value = serde_json::from_str(line).map_err(|_| "a receipt isn't JSON")?;
        if let Some(sig) = v.get("sig").cloned()
            && sig.is_object()
        {
            if let Value::Object(m) = &mut v {
                m.remove("sig");
                m.remove("v");
            }
            if s(&sig, "key_id")? != key_id(&key)
                || !verify_sig(&key, &canon(&v)?, s(&sig, "ed25519")?)
            {
                return Err("a receipt's signature is invalid".into());
            }
            signed_receipts += 1;
        }
    }
    // 6. Context events must come from records in the chain.
    let events = bundle["events"].as_array().ok_or("`events` isn't a list")?;
    for e in events {
        if !events_in_chain.contains(s(e, "id")?) {
            return Err("an event isn't from a record in the chain".into());
        }
    }
    Ok(Report {
        key_id: key_id(&key),
        first_seq,
        last_seq,
        records: ledger.len(),
        checkpoints: checkpoints.len(),
        receipts: receipts.len(),
        signed_receipts,
        events: events.len(),
        sessions: manifest["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect(),
    })
}
