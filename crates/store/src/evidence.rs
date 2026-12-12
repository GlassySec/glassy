//! Evidence bundles (Phase C, C9): one signed JSON file that proves what
//! helmlock recorded for a session or a time range, verifiable offline by
//! `helmlock-verify` or `verify.html` without a helmlock install. The format
//! is `docs/evidence-format.md`.
//!
//! A bundle carries a **contiguous** run of ledger records, from the first
//! record in scope up to a signed checkpoint at or after the last one, so
//! deletion, reordering, editing and truncation all show. Receipts are
//! included as their raw spool lines: each must hash to a record in that
//! run, and `ask`/`block`/approval receipts also carry their own signature.

use ed25519_dalek::{Signer, SigningKey};
use helmlock_core::ids::sha256_hex;
use helmlock_core::jcs;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::Error;

pub const FORMAT: &str = "helmlock-evidence";
pub const VERSION: u64 = 1;

/// What a bundle covers.
#[derive(Debug, Clone)]
pub enum Scope {
    Session(String),
    Range { from: i64, to: i64 },
}

fn section_hash(v: &Value) -> Result<String, Error> {
    let c = jcs::canonicalize(v).map_err(|e| Error::Ledger(e.to_string()))?;
    Ok(sha256_hex(c.as_bytes()))
}

/// Build and sign a bundle. Needs a checkpoint at or after the scope's last
/// record (`Store::force_checkpoint` first).
pub fn build(conn: &Connection, key: &SigningKey, scope: &Scope, now: i64) -> Result<Value, Error> {
    // The ledger seqs in scope.
    let (lo, hi): (Option<i64>, Option<i64>) = match scope {
        Scope::Session(id) => conn.query_row(
            "SELECT min(seq), max(seq) FROM ledger WHERE json_extract(record, '$.session') = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
        Scope::Range { from, to } => conn.query_row(
            "SELECT min(seq), max(seq) FROM ledger WHERE ts BETWEEN ?1 AND ?2",
            params![from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
    };
    let (Some(lo), Some(hi)) = (lo, hi) else {
        return Err(Error::Ledger("nothing was recorded in that scope".into()));
    };
    // Extend to the first checkpoint at or after `hi`.
    let cover: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, body FROM checkpoints WHERE seq >= ?1 ORDER BY seq LIMIT 1",
            [hi],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((end, _)) = cover else {
        return Err(Error::Ledger(
            "no signed checkpoint covers the end of that scope yet".into(),
        ));
    };
    let mut ledger = Vec::new();
    let mut raws = std::collections::BTreeSet::new();
    let mut event_ids = std::collections::BTreeSet::new();
    let mut sessions = std::collections::BTreeSet::new();
    {
        let mut s = conn.prepare("SELECT seq, record, prev_hash, hash FROM ledger WHERE seq BETWEEN ?1 AND ?2 ORDER BY seq")?;
        let rows = s.query_map(params![lo, end], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (seq, record, prev, hash) = row?;
            if let Ok(rec) = serde_json::from_str::<Value>(&record) {
                if let Some(r) = rec["raw"].as_str() {
                    raws.insert(r.to_owned());
                }
                for e in rec["events"].as_array().into_iter().flatten() {
                    if let Some(e) = e.as_str() {
                        event_ids.insert(e.to_owned());
                    }
                }
                if let Some(s) = rec["session"].as_str() {
                    sessions.insert(s.to_owned());
                }
            }
            ledger.push(json!({ "seq": seq, "record": record, "prev_hash": prev, "hash": hash }));
        }
    }
    let first_prev = ledger
        .first()
        .and_then(|r| r["prev_hash"].as_str())
        .unwrap_or_default()
        .to_owned();
    let checkpoints: Vec<Value> = conn
        .prepare("SELECT body FROM checkpoints WHERE seq BETWEEN ?1 AND ?2 ORDER BY seq")?
        .query_map(params![lo, end], |r| r.get::<_, String>(0))?
        .filter_map(|b| b.ok().and_then(|b| serde_json::from_str(&b).ok()))
        .collect();
    // Receipts in the run: their raw spool lines (from the blob store).
    let mut receipts = Vec::new();
    for raw in &raws {
        if let Some(bytes) = crate::ingest::read_blob(conn, raw)?
            && let Ok(text) = String::from_utf8(bytes)
            && helmlock_core::policy::Receipt::from_line(text.as_bytes()).is_some()
        {
            receipts.push(Value::String(text));
        }
    }
    // Policies the receipts were decided under (fingerprints; the text when
    // it's the current policy, since older texts aren't kept).
    let mut fingerprints = std::collections::BTreeSet::new();
    for r in &receipts {
        if let Some(fp) = serde_json::from_str::<Value>(r.as_str().unwrap_or(""))
            .ok()
            .and_then(|v| v["policy"]["fingerprint"].as_str().map(str::to_owned))
        {
            fingerprints.insert(fp);
        }
    }
    let policies: Vec<Value> = fingerprints
        .into_iter()
        .map(|fp| json!({ "fingerprint": fp }))
        .collect();
    // Redacted events, for context (not part of what's proven).
    let mut events = Vec::new();
    {
        let mut s = conn.prepare(
            "SELECT id, session_id, ts, kind, tool_name, text_preview, input_preview, risk_max FROM events WHERE id = ?1",
        )?;
        for id in &event_ids {
            if let Ok(e) = s.query_row([id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "session_id": r.get::<_, String>(1)?,
                    "ts": r.get::<_, i64>(2)?,
                    "kind": r.get::<_, String>(3)?,
                    "tool_name": r.get::<_, Option<String>>(4)?,
                    "text": r.get::<_, Option<String>>(5)?,
                    "input": r.get::<_, Option<String>>(6)?,
                    "risk_max": r.get::<_, i64>(7)?,
                }))
            }) {
                events.push(e);
            }
        }
    }
    let ledger = Value::Array(ledger);
    let checkpoints = Value::Array(checkpoints);
    let receipts = Value::Array(receipts);
    let policies = Value::Array(policies);
    let events = Value::Array(events);
    let public = hex::encode(key.verifying_key().as_bytes());
    let manifest = json!({
        "format": FORMAT,
        "version": VERSION,
        "created": now,
        "scope": match scope {
            Scope::Session(id) => json!({ "session": id }),
            Scope::Range { from, to } => json!({ "from": from, "to": to }),
        },
        "product_version": helmlock_core::product::VERSION,
        "device_key": public,
        "chain": { "first_seq": lo, "last_seq": end, "first_prev_hash": first_prev },
        "sessions": sessions.into_iter().collect::<Vec<_>>(),
        "counts": {
            "records": ledger.as_array().map_or(0, Vec::len),
            "checkpoints": checkpoints.as_array().map_or(0, Vec::len),
            "receipts": receipts.as_array().map_or(0, Vec::len),
            "events": events.as_array().map_or(0, Vec::len),
        },
        "sections": {
            "ledger": section_hash(&ledger)?,
            "checkpoints": section_hash(&checkpoints)?,
            "receipts": section_hash(&receipts)?,
            "policies": section_hash(&policies)?,
            "events": section_hash(&events)?,
        },
    });
    let signed = jcs::canonicalize(&manifest).map_err(|e| Error::Ledger(e.to_string()))?;
    let sig = key.sign(signed.as_bytes());
    Ok(json!({
        "manifest": manifest,
        "signature": {
            "key_id": helmlock_core::ledger::key_id(&key.verifying_key()),
            "ed25519": hex::encode(sig.to_bytes()),
        },
        "ledger": ledger,
        "checkpoints": checkpoints,
        "receipts": receipts,
        "policies": policies,
        "events": events,
        "public_keys": { "device": public },
    }))
}
