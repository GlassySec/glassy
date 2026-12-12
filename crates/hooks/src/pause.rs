//! `helmlock pause` / `resume`: suspend enforcement of rules for a bounded
//! time. Recording continues, and receipts say "would have … (paused)".
//!
//! The pause file carries its expiry and a MAC under a private state key,
//! so a plain file write can't fake or extend a pause. (C4's self-protection
//! stops the agent from reading the key or running `pause`.)

use std::path::{Path, PathBuf};
use std::time::Duration;

use helmlock_core::ids::hmac_sha256;
use helmlock_core::policy::{IntegrityReceipt, Receipt};
use serde::{Deserialize, Serialize};

use crate::{HookError, append_receipt, random_hex};

/// Longest pause.
pub const MAX_PAUSE: Duration = Duration::from_secs(24 * 3600);
/// Default pause.
pub const DEFAULT_PAUSE: Duration = Duration::from_secs(3600);

/// An active pause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pause {
    pub since: i64,
    pub until: i64,
    pub reason: String,
}

#[derive(Serialize, Deserialize)]
struct PauseFile {
    since: i64,
    until: i64,
    reason: String,
    mac: String,
}

fn key_path(root: &Path, name: &str) -> PathBuf {
    root.join("keys").join(name)
}

fn pause_path(root: &Path) -> PathBuf {
    root.join("pause.json")
}

/// The state MAC key, created (owner-only) on first use.
pub(crate) fn state_key(root: &Path, create: bool) -> Result<Option<[u8; 32]>, HookError> {
    private_key(root, "state.key", create)
}

/// A 32-byte private key in `<data dir>/keys/<name>`, created (owner-only)
/// on first use when `create`.
pub fn private_key(root: &Path, name: &str, create: bool) -> Result<Option<[u8; 32]>, HookError> {
    let path = key_path(root, name);
    if !path.exists() {
        if !create {
            return Ok(None);
        }
        let dir = root.join("keys");
        std::fs::create_dir_all(&dir)?;
        helmlock_store::paths::restrict_dir(&dir)?;
        // Write a complete key under a temporary name, then link it into
        // place: linking fails if another process got there first, and nobody
        // ever reads a half-written key.
        let tmp = dir.join(format!("{name}.{}.tmp", random_hex(6)?));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        helmlock_store::paths::restrict_file(&tmp)?;
        std::io::Write::write_all(&mut f, random_hex(32)?.as_bytes())?;
        drop(f);
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            // No hard links on this file system: rename, unless it appeared.
            Err(_) if !path.exists() => std::fs::rename(&tmp, &path)?,
            Err(_) => {}
        }
        let _ = std::fs::remove_file(&tmp);
    }
    let text = std::fs::read_to_string(&path)?;
    let bytes = hex::decode(text.trim()).map_err(|_| HookError::BadState("state key"))?;
    Ok(Some(
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| HookError::BadState("state key"))?,
    ))
}

fn mac(key: &[u8; 32], since: i64, until: i64, reason: &str) -> String {
    hex::encode(hmac_sha256(
        key,
        // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
        format!("glassbox-pause\0{since}\0{until}\0{reason}").as_bytes(),
    ))
}

/// The active pause, if any. An expired, missing, or tampered pause file
/// means "not paused".
pub fn active(root: &Path, now: i64) -> Option<Pause> {
    let key = state_key(root, false).ok().flatten()?;
    let text = std::fs::read_to_string(pause_path(root)).ok()?;
    let f: PauseFile = serde_json::from_str(&text).ok()?;
    let ok = helmlock_core::ids::sha256_hex(mac(&key, f.since, f.until, &f.reason).as_bytes())
        == helmlock_core::ids::sha256_hex(f.mac.as_bytes());
    (ok && now < f.until && f.until - f.since <= MAX_PAUSE.as_millis() as i64).then_some(Pause {
        since: f.since,
        until: f.until,
        reason: f.reason,
    })
}

/// Pause enforcement for `duration` (capped at 24 hours). Writes an
/// integrity receipt.
pub fn start(root: &Path, now: i64, duration: Duration, reason: &str) -> Result<Pause, HookError> {
    let duration = duration.min(MAX_PAUSE);
    let reason: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let key = state_key(root, true)?.ok_or(HookError::BadState("state key"))?;
    let until = now.saturating_add(duration.as_millis() as i64);
    let file = PauseFile {
        since: now,
        until,
        mac: mac(&key, now, until, &reason),
        reason: reason.clone(),
    };
    let tmp = root.join("pause.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&file)?)?;
    std::fs::rename(&tmp, pause_path(root))?;
    append_receipt(
        root,
        crate::INTEGRITY_SPOOL,
        &Receipt::Integrity(IntegrityReceipt {
            id: format!("int_{}", random_hex(12)?),
            time: now,
            kind: "pause".into(),
            agent: None,
            session: None,
            detail: format!(
                "enforcement paused for {} min{}",
                duration.as_secs() / 60,
                if reason.is_empty() {
                    String::new()
                } else {
                    format!(": {reason}")
                }
            ),
        }),
    )?;
    Ok(Pause {
        since: now,
        until,
        reason,
    })
}

/// End a pause early. Returns whether one was active.
pub fn resume(root: &Path, now: i64) -> Result<bool, HookError> {
    let was = active(root, now).is_some();
    match std::fs::remove_file(pause_path(root)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if was {
        append_receipt(
            root,
            crate::INTEGRITY_SPOOL,
            &Receipt::Integrity(IntegrityReceipt {
                id: format!("int_{}", random_hex(12)?),
                time: now,
                kind: "resume".into(),
                agent: None,
                session: None,
                detail: "enforcement resumed".into(),
            }),
        )?;
    }
    Ok(was)
}
