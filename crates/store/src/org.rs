//! The organization's cached signed policy (Phase C, C8a):
//! `org-policy.json`, written by sync after its signature verified, and
//! the key pinned at `glassbox login` (`team.json`).
//!
//! On a managed install (C8b) the key and organization come from
//! `managed.toml` instead, and a copy of the policy in the managed
//! directory keeps the floor in force even if the user's copy is deleted.

use std::path::{Path, PathBuf};

use glassbox_core::org_policy::OrgPolicy;

pub const FILE: &str = "org-policy.json";

fn team_json(root: &Path) -> Option<serde_json::Value> {
    std::fs::read(root.join("team.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
}

/// The policy key in force: the managed pin, else the one pinned at login.
pub fn pinned_key(root: &Path) -> Option<String> {
    if let Some(k) = crate::managed::current().policy_key {
        return Some(k);
    }
    team_json(root)
        .and_then(|v| v["policy_key"].as_str().map(str::to_owned))
        .filter(|k| !k.is_empty())
}

/// The organization this computer belongs to: managed, else logged in.
fn team_org(root: &Path) -> Option<String> {
    crate::managed::current().org.or_else(|| {
        team_json(root)
            .and_then(|v| v["org"].as_str().map(str::to_owned))
            .filter(|o| !o.is_empty())
    })
}

/// Where cached policies may be: the user's data directory, and the
/// managed directory.
fn candidates(root: &Path) -> Vec<PathBuf> {
    let mut c = vec![root.join(FILE)];
    if let Some(d) = crate::managed::dir() {
        c.push(d.join(FILE));
    }
    c
}

/// `Ok(None)`: no org policy. `Err`: one is cached but none verifies.
/// With several verified copies, the newest version wins.
pub fn load(root: &Path) -> Result<Option<OrgPolicy>, String> {
    let mut best: Option<OrgPolicy> = None;
    let mut error = None;
    for path in candidates(root) {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        match check(root, &bytes) {
            Ok(doc) => {
                if best.as_ref().is_none_or(|b| doc.version > b.version) {
                    best = Some(doc);
                }
            }
            Err(e) => error = Some(e),
        }
    }
    match (best, error) {
        (Some(doc), _) => Ok(Some(doc)),
        (None, Some(e)) => Err(e),
        (None, None) => Ok(None),
    }
}

fn check(root: &Path, bytes: &[u8]) -> Result<OrgPolicy, String> {
    let doc: OrgPolicy = serde_json::from_slice(bytes).map_err(|e| format!("unreadable: {e}"))?;
    let key = pinned_key(root).ok_or("no policy key is pinned (log in again)")?;
    if team_org(root).is_some_and(|o| o != doc.org) {
        return Err(format!("it is for another organization ({})", doc.org));
    }
    if doc.verify(&key) {
        Ok(doc)
    } else {
        Err("its signature doesn't match the pinned key".into())
    }
}

/// Save a policy that verified (sync) to the user's copy; refuses an older
/// version than the one in force.
pub fn save(root: &Path, doc: &OrgPolicy) -> std::io::Result<bool> {
    if let Ok(Some(current)) = load(root)
        && current.version >= doc.version
    {
        return Ok(false);
    }
    write(&root.join(FILE), doc)?;
    Ok(true)
}

/// Write a policy document atomically (sync, and `install --managed`).
pub fn write(path: &Path, doc: &OrgPolicy) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(doc)?)?;
    std::fs::rename(&tmp, path)
}
