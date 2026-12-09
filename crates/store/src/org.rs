//! The organization's cached signed policy (Phase C, C8a):
//! `org-policy.json`, written by sync after its signature verified, and
//! the key pinned at `glassbox login` (`team.json`).

use std::path::Path;

use glassbox_core::org_policy::OrgPolicy;

pub const FILE: &str = "org-policy.json";

/// The key pinned at login, if this computer is in a team.
pub fn pinned_key(root: &Path) -> Option<String> {
    std::fs::read(root.join("team.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["policy_key"].as_str().map(str::to_owned))
        .filter(|k| !k.is_empty())
}

/// The organization this computer is logged in to.
fn team_org(root: &Path) -> Option<String> {
    std::fs::read(root.join("team.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["org"].as_str().map(str::to_owned))
}

/// `Ok(None)`: no org policy. `Err`: one is cached but doesn't verify.
pub fn load(root: &Path) -> Result<Option<OrgPolicy>, String> {
    let Ok(bytes) = std::fs::read(root.join(FILE)) else {
        return Ok(None);
    };
    let doc: OrgPolicy = serde_json::from_slice(&bytes).map_err(|e| format!("unreadable: {e}"))?;
    let key = pinned_key(root).ok_or("no policy key is pinned (log in again)")?;
    if team_org(root).is_some_and(|o| o != doc.org) {
        return Err(format!("it is for another organization ({})", doc.org));
    }
    if doc.verify(&key) {
        Ok(Some(doc))
    } else {
        Err("its signature doesn't match the key pinned at login".into())
    }
}

/// Save a policy that verified (sync); refuses an older version.
pub fn save(root: &Path, doc: &OrgPolicy) -> std::io::Result<bool> {
    if let Ok(Some(current)) = load(root)
        && current.version >= doc.version
    {
        return Ok(false);
    }
    let tmp = root.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(doc)?)?;
    std::fs::rename(&tmp, root.join(FILE))?;
    Ok(true)
}
