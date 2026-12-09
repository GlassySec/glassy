//! The canary registry (Phase C, C9): `<data dir>/canaries.json`, in the
//! protected data directory, and the rules generated from it.

use std::path::Path;

use glassbox_core::canary::Canary;

const FILE: &str = "canaries.json";

/// The registered canaries (none if there's no registry).
pub fn load(root: &Path) -> Vec<Canary> {
    std::fs::read(root.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save(root: &Path, canaries: &[Canary]) -> std::io::Result<()> {
    let tmp = root.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(canaries)?)?;
    std::fs::rename(&tmp, root.join(FILE))
}

fn home() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|h| !h.is_empty())
}

/// The policy source with the canary rules appended (`None` when there's
/// neither a user policy nor a canary).
pub fn with_canaries(root: &Path, user: Option<String>) -> Option<String> {
    let canaries = load(root);
    if canaries.is_empty() {
        return user;
    }
    let rules = glassbox_core::canary::rules_toml(&canaries, home().as_deref());
    Some(format!("{}{rules}", user.unwrap_or_default()))
}
