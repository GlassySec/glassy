//! Managed installs (Phase C, C8b): `managed.toml` and a signed copy of the
//! organization's policy in a system directory that only an administrator
//! can change, written by `helmlock install --managed` (usually from an
//! MDM). When present, it pins the policy key and organization (a user's
//! `team.json` can't override them), keeps the org floor in force even if
//! the user deletes their cached copy or logs out, and can forbid pausing.
//!
//! The directory is fixed per OS. The hidden `--managed-dir` flag exists so
//! tests (and `install --managed --system-root`) can point at another
//! place; it's set from the command line, never from the environment, so
//! an agent can't redirect it through a project's settings.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

pub const FILE: &str = "managed.toml";

/// What an administrator pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Managed {
    /// The team server, e.g. `https://helmlock.example.com`.
    #[serde(default)]
    pub server: Option<String>,
    /// The organization id.
    #[serde(default)]
    pub org: Option<String>,
    /// The organization's policy key (hex Ed25519).
    #[serde(default)]
    pub policy_key: Option<String>,
    /// Whether `helmlock pause` may suspend enforcement (default: yes).
    #[serde(default = "yes")]
    pub allow_pause: bool,
}

fn yes() -> bool {
    true
}

// Not derived: a computer without `managed.toml` allows pausing.
impl Default for Managed {
    fn default() -> Self {
        Self {
            server: None,
            org: None,
            policy_key: None,
            allow_pause: true,
        }
    }
}

static OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

/// Use `dir` instead of the system directory (the hidden `--managed-dir`
/// flag; first call wins).
pub fn set_dir(dir: PathBuf) {
    let _ = OVERRIDE.set(dir);
}

/// The system directory for managed configuration on this OS.
pub fn system_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(r"C:\ProgramData")))
            .map(|p| p.join("helmlock"))
    } else if cfg!(target_os = "macos") {
        Some(PathBuf::from("/Library/Application Support/helmlock"))
    } else {
        Some(PathBuf::from("/etc/helmlock"))
    }
}

/// Where managed configuration is read from.
pub fn dir() -> Option<PathBuf> {
    OVERRIDE.get().cloned().or_else(system_dir)
}

/// `Ok(None)`: not a managed install. `Err`: `managed.toml` exists but is
/// unreadable or invalid (callers treat that as an integrity problem).
pub fn load() -> Result<Option<Managed>, String> {
    let Some(dir) = dir() else {
        return Ok(None);
    };
    load_from(&dir)
}

pub fn load_from(dir: &Path) -> Result<Option<Managed>, String> {
    let text = match std::fs::read_to_string(dir.join(FILE)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{FILE} is unreadable: {e}")),
    };
    let m: Managed = toml::from_str(&text).map_err(|e| format!("{FILE}: {e}"))?;
    if let Some(k) = &m.policy_key
        && helmlock_core::ledger::verifying_key_from_hex(k).is_none()
    {
        return Err(format!("{FILE}: policy_key isn't a valid key"));
    }
    Ok(Some(m))
}

/// The managed settings, ignoring a broken file (it is reported by
/// `doctor --managed`; the policy floor then comes from `team.json`).
pub fn current() -> Managed {
    load().ok().flatten().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_files_parse_strictly() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(load_from(tmp.path()), Ok(None));
        assert!(
            Managed::default().allow_pause,
            "unmanaged computers may pause"
        );
        let key = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        std::fs::write(
            tmp.path().join(FILE),
            format!("server = \"https://helmlock.example.test\"\norg = \"acme\"\npolicy_key = \"{key}\"\nallow_pause = false\n"),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let m = load_from(tmp.path()).ok().flatten().unwrap_or_default();
        assert_eq!(m.org.as_deref(), Some("acme"));
        assert!(!m.allow_pause);
        std::fs::write(tmp.path().join(FILE), "allow_paws = true\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(load_from(tmp.path()).is_err(), "unknown keys are refused");
        std::fs::write(tmp.path().join(FILE), "policy_key = \"zz\"\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(load_from(tmp.path()).is_err());
    }
}
