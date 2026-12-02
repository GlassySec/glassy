//! Where blackbox keeps its data, and keeping it private.
//!
//! Default location (via the `directories` crate, `data_local_dir`):
//! - Linux:   `$XDG_DATA_HOME/blackbox` (usually `~/.local/share/blackbox`)
//! - macOS:   `~/Library/Application Support/dev.blackbox.blackbox`
//! - Windows: `%LOCALAPPDATA%\blackbox\blackbox\data`
//!
//! Override with the `BLACKBOX_DATA_DIR` environment variable.
//!
//! Permissions: the directory is restricted to the current user on every OS —
//! mode 0700 (files 0600) on Unix, and on Windows a protected ACL (inheritance
//! removed) granting full control only to the current user's SID.

use std::io;
use std::path::{Path, PathBuf};

use blackbox_core::product;

use crate::Error;

/// File name of the checkpoint signing key, next to the database.
pub const SIGNING_KEY_FILE: &str = "checkpoint-signing.key";

/// The blackbox data directory and the well-known files inside it.
#[derive(Debug, Clone)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// Resolve the data dir from `BLACKBOX_DATA_DIR` or the platform default.
    pub fn resolve() -> Result<Self, Error> {
        if let Some(dir) = std::env::var_os(product::DATA_DIR_ENV).filter(|v| !v.is_empty()) {
            return Ok(Self::at(PathBuf::from(dir)));
        }
        let dirs = directories::ProjectDirs::from(
            product::QUALIFIER,
            product::ORGANIZATION,
            product::NAME,
        )
        .ok_or(Error::NoDataDir)?;
        Ok(Self::at(dirs.data_local_dir().to_path_buf()))
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// SQLite database (WAL mode adds `-wal` and `-shm` siblings).
    pub fn db_path(&self) -> PathBuf {
        self.root.join("blackbox.db")
    }

    /// Ed25519 checkpoint signing key (milestone 5).
    pub fn signing_key_path(&self) -> PathBuf {
        self.root.join(SIGNING_KEY_FILE)
    }

    /// Hook spool: one append-only JSONL file per session (milestone 8).
    pub fn spool_dir(&self) -> PathBuf {
        self.root.join("spool")
    }

    /// Create the directory tree (if needed) and restrict it to the current
    /// user.
    pub fn ensure(&self) -> Result<(), Error> {
        std::fs::create_dir_all(&self.root)?;
        restrict_dir(&self.root)?;
        let spool = self.spool_dir();
        std::fs::create_dir_all(&spool)?;
        restrict_dir(&spool)?;
        Ok(())
    }
}

/// Restrict a directory to the current user.
#[cfg(unix)]
pub fn restrict_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Restrict a file to the current user.
#[cfg(unix)]
pub fn restrict_file(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// Restrict a directory to the current user: remove inherited ACEs and grant
/// full control to the current user's SID only, inherited by new children.
///
/// Uses the built-in `icacls` and `whoami` tools rather than raw Win32 calls,
/// which keeps `#![forbid(unsafe_code)]` and avoids a large dependency.
#[cfg(windows)]
pub fn restrict_dir(path: &Path) -> io::Result<()> {
    windows_acl::restrict(path, true)
}

#[cfg(windows)]
pub fn restrict_file(path: &Path) -> io::Result<()> {
    windows_acl::restrict(path, false)
}

#[cfg(windows)]
mod windows_acl {
    use std::io;
    use std::path::Path;
    use std::process::Command;
    use std::sync::OnceLock;

    /// The current user's SID, e.g. `S-1-5-21-…`.
    fn current_user_sid() -> io::Result<String> {
        static SID: OnceLock<Result<String, String>> = OnceLock::new();
        SID.get_or_init(|| {
            let out = Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err("whoami /user failed".to_owned());
            }
            // Output: "machine\user","S-1-5-21-..."
            let text = String::from_utf8_lossy(&out.stdout);
            text.trim()
                .rsplit(',')
                .next()
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| s.starts_with("S-1-"))
                .ok_or_else(|| "could not parse SID from whoami".to_owned())
        })
        .clone()
        .map_err(io::Error::other)
    }

    pub fn restrict(path: &Path, is_dir: bool) -> io::Result<()> {
        let sid = current_user_sid()?;
        let grant = if is_dir {
            format!("*{sid}:(OI)(CI)F")
        } else {
            format!("*{sid}:F")
        };
        let mut cmd = Command::new("icacls");
        cmd.arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(grant)
            .arg("/Q");
        if is_dir {
            cmd.arg("/T"); // apply to anything already inside
        }
        let out = cmd.output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "icacls failed on {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_creates_tree() -> Result<(), Error> {
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("bb"));
        dd.ensure()?;
        assert!(dd.root().is_dir());
        assert!(dd.spool_dir().is_dir());
        // idempotent
        dd.ensure()?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_dir_is_0700() -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("bb"));
        dd.ensure()?;
        let mode = std::fs::metadata(dd.root())?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_is_protected_and_single_user() -> Result<(), Error> {
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("bb"));
        dd.ensure()?;
        let out = std::process::Command::new("icacls")
            .arg(dd.root())
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        // Exactly one ACE line for the directory (the current user), and no
        // inherited "(I)" entries.
        let aces: Vec<&str> = text.lines().filter(|l| l.contains(":(")).collect();
        assert_eq!(aces.len(), 1, "unexpected ACL: {text}");
        assert!(!aces[0].contains("(I)"), "ACE is inherited: {text}");
        Ok(())
    }
}
