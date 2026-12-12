//! Where helmlock keeps its data, and keeping it private.
//!
//! Default location (via the `directories` crate, `data_local_dir`):
//! - Linux:   `$XDG_DATA_HOME/helmlock` (usually `~/.local/share/helmlock`)
//! - macOS:   `~/Library/Application Support/dev.helmlock.helmlock`
//! - Windows: `%LOCALAPPDATA%\helmlock\helmlock\data`
//!
//! Override with the `HELMLOCK_DATA_DIR` environment variable.
//!
//! Permissions: the directory is restricted to the current user on every OS —
//! mode 0700 (files 0600) on Unix, and on Windows a protected ACL (inheritance
//! removed) granting full control only to the current user's SID.

use std::io;
use std::path::{Path, PathBuf};

use helmlock_core::product;

use crate::Error;

/// File name of the checkpoint signing key, next to the database.
pub const SIGNING_KEY_FILE: &str = "checkpoint-signing.key";

/// Optional user risk rules, next to the database (see `crates/core/rules/default.toml`).
pub const RULES_FILE: &str = "rules.toml";

/// The helmlock data directory and the well-known files inside it.
#[derive(Debug, Clone)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// Resolve the data dir from `HELMLOCK_DATA_DIR` or the platform default.
    pub fn resolve() -> Result<Self, Error> {
        if let Some(dir) = product::env_var_os(product::DATA_DIR_ENV) {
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

    /// Where the default data directory was under an earlier name (glassbox,
    /// then blackbox), if this isn't an explicit override and such a
    /// directory still exists while the new one doesn't. Never moved
    /// automatically: it holds the signing key (docs/RENAMING.md).
    pub fn legacy_to_migrate(&self) -> Option<PathBuf> {
        if product::env_var_os(product::DATA_DIR_ENV).is_some() || self.root.exists() {
            return None;
        }
        product::LEGACY_NAMES.iter().find_map(|name| {
            let old = directories::ProjectDirs::from(product::QUALIFIER, name, name)?
                .data_local_dir()
                .to_path_buf();
            (old != self.root && Self::at(old.clone()).existing_db().is_some()).then_some(old)
        })
    }

    /// Default data directories of earlier names that still exist on this
    /// machine. Self-protection keeps agents out of them too: they may hold
    /// an old signing key and history (docs/RENAMING.md).
    pub fn legacy_dirs() -> Vec<PathBuf> {
        product::LEGACY_NAMES
            .iter()
            .filter_map(|name| directories::ProjectDirs::from(product::QUALIFIER, name, name))
            .map(|d| d.data_local_dir().to_path_buf())
            .filter(|p| p.exists())
            .collect()
    }

    /// The database file this directory already holds, under the current
    /// name or an earlier one.
    fn existing_db(&self) -> Option<PathBuf> {
        std::iter::once(product::NAME)
            .chain(product::LEGACY_NAMES.iter().copied())
            .map(|name| self.root.join(format!("{name}.db")))
            .find(|p| p.exists())
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The SQLite database (WAL mode adds `-wal` and `-shm` siblings). A
    /// directory carried over from an earlier name may still hold
    /// `glassbox.db` or `blackbox.db`; that file is used as is, so moving the
    /// folder is enough (docs/RENAMING.md).
    pub fn db_path(&self) -> PathBuf {
        self.existing_db()
            .unwrap_or_else(|| self.root.join(format!("{}.db", product::NAME)))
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

/// Restrict a directory to the current user: remove inherited ACEs, grant
/// full control to the current user's SID (inherited by new children), and
/// strip broad groups (Everyone, Users, …). Explicit SYSTEM and Administrators
/// entries, which Windows adds to new objects when nothing is inherited, are
/// left alone: both can take any file anyway (DECISIONS.md).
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
    pub(crate) fn current_user_sid() -> io::Result<String> {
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

    /// Make `path` private to the current user: a protected DACL (nothing
    /// inherited from above) with one full-control entry for the user.
    ///
    /// Directories get an inheritable entry `(OI)(CI)F`, so files created
    /// inside later (spool files, the WAL) are private too. Anything already
    /// inside is reset to inherit from the directory. This must NOT be done
    /// with `/T` and the directory's grant: files can't take inheritance
    /// flags, so `/inheritance:r` would strip their inherited entry and leave
    /// them with no access at all, not even for their owner.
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
        run(cmd, path)?;

        if is_dir && std::fs::read_dir(path)?.next().is_some() {
            // Existing contents: drop their own entries and inherit the
            // private one from this directory.
            let mut reset = Command::new("icacls");
            reset.arg(path.join("*")).args(["/reset", "/T", "/C", "/Q"]);
            run(reset, path)?;
        }

        // Broad principals that may be explicit entries on a pre-existing
        // directory: Everyone, Authenticated Users, Users, Guests, CREATOR OWNER.
        let mut strip = Command::new("icacls");
        strip.arg(path).arg("/remove");
        strip.args(BROAD_SIDS.iter().map(|s| format!("*{s}")));
        strip.arg("/Q");
        run(strip, path)
    }

    /// Well-known SIDs that must never have access to the data directory.
    pub(crate) const BROAD_SIDS: [&str; 5] = [
        "S-1-1-0",      // Everyone
        "S-1-5-11",     // Authenticated Users
        "S-1-5-32-545", // Users
        "S-1-5-32-546", // Guests
        "S-1-3-0",      // CREATOR OWNER
    ];

    fn run(mut cmd: Command, path: &Path) -> io::Result<()> {
        let out = cmd.output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "icacls failed on {}: {} {}",
                path.display(),
                String::from_utf8_lossy(&out.stdout).trim(),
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

    /// The directory's DACL in SDDL form, via `icacls /save` (UTF-16 output,
    /// SIDs not display names, so it works in any Windows language).
    #[cfg(windows)]
    fn sddl_of(path: &Path) -> Result<String, Error> {
        let tmp = tempfile::tempdir()?;
        let save = tmp.path().join("acl.txt");
        let out = std::process::Command::new("icacls")
            .arg(path)
            .arg("/save")
            .arg(&save)
            .output()?;
        assert!(out.status.success(), "icacls /save failed: {out:?}");
        let bytes = std::fs::read(&save)?;
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .filter(|u| *u != 0xFEFF)
            .collect();
        let text = String::from_utf16_lossy(&units);
        Ok(text
            .lines()
            .find(|l| l.contains("D:"))
            .unwrap_or_default()
            .trim()
            .to_owned())
    }

    /// Regression (Windows CI): files created inside the data directory after
    /// it was restricted (hook spool files, the WAL) must stay readable by
    /// their owner when the directory is restricted again on the next open,
    /// and files that existed before the first restriction too.
    #[cfg(windows)]
    #[test]
    fn restricting_again_keeps_existing_files_readable() -> Result<(), Error> {
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("bb"));
        std::fs::create_dir_all(dd.root())?;
        std::fs::write(dd.root().join("before.txt"), "old")?;
        dd.ensure()?;
        let spooled = dd.spool_dir().join("s-1.jsonl");
        std::fs::write(&spooled, "{}\n")?;
        dd.ensure()?;
        dd.ensure()?;
        assert_eq!(std::fs::read_to_string(&spooled)?, "{}\n");
        assert_eq!(
            std::fs::read_to_string(dd.root().join("before.txt"))?,
            "old"
        );
        // Still private.
        let sddl = sddl_of(&spooled)?;
        assert!(
            !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
            "{sddl}"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_is_protected_and_private() -> Result<(), Error> {
        let tmp = tempfile::tempdir()?;
        let dd = DataDir::at(tmp.path().join("bb"));
        dd.ensure()?;
        let me = windows_acl::current_user_sid()?;
        for path in [dd.root().to_path_buf(), dd.spool_dir()] {
            let sddl = sddl_of(&path)?;
            let dacl = &sddl[sddl.find("D:").unwrap_or(0) + 2..];
            // Protected: nothing is inherited from the parent.
            assert!(dacl.starts_with('P'), "DACL not protected: {sddl}");
            let aces: Vec<Vec<&str>> = dacl
                .split('(')
                .skip(1)
                .map(|a| a.split(')').next().unwrap_or("").split(';').collect())
                .collect();
            assert!(!aces.is_empty(), "no ACEs: {sddl}");
            let mut mine = false;
            for ace in &aces {
                // SDDL abbreviates the built-in Administrator account (RID 500)
                // to `LA`; that is still the current user (e.g. on CI runners).
                let is_me = |sid: &str| sid == me || (sid == "LA" && me.ends_with("-500"));
                // type;flags;rights;object;inherit-object;sid
                let (flags, rights, sid) = (ace[1], ace[2], ace[5]);
                assert!(!flags.contains("ID"), "inherited ACE {ace:?}: {sddl}");
                let allowed = is_me(sid) || ["SY", "BA", "S-1-5-18", "S-1-5-32-544"].contains(&sid);
                assert!(allowed, "unexpected principal {sid}: {sddl}");
                assert!(
                    !windows_acl::BROAD_SIDS.contains(&sid),
                    "broad group {sid}: {sddl}"
                );
                if is_me(sid) && ace[0] == "A" && rights == "FA" {
                    mine = true;
                }
            }
            assert!(mine, "current user lacks full control: {sddl}");
        }
        Ok(())
    }
}
