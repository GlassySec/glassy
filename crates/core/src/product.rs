//! The product name lives here and only here (plus package metadata), so the
//! project is easy to rename (docs/RENAMING.md).

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};

/// Human-facing product name and binary name.
pub const NAME: &str = "helmlock";

/// Name of the published package (crates.io and npm).
pub const PACKAGE_NAME: &str = "helmlock";

/// Earlier names, newest first. Still recognized where old installs leave
/// traces: hook commands in agent settings, the data directory and its
/// database file, environment variables (the newest only), and
/// self-protection of old data directories.
pub const LEGACY_NAMES: &[&str] = &["glassbox", "blackbox"];

/// The website, its docs and the repository.
pub const WEBSITE: &str = "https://helmlock.dev";
pub const DOCS_URL: &str = "https://helmlock.dev/docs";
pub const REPOSITORY: &str = "https://github.com/helmlock/helmlock";

/// Reverse-DNS qualifier and organization used for the platform data dir
/// (see `directories::ProjectDirs::from`).
pub const QUALIFIER: &str = "dev";
pub const ORGANIZATION: &str = "helmlock";

/// Prefix of every environment variable the product reads.
pub const ENV_PREFIX: &str = "HELMLOCK_";
/// The previous prefix, still accepted (with a deprecation warning).
pub const LEGACY_ENV_PREFIX: &str = "GLASSBOX_";

/// Environment variable that overrides the data directory (tests, demo, CI).
pub const DATA_DIR_ENV: &str = "HELMLOCK_DATA_DIR";

/// Optional override for the Claude Code directory the importer reads
/// (`<dir>/projects/**/*.jsonl`). The default is the normal Claude Code
/// directory: `~/.claude` on macOS and Linux, `%USERPROFILE%\.claude` on Windows.
pub const CLAUDE_DIR_ENV: &str = "HELMLOCK_CLAUDE_DIR";

/// Version of this build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The current name or an earlier one (a binary, hook command or process
/// name).
pub fn is_product_name(s: &str) -> bool {
    s == NAME || LEGACY_NAMES.contains(&s)
}

/// Whether lowercase text mentions the product under any of its names.
pub fn mentions_product(lower: &str) -> bool {
    lower.contains(NAME) || LEGACY_NAMES.iter().any(|n| lower.contains(n))
}

static QUIET: AtomicBool = AtomicBool::new(false);

/// Don't print deprecation warnings (the hook: its stderr can reach the
/// agent).
pub fn quiet_deprecations() {
    QUIET.store(true, Ordering::Relaxed);
}

/// The old name of a `HELMLOCK_*` variable (`GLASSBOX_*`), if it has one.
pub fn legacy_env_name(name: &str) -> Option<String> {
    name.strip_prefix(ENV_PREFIX)
        .map(|rest| format!("{LEGACY_ENV_PREFIX}{rest}"))
}

/// Read a `HELMLOCK_*` variable (empty counts as unset). If it isn't set but
/// its `GLASSBOX_*` name is, that value is used and a one-line deprecation
/// warning is printed to stderr (once per variable and process).
pub fn env_var_os(name: &str) -> Option<OsString> {
    if let Some(v) = std::env::var_os(name).filter(|v| !v.is_empty()) {
        return Some(v);
    }
    let old = legacy_env_name(name)?;
    let v = std::env::var_os(&old).filter(|v| !v.is_empty())?;
    warn_deprecated(&old, name);
    Some(v)
}

/// [`env_var_os`] as UTF-8 (a non-UTF-8 value counts as unset).
pub fn env_var(name: &str) -> Option<String> {
    env_var_os(name).and_then(|v| v.into_string().ok())
}

fn warn_deprecated(old: &str, new: &str) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    let first = WARNED
        .get_or_init(Default::default)
        .lock()
        .map(|mut w| w.insert(old.to_owned()))
        .unwrap_or(false);
    if first {
        eprintln!("{NAME}: {old} is deprecated; set {new} instead");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_names_map_one_to_one() {
        assert_eq!(
            legacy_env_name("HELMLOCK_DATA_DIR").as_deref(),
            Some("GLASSBOX_DATA_DIR")
        );
        assert_eq!(legacy_env_name("PATH"), None);
        assert_eq!(LEGACY_NAMES.first(), Some(&"glassbox"));
    }
}
