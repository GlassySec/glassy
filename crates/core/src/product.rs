//! The product name lives here and only here (plus package metadata), so the
//! project is easy to rename.

/// Human-facing product name and binary name.
pub const NAME: &str = "blackbox";

/// Reverse-DNS qualifier and organization used for the platform data dir
/// (see `directories::ProjectDirs::from`).
pub const QUALIFIER: &str = "dev";
pub const ORGANIZATION: &str = "blackbox";

/// Environment variable that overrides the data directory (tests, demo, CI).
pub const DATA_DIR_ENV: &str = "BLACKBOX_DATA_DIR";

/// Optional override for the Claude Code directory the importer reads
/// (`<dir>/projects/**/*.jsonl`). The default is the normal Claude Code
/// directory: `~/.claude` on macOS and Linux, `%USERPROFILE%\.claude` on Windows.
pub const CLAUDE_DIR_ENV: &str = "BLACKBOX_CLAUDE_DIR";

/// Version of this build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
