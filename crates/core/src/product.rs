//! The product name lives here and only here (plus package metadata), so the
//! project is easy to rename.

/// Human-facing product name and binary name.
pub const NAME: &str = "glassbox";

/// Name of the published package (crates.io and npm). The command stays
/// [`NAME`]; the bare name was taken on both registries (DECISIONS.md).
pub const PACKAGE_NAME: &str = "glassbox-agent";

/// The working name before the rename (DECISIONS.md). Still recognized where
/// old installs leave traces: hook commands in Claude Code settings and the
/// old data directory.
pub const LEGACY_NAME: &str = "blackbox";

/// Reverse-DNS qualifier and organization used for the platform data dir
/// (see `directories::ProjectDirs::from`).
pub const QUALIFIER: &str = "dev";
pub const ORGANIZATION: &str = "glassbox";

/// Environment variable that overrides the data directory (tests, demo, CI).
pub const DATA_DIR_ENV: &str = "GLASSBOX_DATA_DIR";

/// Optional override for the Claude Code directory the importer reads
/// (`<dir>/projects/**/*.jsonl`). The default is the normal Claude Code
/// directory: `~/.claude` on macOS and Linux, `%USERPROFILE%\.claude` on Windows.
pub const CLAUDE_DIR_ENV: &str = "GLASSBOX_CLAUDE_DIR";

/// Version of this build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
