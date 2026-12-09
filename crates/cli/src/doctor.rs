//! `glassbox doctor`: is everything set up and healthy?

use std::path::Path;

use glassbox_store::{DataDir, Store};

use crate::install::{self, Target};
use crate::integrity::{self, HookState};
use crate::setup;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

pub struct Check {
    pub status: Status,
    pub what: String,
    /// What to do about it (for Warn/Fail).
    pub fix: Option<String>,
}

fn ok(what: impl Into<String>) -> Check {
    Check {
        status: Status::Ok,
        what: what.into(),
        fix: None,
    }
}
fn warn(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        status: Status::Warn,
        what: what.into(),
        fix: Some(fix.into()),
    }
}
fn fail(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        status: Status::Fail,
        what: what.into(),
        fix: Some(fix.into()),
    }
}

/// "3 min ago" style age.
pub fn ago(now: i64, then: i64) -> String {
    let s = (now - then).max(0) / 1000;
    match s {
        0..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86_399 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    mode(path).is_some_and(|m| m & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn data_dir_checks(dir: &DataDir, out: &mut Vec<Check>) {
    let root = dir.root();
    if !root.exists() {
        out.push(warn(
            format!("Data directory {} doesn't exist yet", root.display()),
            "Run `glassbox` or `glassbox import` to create it.",
        ));
        return;
    }
    #[cfg(unix)]
    {
        let private = [
            (root.to_path_buf(), 0o700),
            (dir.db_path(), 0o600),
            (dir.signing_key_path(), 0o600),
        ];
        let mut private_ok = true;
        for (p, want) in private {
            match mode(&p) {
                Some(m) if m & 0o077 != 0 => {
                    private_ok = false;
                    out.push(fail(
                        format!("{} is readable by other users (mode {m:o})", p.display()),
                        format!("chmod {want:o} {}", p.display()),
                    ));
                }
                _ => {}
            }
        }
        if private_ok {
            out.push(ok(format!("Data directory {} is private", root.display())));
        }
    }
    #[cfg(not(unix))]
    out.push(ok(format!(
        "Data directory {} (private ACL applied on creation; inspect with `icacls`)",
        root.display()
    )));
}

fn database_checks(dir: &DataDir, now: i64, out: &mut Vec<Check>) {
    if !dir.db_path().exists() {
        out.push(warn(
            "No database yet",
            "Run `glassbox` or `glassbox import`.",
        ));
        return;
    }
    let store = match Store::open_read_only(&dir.db_path()) {
        Ok(s) => s,
        Err(e) => {
            out.push(fail(
                format!("Database can't be opened: {e}"),
                "Run `glassbox import` (it upgrades the schema).",
            ));
            return;
        }
    };
    let (sessions, events) = (
        store.session_count().unwrap_or(0),
        store.event_count().unwrap_or(0),
    );
    out.push(ok(format!(
        "Database: {sessions} sessions, {events} events"
    )));
    let reasons: Vec<(String, i64)> = store
        .conn()
        .prepare("SELECT reason, count(*) FROM quarantine GROUP BY reason ORDER BY count(*) DESC LIMIT 5")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .unwrap_or_default();
    if !reasons.is_empty() {
        let total: i64 = store.quarantine_count().unwrap_or(0);
        let top = reasons
            .iter()
            .map(|(r, n)| format!("{n}× {r}"))
            .collect::<Vec<_>>()
            .join("; ");
        out.push(warn(
            format!("{total} events failed validation and were quarantined ({top})"),
            "Their raw records are kept and verified. Usually a corrupt or unusual transcript line; if it keeps happening, report the reason (not the content).",
        ));
    }
    let last: Vec<(String, i64)> = store
        .conn()
        .prepare("SELECT source, max(ts) FROM ledger GROUP BY source ORDER BY source")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .unwrap_or_default();
    if last.is_empty() {
        out.push(warn(
            "Nothing has been ingested yet",
            "Use Claude Code, then run `glassbox`.",
        ));
    }
    for (source, ts) in last {
        out.push(ok(format!("Last {source} data ingested {}", ago(now, ts))));
    }
}

fn transcript_checks(out: &mut Vec<Check>) {
    match glassbox_ingest::ClaudeCodeAdapter::from_env() {
        Some(a) if a.root().is_dir() => {
            let n = a.transcript_files().len();
            out.push(ok(format!(
                "Claude Code transcripts: {n} files in {}",
                a.root().display()
            )));
        }
        Some(a) => out.push(warn(
            format!("No Claude Code transcripts at {}", a.root().display()),
            "Use Claude Code at least once (or set GLASSBOX_CLAUDE_DIR).",
        )),
        None => out.push(warn(
            "Can't find your home directory",
            "Set GLASSBOX_CLAUDE_DIR.",
        )),
    }
}

/// The program a hook command runs: the quoted first word, or the first
/// word.
fn hook_program(cmd: &str) -> String {
    let cmd = cmd.trim();
    match cmd.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or("").to_owned(),
        None => cmd.split_whitespace().next().unwrap_or("").to_owned(),
    }
}

/// Claude Code's hook commands point at a binary that exists. (Whether
/// every event is hooked, and switched on, is `integrity_checks`.)
fn hook_checks(settings: Option<&Path>, exe: &Path, out: &mut Vec<Check>) {
    let Some(path) = settings else {
        out.push(warn(
            "Can't locate Claude Code settings",
            "Pass --settings to `glassbox setup claude-code`.",
        ));
        return;
    };
    let value = match setup::read_settings(path) {
        Ok(v) => v,
        Err(e) => {
            out.push(fail(
                e,
                "Fix the file's JSON (a backup may exist next to it).",
            ));
            return;
        }
    };
    let mut commands: Vec<String> = setup::EVENTS
        .iter()
        .flat_map(|(event, _)| {
            value["hooks"][event]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|e| e["hooks"].as_array().into_iter().flatten())
                .filter_map(|h| h["command"].as_str())
                .filter(|c| setup::is_glassbox_hook(c))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    if commands.is_empty() {
        out.push(warn(
            format!("The glassbox hook isn't installed ({})", path.display()),
            "Optional: `glassbox install` (or `glassbox setup claude-code`) makes live updates faster and lets policy decide before tool calls. Transcripts are imported either way.",
        ));
        return;
    }
    commands.sort();
    commands.dedup();
    for cmd in commands {
        let prog = hook_program(&cmd);
        let prog_path = Path::new(&prog);
        if !prog_path.is_absolute() {
            out.push(warn(
                format!("Hook command {cmd:?} relies on PATH"),
                "Run `glassbox install` to pin the full path.",
            ));
        } else if !is_executable(prog_path) {
            out.push(fail(
                format!("Hook points to {prog}, which doesn't exist or isn't executable"),
                "Run `glassbox doctor --fix` to point it at this binary.",
            ));
        } else if setup::simplify(prog_path) != setup::simplify(exe) {
            out.push(warn(
                format!("Hook runs {prog}, not this binary ({})", exe.display()),
                "Run `glassbox install` from the copy you want to use.",
            ));
        } else {
            out.push(ok(format!(
                "Hook command runs this binary ({})",
                exe.display()
            )));
        }
    }
}

/// Hook integrity per agent (Phase C, C4b): every event hooked, nothing
/// switching hooks off, entries as `install` would write them. Returns the
/// agents `doctor --fix` reinstalls.
pub fn integrity_checks(
    root: &Path,
    exe: &Path,
    cwd: Option<&Path>,
    claude_settings: Option<&Path>,
    out: &mut Vec<Check>,
) -> Vec<Target> {
    let recorded = integrity::load(root);
    let opts = install::hook_options();
    let mut fix = Vec::new();
    for t in Target::ALL {
        let default = install::config_file(t);
        let Some(cfg) = (match t {
            Target::ClaudeCode => claude_settings.map(Path::to_path_buf).or(default.clone()),
            _ => default.clone(),
        }) else {
            continue;
        };
        // Only the default file is recorded by `install` and watched.
        let is_default = default.as_deref() == Some(cfg.as_path());
        let watched = is_default && recorded.contains_key(t.name());
        let cmd = integrity::install_command(t, exe, root);
        let label = t.label();
        match integrity::state_of(t, &cfg, &cmd, &opts, cwd) {
            HookState::NotInstalled if watched => {
                out.push(fail(
                    format!(
                        "{label}: glassbox's hooks were removed from {}",
                        cfg.display()
                    ),
                    "Run `glassbox doctor --fix` (or `glassbox install`).",
                ));
                fix.push(t);
            }
            HookState::NotInstalled => {}
            HookState::Unreadable(e) => out.push(fail(
                format!("{label}: {e}"),
                "Fix the file (a backup may exist next to it), then `glassbox doctor --fix`.",
            )),
            HookState::Installed {
                missing,
                stale,
                off,
            } => {
                let mut fine = true;
                if !missing.is_empty() {
                    fine = false;
                    out.push(fail(
                        format!(
                            "{label}: glassbox's hook is missing for {} ({})",
                            missing.join(", "),
                            cfg.display()
                        ),
                        "Run `glassbox doctor --fix`.",
                    ));
                    fix.push(t);
                }
                if let Some((why, file)) = off {
                    fine = false;
                    out.push(fail(
                        format!(
                            "{label}: hooks are switched off: {why} in {}",
                            file.display()
                        ),
                        "Remove that setting (glassbox never changes it for you).",
                    ));
                }
                if !stale.is_empty() && missing.is_empty() {
                    fine = false;
                    out.push(warn(
                        format!(
                            "{label}: hook entries differ from what `glassbox install` writes now ({})",
                            stale.join(", ")
                        ),
                        "Run `glassbox doctor --fix` (another binary, an older install, or a policy that now blocks).",
                    ));
                    fix.push(t);
                }
                if fine {
                    out.push(ok(format!("{label}: hooks intact ({})", cfg.display())));
                }
                if is_default && !watched && fine {
                    out.push(warn(
                        format!("{label}: hooks aren't watched yet (installed by an older glassbox)"),
                        "Run `glassbox install` once to start watching them for removal (and, in Claude Code, for tool calls that skip them).",
                    ));
                }
            }
        }
    }
    fix
}

fn spool_checks(dir: &DataDir, out: &mut Vec<Check>) {
    let spool = glassbox_ingest::HookSpoolAdapter::new(dir.spool_dir());
    let files = spool.spool_files();
    if files.is_empty() {
        return;
    }
    let store = Store::open_read_only(&dir.db_path()).ok();
    let mut pending: u64 = 0;
    for f in &files {
        let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        let done = store
            .as_ref()
            .and_then(|s| s.cursor(&f.to_string_lossy()).ok().flatten())
            .map(|c| c.byte_offset)
            .unwrap_or(0);
        pending += size.saturating_sub(done);
    }
    if pending > 0 {
        out.push(warn(
            format!("{pending} bytes of hook data are waiting in the spool"),
            "They're imported the next time `glassbox` (or `glassbox import`) runs.",
        ));
    } else {
        out.push(ok(format!(
            "Hook spool: {} files, all imported",
            files.len()
        )));
    }
}

/// Other agents whose history glassbox will read (informational).
fn other_agent_checks(out: &mut Vec<Check>) {
    let names = crate::agents::OtherAgents::detect().names();
    out.push(ok(if names.is_empty() {
        "No Codex CLI, Gemini CLI or Cursor history found (that's fine if you don't use them)"
            .to_owned()
    } else {
        format!("Also recording: {}", names.join(", "))
    }));
}

/// Run every check. Returns the checks and the agents `--fix` would reinstall.
pub fn run(
    dir: &DataDir,
    settings: Option<&Path>,
    exe: &Path,
    now: i64,
    cwd: Option<&Path>,
) -> (Vec<Check>, Vec<Target>) {
    let mut out = Vec::new();
    data_dir_checks(dir, &mut out);
    database_checks(dir, now, &mut out);
    transcript_checks(&mut out);
    other_agent_checks(&mut out);
    hook_checks(settings, exe, &mut out);
    let fix = integrity_checks(dir.root(), exe, cwd, settings, &mut out);
    for (id, why) in crate::sinks::paused(dir.root()) {
        out.push(fail(
            format!("SIEM sink {id} is paused: {why}"),
            format!("Fix it in sinks.toml; delivery resumes when its settings change (`glassbox sinks test {id}`)."),
        ));
    }
    spool_checks(dir, &mut out);
    (out, fix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages() {
        assert_eq!(ago(10_000, 5_000), "5 s ago");
        assert_eq!(ago(3_600_000, 0), "1 h ago");
        assert_eq!(ago(0, 10), "0 s ago");
        assert_eq!(ago(3 * 86_400_000, 0), "3 days ago");
    }

    #[test]
    fn hook_checks_cover_missing_stale_and_current() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let exe = dir.path().join("glassbox");
        std::fs::write(&exe, "")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755))?;
        }
        let settings = dir.path().join("settings.json");
        let status = |out: &[Check]| out.iter().map(|c| c.status).collect::<Vec<_>>();

        let mut out = Vec::new();
        hook_checks(Some(&settings), &exe, &mut out);
        assert_eq!(
            status(&out),
            [Status::Warn],
            "not installed is only a warning"
        );

        let mut s = serde_json::json!({});
        let _ = setup::apply(&mut s, Some(&setup::hook_command(&exe)));
        std::fs::write(&settings, s.to_string())?;
        let mut out = Vec::new();
        hook_checks(Some(&settings), &exe, &mut out);
        assert_eq!(status(&out), [Status::Ok]);

        let mut s = serde_json::json!({});
        // Absolute on every OS (a bare `/…` path isn't absolute on Windows).
        let gone = dir.path().join("gone").join("glassbox");
        let _ = setup::apply(&mut s, Some(&format!("\"{}\" hook", gone.display())));
        std::fs::write(&settings, s.to_string())?;
        let mut out = Vec::new();
        hook_checks(Some(&settings), &exe, &mut out);
        assert_eq!(status(&out), [Status::Fail]);
        Ok(())
    }
    #[test]
    fn hook_program_reads_quoted_and_pinned_commands() {
        assert_eq!(
            hook_program("\"/opt/glass box/glassbox\" hook --data-dir \"/tmp/d\""),
            "/opt/glass box/glassbox"
        );
        assert_eq!(hook_program("glassbox hook --agent codex"), "glassbox");
    }
}
