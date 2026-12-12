//! `helmlock install`: put helmlock's hooks into each agent's own config
//! (Phase C, C1b), so policy decides before tool calls in every supported
//! agent. Claude Code uses `setup.rs` (unchanged rules: only our entries,
//! idempotent, backed up, atomic, refuses invalid JSON); the same rules
//! apply here.
//!
//! Config formats are from the agents' docs (checked 2026-12-06,
//! `docs/research/phase-c.md`) and still to be confirmed against the real
//! agents (a maintainer step in C1b).
//!
//! **Fail-closed switches** (D2): Codex `onFailure: "block"` and Cursor
//! `failClosed: true` are set on pre-tool hooks only once a rule asks or
//! blocks; while everything only observes they stay off, so a broken or
//! half-removed install can never block every tool call. Gemini CLI has no
//! such switch.

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use crate::setup::{HookOptions, Plan, is_helmlock_hook};

/// An agent `install` can configure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Target {
    #[value(name = "claude-code")]
    ClaudeCode,
    Codex,
    Cursor,
    #[value(name = "gemini-cli")]
    Gemini,
    #[value(name = "copilot-cli")]
    Copilot,
}

impl Target {
    pub const ALL: [Target; 5] = [
        Target::ClaudeCode,
        Target::Codex,
        Target::Cursor,
        Target::Gemini,
        Target::Copilot,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Target::ClaudeCode => "claude-code",
            Target::Codex => "codex",
            Target::Cursor => "cursor",
            Target::Gemini => "gemini-cli",
            Target::Copilot => "copilot-cli",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Target::ClaudeCode => "Claude Code",
            Target::Codex => "Codex CLI",
            Target::Cursor => "Cursor",
            Target::Gemini => "Gemini CLI",
            Target::Copilot => "Copilot CLI",
        }
    }
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

/// The agent's config directory (whose existence means "installed here").
pub fn config_dir(t: Target) -> Option<PathBuf> {
    match t {
        Target::ClaudeCode => {
            env_dir("CLAUDE_CONFIG_DIR").or_else(|| home().map(|h| h.join(".claude")))
        }
        Target::Codex => env_dir("CODEX_HOME").or_else(|| home().map(|h| h.join(".codex"))),
        Target::Cursor => {
            env_dir("CURSOR_CONFIG_DIR").or_else(|| home().map(|h| h.join(".cursor")))
        }
        Target::Gemini => env_dir("GEMINI_CLI_HOME")
            .or_else(home)
            .map(|h| h.join(".gemini")),
        Target::Copilot => env_dir("COPILOT_HOME").or_else(|| home().map(|h| h.join(".copilot"))),
    }
}

/// The file `install` edits.
pub fn config_file(t: Target) -> Option<PathBuf> {
    let dir = config_dir(t)?;
    Some(match t {
        Target::ClaudeCode => dir.join("settings.json"),
        Target::Codex | Target::Cursor => dir.join("hooks.json"),
        Target::Gemini => dir.join("settings.json"),
        // Copilot reads every file in `hooks/`: helmlock has its own.
        Target::Copilot => dir.join("hooks").join("helmlock.json"),
    })
}

/// The hook command for `t`: `"<exe>" hook --agent <name>` (Claude Code
/// keeps the plain form, which defaults to Claude Code).
pub fn command_for(exe_command: &str, t: Target) -> String {
    match t {
        Target::ClaudeCode => exe_command.to_owned(),
        other => format!("{exe_command} --agent {}", other.name()),
    }
}

/// [`command_for`] with the absolute data directory pinned, so an agent's
/// environment (`HELMLOCK_DATA_DIR` in a project's settings) can't point
/// the hook at another policy.
pub fn pinned_command(exe_command: &str, t: Target, data_dir: &std::path::Path) -> String {
    format!(
        "{} --data-dir \"{}\"",
        command_for(exe_command, t),
        data_dir.display()
    )
}

/// Seconds an agent allows the hook; helmlock decides within 2 s.
pub const TIMEOUT_SECS: u64 = 10;

/// Pre-tool events (those that enforce) per agent; the rest only record.
pub fn events(t: Target) -> &'static [(&'static str, bool)] {
    match t {
        // Claude Code is handled by setup::apply.
        Target::ClaudeCode => &[],
        Target::Codex => &[
            ("PreToolUse", true),
            ("PostToolUse", false),
            ("UserPromptSubmit", false),
        ],
        Target::Cursor => &[
            ("preToolUse", true),
            ("beforeShellExecution", true),
            ("beforeMCPExecution", true),
            ("beforeReadFile", true),
            ("postToolUse", false),
            ("beforeSubmitPrompt", false),
        ],
        Target::Gemini => &[
            ("BeforeTool", true),
            ("AfterTool", false),
            ("BeforeAgent", false),
        ],
        // The PascalCase aliases take Claude-style payloads.
        Target::Copilot => &[
            ("PreToolUse", true),
            ("PostToolUse", false),
            ("PostToolUseFailure", false),
            ("UserPromptSubmit", false),
            ("SessionStart", false),
            ("SessionEnd", false),
        ],
    }
}

fn handler(t: Target, command: &str, pre: bool, opts: &HookOptions) -> Value {
    let fail_closed = opts.fail_closed;
    let secs = match (pre, opts.pre_timeout) {
        (true, Some(t)) => t,
        _ => TIMEOUT_SECS,
    };
    match t {
        Target::Codex => {
            let mut h = json!({ "type": "command", "command": command, "timeout": secs });
            if pre && fail_closed {
                h["onFailure"] = json!("block");
            }
            h
        }
        Target::Cursor => {
            let mut h = json!({ "command": command, "timeout": secs });
            if pre && fail_closed {
                h["failClosed"] = json!(true);
            }
            h
        }
        // Gemini: milliseconds; named, so `doctor` can find it by name.
        Target::Gemini => {
            json!({ "type": "command", "name": "helmlock", "command": command, "timeout": secs * 1000 })
        }
        // Copilot: one command per shell; PowerShell needs `&` to run a
        // quoted path. A crash fails closed natively; there's no switch.
        Target::Copilot => {
            json!({ "type": "command", "bash": command, "powershell": format!("& {command}"), "timeoutSec": secs })
        }
        Target::ClaudeCode => json!({}),
    }
}

/// Install (`command: Some`) or remove (`None`) helmlock's hooks in an
/// agent's parsed config. Pure, idempotent; never touches other hooks.
#[cfg(test)]
pub fn apply(
    t: Target,
    config: &mut Value,
    command: Option<&str>,
    fail_closed: bool,
) -> Result<Plan, String> {
    apply_opts(
        t,
        config,
        command,
        &HookOptions {
            fail_closed,
            ..HookOptions::default()
        },
    )
}

/// [`apply`] with every option.
pub fn apply_opts(
    t: Target,
    config: &mut Value,
    command: Option<&str>,
    opts: &HookOptions,
) -> Result<Plan, String> {
    let root = config
        .as_object_mut()
        .ok_or("the config file must contain a JSON object")?;
    if matches!(t, Target::Cursor | Target::Copilot) && command.is_some() {
        root.entry("version").or_insert(json!(1));
    }
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or("\"hooks\" must be an object")?;
    // Only pre-tool hooks wait for approvals, so only they carry
    // `--pre-timeout`.
    let pre_command = command.map(|c| crate::setup::effective_command(c, opts));
    let plain_command = command.map(crate::setup::without_pre_timeout);
    let mut plan = Plan::default();
    for (event, pre) in events(t) {
        let command = if *pre { &pre_command } else { &plain_command };
        let want = command.as_deref().map(|c| handler(t, c, *pre, opts));
        let entries = hooks
            .entry(*event)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| format!("\"hooks.{event}\" must be an array"))?;
        let mut had_ours = false;
        let mut kept = false;
        let is_ours = |h: &Value| {
            ["command", "bash"].iter().any(|k| {
                h.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(is_helmlock_hook)
            })
        };
        match t {
            // Cursor and Copilot: a flat list of handlers per event.
            Target::Cursor | Target::Copilot => entries.retain(|h| {
                if !is_ours(h) {
                    return true;
                }
                had_ours = true;
                let keep = want.as_ref() == Some(h) && !kept;
                kept |= keep;
                keep
            }),
            // Codex and Gemini: matcher groups holding handler lists.
            _ => {
                for group in entries.iter_mut() {
                    if let Some(list) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                        list.retain(|h| {
                            if !is_ours(h) {
                                return true;
                            }
                            had_ours = true;
                            let keep = want.as_ref() == Some(h) && !kept;
                            kept |= keep;
                            keep
                        });
                    }
                }
                entries.retain(|g| {
                    g.get("hooks")
                        .and_then(Value::as_array)
                        .is_none_or(|l| !l.is_empty())
                });
            }
        }
        match (&want, kept) {
            (Some(h), false) => {
                entries.push(match t {
                    Target::Cursor | Target::Copilot => h.clone(),
                    Target::Gemini => json!({ "matcher": ".*", "hooks": [h] }),
                    _ => json!({ "matcher": "*", "hooks": [h] }),
                });
                if had_ours {
                    plan.replaced.push((*event).to_owned());
                } else {
                    plan.added.push((*event).to_owned());
                }
            }
            (None, _) if had_ours => plan.removed.push((*event).to_owned()),
            _ => {}
        }
    }
    hooks.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
    Ok(plan)
}

/// What the user must still do after installing.
pub fn after_install_note(t: Target) -> Option<&'static str> {
    match t {
        Target::Codex => Some(
            "Codex runs new or changed hooks only after you review them: open Codex and approve the helmlock hook in /hooks.",
        ),
        Target::Gemini => Some(
            "Gemini CLI loads hooks at startup and skips them in folders you haven't trusted; restart Gemini CLI.",
        ),
        Target::Cursor => Some("Cursor reloads hooks automatically."),
        Target::Copilot => Some(
            "Copilot CLI loads hooks at startup: restart it. It also runs hooks from a repository's .claude/settings*.json; helmlock records those under Claude Code.",
        ),
        Target::ClaudeCode => None,
    }
}

/// How hooks are written under the current policy: fail closed once a rule
/// asks or blocks; prompt and result hooks synchronous once a provenance
/// rule enforces (C2); a pre-tool timeout long enough to wait for an
/// approval once a rule asks (C3).
pub fn hook_options() -> HookOptions {
    let Ok(dir) = helmlock_store::DataDir::resolve() else {
        return HookOptions::default();
    };
    let rules = helmlock_hooks::load_policy(dir.root(), 0).rules;
    HookOptions {
        fail_closed: rules.policies().any(|(_, p, _)| p.decision.prevents()),
        sync_context: rules.needs_context(helmlock_core::policy::Phase::Pre),
        pre_timeout: rules.asks().then(|| rules.approvals().hook_timeout_secs()),
    }
}

/// Hook files an earlier name wrote under its own file name. Copilot CLI
/// reads every file in `hooks/`, so an old `glassbox.json` would keep
/// running the old hook next to the new one.
pub fn legacy_files(t: Target) -> Vec<PathBuf> {
    match (t, config_dir(t)) {
        (Target::Copilot, Some(dir)) => helmlock_core::product::LEGACY_NAMES
            .iter()
            .map(|n| dir.join("hooks").join(format!("{n}.json")))
            .collect(),
        _ => Vec::new(),
    }
}

/// Take an earlier name's hook entries out of `path`, deleting the file if
/// nothing else is left in it. Files without such entries are left alone.
/// Returns what was done, for the user.
pub fn retire_legacy(
    t: Target,
    path: &std::path::Path,
    dry_run: bool,
    stamp: &str,
) -> anyhow::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    let mut v = crate::setup::read_settings(path).map_err(anyhow::Error::msg)?;
    let plan = match t {
        Target::ClaudeCode => crate::setup::apply_opts(&mut v, None, &HookOptions::default()),
        _ => apply_opts(t, &mut v, None, &HookOptions::default()),
    }
    .map_err(anyhow::Error::msg)?;
    if plan.is_empty() {
        return Ok(None);
    }
    let left = v.as_object().is_some_and(|o| {
        o.iter().any(|(k, val)| match k.as_str() {
            "version" => false,
            "hooks" => val.as_object().is_some_and(|h| {
                h.values()
                    .any(|e| e.as_array().is_none_or(|a| !a.is_empty()))
            }),
            _ => true,
        })
    });
    if dry_run {
        return Ok(Some(format!(
            "would remove the old hooks in {}",
            path.display()
        )));
    }
    if left {
        crate::setup::write_settings(path, &v, stamp)?;
        Ok(Some(format!(
            "removed the old hooks from {}",
            path.display()
        )))
    } else {
        std::fs::remove_file(path)?;
        Ok(Some(format!("removed the old {}", path.display())))
    }
}

/// `helmlock install [--agent …] [--dry-run] [--remove]`.
pub fn run(
    agents: Vec<Target>,
    dry_run: bool,
    remove: bool,
) -> anyhow::Result<std::process::ExitCode> {
    use anyhow::Context;
    let explicit = !agents.is_empty();
    let targets: Vec<Target> = if explicit {
        agents
    } else {
        // Every agent whose config directory exists on this machine.
        Target::ALL
            .into_iter()
            .filter(|t| config_dir(*t).is_some_and(|d| d.is_dir()))
            .collect()
    };
    if targets.is_empty() {
        println!(
            "No supported agent found (Claude Code, Codex CLI, Cursor, Gemini CLI). Use --agent to install for one anyway."
        );
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let exe = crate::setup::current_exe().context("can't determine this binary's path")?;
    let base = crate::setup::hook_command(&exe);
    let opts = if remove {
        HookOptions::default()
    } else {
        hook_options()
    };
    let fail_closed = opts.fail_closed;
    let data_root = helmlock_store::DataDir::resolve()
        .context("can't determine helmlock's data directory")?
        .root()
        .to_path_buf();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let stamp = helmlock_core::time::format_rfc3339_utc(now).replace(['-', ':'], "");
    let mut failed = false;
    for t in targets {
        for old in legacy_files(t) {
            match retire_legacy(t, &old, dry_run, &stamp) {
                Ok(Some(done)) => println!("{}: {done}.", t.label()),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("{} ({}): {e:#}", t.label(), old.display());
                    failed = true;
                }
            }
        }
        let Some(path) = config_file(t) else {
            eprintln!("{}: can't find its config directory; skipped", t.label());
            continue;
        };
        let mut value = match crate::setup::read_settings(&path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{}: {e}", t.label());
                failed = true;
                continue;
            }
        };
        let command = pinned_command(&base, t, &data_root);
        let plan = match t {
            Target::ClaudeCode => {
                crate::setup::apply_opts(&mut value, (!remove).then_some(command.as_str()), &opts)
            }
            _ => apply_opts(t, &mut value, (!remove).then_some(command.as_str()), &opts),
        };
        let plan = match plan {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "{} ({}): {e}; nothing was changed",
                    t.label(),
                    path.display()
                );
                failed = true;
                continue;
            }
        };
        if plan.is_empty() {
            println!("{}: nothing to do ({}).", t.label(), path.display());
            if !dry_run {
                crate::integrity::record_install(&data_root, t, !remove, &path, now);
            }
            continue;
        }
        let mut what = Vec::new();
        if !plan.added.is_empty() {
            what.push(format!("add {}", plan.added.join(", ")));
        }
        if !plan.replaced.is_empty() {
            what.push(format!("update {}", plan.replaced.join(", ")));
        }
        if !plan.removed.is_empty() {
            what.push(format!("remove {}", plan.removed.join(", ")));
        }
        if dry_run {
            println!(
                "{}: would {} in {}",
                t.label(),
                what.join("; "),
                path.display()
            );
            continue;
        }
        let backup = crate::setup::write_settings(&path, &value, &stamp)
            .with_context(|| format!("writing {}", path.display()))?;
        if !remove {
            record_written(&data_root, t, &path, backup.as_deref());
        }
        println!(
            "{}: {} in {}{}",
            t.label(),
            what.join("; "),
            path.display(),
            backup
                .map(|b| format!(" (backup: {})", b.display()))
                .unwrap_or_default()
        );
        crate::integrity::record_install(&data_root, t, !remove, &path, now);
        if !remove && let Some(note) = after_install_note(t) {
            println!("  {note}");
        }
    }
    if fail_closed && !dry_run {
        println!(
            "Your policy asks or blocks, so pre-tool hooks fail closed where the agent supports it (a broken helmlock install blocks instead of silently allowing). Re-run `helmlock install` after changing that."
        );
    }
    Ok(if failed {
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    })
}

/// The helmlock hook command already in an agent's hooks, if any.
fn installed_command(v: &Value) -> Option<String> {
    match v {
        Value::Object(m) => ["command", "bash"]
            .iter()
            .find_map(|k| {
                m.get(*k)
                    .and_then(Value::as_str)
                    .filter(|c| is_helmlock_hook(c))
                    .map(str::to_owned)
            })
            .or_else(|| m.values().find_map(installed_command)),
        Value::Array(a) => a.iter().find_map(installed_command),
        _ => None,
    }
}

/// After the policy changed (`policy set`, `policy preset`): bring the
/// hooks already installed in each agent in line with it (the pre-tool
/// timeout, fail-closed, synchronous context hooks), keeping the binary and
/// data directory they run. Agents without helmlock's hooks are left alone.
/// Returns one line per agent changed, and whether any agent has them.
pub fn refresh() -> (Vec<String>, bool) {
    let opts = hook_options();
    let data_root = helmlock_store::DataDir::resolve()
        .ok()
        .map(|d| d.root().to_path_buf());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let stamp = helmlock_core::time::format_rfc3339_utc(now).replace(['-', ':'], "");
    let mut lines = Vec::new();
    let mut any = false;
    for t in Target::ALL {
        let Some(path) = config_file(t) else {
            continue;
        };
        let Ok(mut value) = crate::setup::read_settings(&path) else {
            continue;
        };
        let Some(existing) = value.get("hooks").and_then(installed_command) else {
            continue;
        };
        any = true;
        let base = crate::setup::without_pre_timeout(&existing);
        let plan = match t {
            Target::ClaudeCode => crate::setup::apply_opts(&mut value, Some(&base), &opts),
            _ => apply_opts(t, &mut value, Some(&base), &opts),
        };
        let plan = match plan {
            Ok(p) if p.is_empty() => continue,
            Ok(p) => p,
            Err(e) => {
                lines.push(format!(
                    "{}: couldn't update its hooks ({e}); run `helmlock install`",
                    t.label()
                ));
                continue;
            }
        };
        let events: Vec<&str> = plan
            .added
            .iter()
            .chain(&plan.replaced)
            .map(String::as_str)
            .collect();
        match crate::setup::write_settings(&path, &value, &stamp) {
            Ok(backup) => {
                if let Some(root) = &data_root {
                    record_written(root, t, &path, backup.as_deref());
                }
                lines.push(format!(
                    "{}: updated {} for the new policy in {}{}",
                    t.label(),
                    events.join(", "),
                    path.display(),
                    backup
                        .map(|b| format!(" (backup: {})", b.display()))
                        .unwrap_or_default()
                ));
            }
            Err(e) => lines.push(format!(
                "{}: couldn't update its hooks ({e}); run `helmlock install`",
                t.label()
            )),
        }
    }
    (lines, any)
}

// ---- uninstall --restore-backup (Phase C, C5) -----------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct Written {
    config: PathBuf,
    /// The backup `install` took (none: the file didn't exist).
    backup: Option<PathBuf>,
    /// The file exactly as helmlock wrote it.
    content: String,
}

fn written_path(root: &std::path::Path, t: Target) -> PathBuf {
    root.join("installs").join(format!("{}.json", t.name()))
}

/// Remember what `install` wrote, for `uninstall --restore-backup`.
fn record_written(
    root: &std::path::Path,
    t: Target,
    config: &std::path::Path,
    backup: Option<&std::path::Path>,
) {
    let Ok(content) = std::fs::read_to_string(config) else {
        return;
    };
    // Keep the first backup: it's the file before helmlock ever touched it.
    let backup = std::fs::read(written_path(root, t))
        .ok()
        .and_then(|b| serde_json::from_slice::<Written>(&b).ok())
        .map_or(backup.map(std::path::Path::to_path_buf), |w| w.backup);
    let w = Written {
        config: config.to_path_buf(),
        backup,
        content,
    };
    let path = written_path(root, t);
    if helmlock_store::DataDir::at(root).ensure().is_ok()
        && let Some(dir) = path.parent()
        && std::fs::create_dir_all(dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec_pretty(&w)
    {
        let _ = std::fs::write(path, bytes);
    }
}

/// Lines only in `a` (`-`) or only in `b` (`+`), in order: enough to see
/// what changed since install.
fn line_diff(a: &str, b: &str) -> String {
    let (al, bl): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let mut out = String::new();
    for l in &al {
        if !bl.contains(l) {
            out.push_str(&format!("- {l}\n"));
        }
    }
    for l in &bl {
        if !al.contains(l) {
            out.push_str(&format!("+ {l}\n"));
        }
    }
    out
}

/// `helmlock uninstall [--agent …] [--dry-run] [--restore-backup]`.
pub fn uninstall(
    agents: Vec<Target>,
    dry_run: bool,
    restore: bool,
) -> anyhow::Result<std::process::ExitCode> {
    if !restore {
        return run(agents, dry_run, true);
    }
    let root = helmlock_store::DataDir::resolve()?.root().to_path_buf();
    let targets: Vec<Target> = if agents.is_empty() {
        Target::ALL.to_vec()
    } else {
        agents
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let mut failed = false;
    for t in targets {
        let Some(w) = std::fs::read(written_path(&root, t))
            .ok()
            .and_then(|b| serde_json::from_slice::<Written>(&b).ok())
        else {
            continue;
        };
        let current = std::fs::read_to_string(&w.config).unwrap_or_default();
        if current != w.content {
            println!(
                "{}: {} changed since helmlock installed its hooks, so it wasn't restored. Changes:\n{}Run `helmlock uninstall --agent {}` to remove only helmlock's entries instead.",
                t.label(),
                w.config.display(),
                line_diff(&w.content, &current),
                t.name()
            );
            failed = true;
            continue;
        }
        if dry_run {
            println!(
                "{}: would restore {}",
                t.label(),
                w.backup
                    .as_ref()
                    .map_or("the state before install (no file)".into(), |b| b
                        .display()
                        .to_string())
            );
            continue;
        }
        match &w.backup {
            Some(b) => {
                let tmp = w.config.with_extension("helmlock-restore.tmp");
                std::fs::copy(b, &tmp)?;
                std::fs::rename(&tmp, &w.config)?;
                println!(
                    "{}: restored {} from {}",
                    t.label(),
                    w.config.display(),
                    b.display()
                );
            }
            None => {
                std::fs::remove_file(&w.config)?;
                println!(
                    "{}: removed {} (helmlock created it)",
                    t.label(),
                    w.config.display()
                );
            }
        }
        let _ = std::fs::remove_file(written_path(&root, t));
        crate::integrity::record_install(&root, t, false, &w.config, now);
    }
    Ok(if failed {
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "\"/opt/bin/helmlock\" hook";

    #[test]
    fn codex_install_is_idempotent_keeps_others_and_sets_fail_closed_only_when_enforcing()
    -> Result<(), String> {
        let mut c = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}]}});
        let cmd = command_for(CMD, Target::Codex);
        let plan = apply(Target::Codex, &mut c, Some(&cmd), false)?;
        assert_eq!(
            plan.added,
            ["PreToolUse", "PostToolUse", "UserPromptSubmit"]
        );
        assert_eq!(
            c["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "./mine.sh",
            "others kept"
        );
        let ours = &c["hooks"]["PreToolUse"][1]["hooks"][0];
        assert_eq!(ours["command"], "\"/opt/bin/helmlock\" hook --agent codex");
        assert!(ours.get("onFailure").is_none(), "observe only: fail open");
        assert!(
            apply(Target::Codex, &mut c, Some(&cmd), false)?.is_empty(),
            "idempotent"
        );

        // A rule now blocks: the pre-tool hook fails closed; the others don't.
        let plan = apply(Target::Codex, &mut c, Some(&cmd), true)?;
        assert_eq!(plan.replaced, ["PreToolUse"]);
        assert_eq!(
            c["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"],
            "block"
        );
        assert!(
            c["hooks"]["PostToolUse"][0]["hooks"][0]
                .get("onFailure")
                .is_none()
        );

        let plan = apply(Target::Codex, &mut c, None, true)?;
        assert_eq!(plan.removed.len(), 3);
        assert_eq!(
            c,
            json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}]}})
        );
        Ok(())
    }

    #[test]
    fn cursor_install_uses_flat_handlers_and_fail_closed() -> Result<(), String> {
        let mut c = json!({});
        let cmd = command_for(CMD, Target::Cursor);
        let plan = apply(Target::Cursor, &mut c, Some(&cmd), true)?;
        assert_eq!(plan.added.len(), 6);
        assert_eq!(c["version"], 1);
        assert_eq!(
            c["hooks"]["beforeShellExecution"][0]["command"],
            "\"/opt/bin/helmlock\" hook --agent cursor"
        );
        assert_eq!(c["hooks"]["beforeShellExecution"][0]["failClosed"], true);
        assert!(c["hooks"]["postToolUse"][0].get("failClosed").is_none());
        assert!(apply(Target::Cursor, &mut c, Some(&cmd), true)?.is_empty());
        apply(Target::Cursor, &mut c, None, true)?;
        assert_eq!(c["hooks"], json!({}));
        Ok(())
    }

    #[test]
    fn gemini_install_names_the_hook_and_uses_milliseconds() -> Result<(), String> {
        let mut c = json!({"theme": "dark", "hooks": {"BeforeTool": [{"matcher": "write_file", "hooks": [{"type": "command", "command": "lint"}]}]}});
        let cmd = command_for(CMD, Target::Gemini);
        apply(Target::Gemini, &mut c, Some(&cmd), true)?;
        let ours = &c["hooks"]["BeforeTool"][1]["hooks"][0];
        assert_eq!(
            (ours["name"].as_str(), ours["timeout"].as_u64()),
            (Some("helmlock"), Some(10_000))
        );
        assert!(
            ours.get("onFailure").is_none(),
            "Gemini has no fail-closed switch"
        );
        assert_eq!(c["theme"], "dark");
        assert!(apply(Target::Gemini, &mut c, Some(&cmd), true)?.is_empty());
        Ok(())
    }

    #[test]
    fn refuses_configs_it_does_not_understand() {
        for bad in [
            json!([]),
            json!({"hooks": []}),
            json!({"hooks": {"PreToolUse": {}}}),
        ] {
            let mut c = bad.clone();
            assert!(
                apply(Target::Codex, &mut c, Some(CMD), false).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn recognizes_agent_hook_commands() {
        assert!(is_helmlock_hook("\"/opt/bin/helmlock\" hook --agent codex"));
        assert!(is_helmlock_hook("/opt/bin/helmlock hook"));
        assert!(is_helmlock_hook(
            "/opt/bin/helmlock hook --agent codex --data-dir \"/x y/data\""
        ));
        assert!(!is_helmlock_hook("./other hook --agent codex"));
    }
    #[test]
    fn copilot_install_writes_its_own_flat_hooks_file() -> Result<(), String> {
        let mut c = json!({});
        let cmd = command_for(CMD, Target::Copilot);
        let plan = apply(Target::Copilot, &mut c, Some(&cmd), true)?;
        assert_eq!(plan.added.len(), 6);
        assert_eq!(c["version"], 1);
        let pre = &c["hooks"]["PreToolUse"][0];
        assert_eq!(pre["bash"], cmd);
        assert_eq!(pre["powershell"], format!("& {cmd}"));
        assert!(pre["timeoutSec"].is_number());
        assert!(
            apply(Target::Copilot, &mut c, Some(&cmd), true)?.is_empty(),
            "idempotent"
        );
        let plan = apply(Target::Copilot, &mut c, None, true)?;
        assert_eq!(plan.removed.len(), 6);
        assert!(
            c.get("hooks")
                .is_none_or(|h| h.as_object().is_none_or(|m| m.is_empty()))
        );
        Ok(())
    }
}
