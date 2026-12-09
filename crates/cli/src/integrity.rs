//! Hook integrity (Phase C, C4b): are glassbox's hooks still installed and
//! switched on in each agent? Used by `doctor` (and `--fix`), by `install`
//! (which records what it installed) and by the settings watcher in `up`.
//!
//! Self-protection (C4a) stops agents from removing the hooks through the
//! tools the hook sees. This is the detection side for everything else: a
//! script, another program, the user's own editor.
//!
//! `<data dir>/hooks-installed.json` remembers, per agent, whether its
//! hooks were intact when last checked. Only agents `install` (or `setup`)
//! put there are watched, so an agent you never hooked is never reported.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::install::{self, Target};
use crate::setup;

const STATE_FILE: &str = "hooks-installed.json";

/// The hooks' state in one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookState {
    /// No glassbox hook in the agent's config.
    NotInstalled,
    /// The config can't be read or parsed.
    Unreadable(String),
    Installed {
        /// Events that lost their glassbox hook.
        missing: Vec<String>,
        /// Events whose glassbox entry differs from what `install` would
        /// write now (another binary, an older install, fail-closed off).
        stale: Vec<String>,
        /// A setting that switches hooks off, and the file it's in.
        off: Option<(String, PathBuf)>,
    },
}

impl HookState {
    /// Hooks present for every event and not switched off (stale entries
    /// still run, so they count as intact for the watcher).
    pub fn intact(&self) -> bool {
        matches!(self, HookState::Installed { missing, off: None, .. } if missing.is_empty())
    }

    /// What's wrong, in a sentence (empty when nothing is).
    pub fn problem(&self) -> String {
        match self {
            HookState::NotInstalled => "glassbox's hooks are gone".into(),
            HookState::Unreadable(e) => e.clone(),
            HookState::Installed { missing, off, .. } => {
                let mut p = Vec::new();
                if !missing.is_empty() {
                    p.push(format!("hook missing for {}", missing.join(", ")));
                }
                if let Some((why, file)) = off {
                    p.push(format!("hooks switched off: {why} in {}", file.display()));
                }
                p.join("; ")
            }
        }
    }
}

/// The events glassbox installs for an agent.
fn expected(t: Target) -> Vec<&'static str> {
    match t {
        Target::ClaudeCode => setup::EVENTS.iter().map(|(e, _)| *e).collect(),
        _ => install::events(t).iter().map(|(e, _)| *e).collect(),
    }
}

fn has_glassbox_command(v: &Value) -> bool {
    match v {
        Value::Object(m) => {
            ["command", "bash"].iter().any(|k| {
                m.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(setup::is_glassbox_hook)
            }) || m.values().any(has_glassbox_command)
        }
        Value::Array(a) => a.iter().any(has_glassbox_command),
        _ => false,
    }
}

/// Files whose settings can switch an agent's hooks off: the user-level
/// config and the project's (in `cwd`).
fn switch_files(t: Target, config: &Path, cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut files = vec![config.to_path_buf()];
    let dir = config.parent().map(Path::to_path_buf).unwrap_or_default();
    match t {
        Target::ClaudeCode => {
            files.push(dir.join("settings.local.json"));
            if let Some(c) = cwd {
                files.push(c.join(".claude/settings.json"));
                files.push(c.join(".claude/settings.local.json"));
            }
        }
        Target::Codex => files.push(dir.join("config.toml")),
        Target::Gemini => {
            if let Some(c) = cwd {
                files.push(c.join(".gemini/settings.json"));
            }
        }
        Target::Cursor => {}
        // `~/.copilot/config.json` can hold `disableAllHooks`.
        Target::Copilot => {
            if let Some(home) = dir.parent() {
                files.push(home.join("config.json"));
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

fn switched_off(files: &[PathBuf]) -> Option<(String, PathBuf)> {
    files.iter().find_map(|f| {
        let text = std::fs::read_to_string(f).ok()?;
        let why = if f.extension().is_some_and(|e| e == "toml") {
            glassbox_core::guard::switch_off_toml(&text)
        } else {
            glassbox_core::guard::switch_off(&serde_json::from_str(&text).ok()?)
        }?;
        Some((why.to_owned(), f.clone()))
    })
}

/// The hooks' state in one agent's config, compared with what `install`
/// would write now (`command`, already pinned to the data directory).
pub fn state_of(
    t: Target,
    config: &Path,
    command: &str,
    opts: &setup::HookOptions,
    cwd: Option<&Path>,
) -> HookState {
    let value = match setup::read_settings(config) {
        Ok(v) => v,
        Err(e) => return HookState::Unreadable(e),
    };
    let events = expected(t);
    let present: Vec<&str> = events
        .iter()
        .copied()
        .filter(|e| has_glassbox_command(&value["hooks"][*e]))
        .collect();
    if present.is_empty() {
        return HookState::NotInstalled;
    }
    let missing = events
        .iter()
        .filter(|e| !present.contains(e))
        .map(|e| (*e).to_owned())
        .collect();
    let mut wanted = value.clone();
    let plan = match t {
        Target::ClaudeCode => setup::apply_opts(&mut wanted, Some(command), opts),
        _ => install::apply_opts(t, &mut wanted, Some(command), opts),
    };
    let stale = plan.map(|p| p.replaced).unwrap_or_default();
    HookState::Installed {
        missing,
        stale,
        off: switched_off(&switch_files(t, config, cwd)),
    }
}

/// The command `install` writes for an agent, for this binary and data
/// directory.
pub fn install_command(t: Target, exe: &Path, data_root: &Path) -> String {
    install::pinned_command(&setup::hook_command(exe), t, data_root)
}

// ---- what install recorded -------------------------------------------------------

/// Per agent (`Target::name`): whether its hooks were intact when last
/// checked.
pub type Recorded = BTreeMap<String, bool>;

pub fn load(root: &Path) -> Recorded {
    std::fs::read(root.join(STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(root: &Path, r: &Recorded) -> std::io::Result<()> {
    let tmp = root.join(format!("{STATE_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
    std::fs::rename(&tmp, root.join(STATE_FILE))
}

/// `install`/`setup` put an agent's hooks in (or took them out): remember
/// it, and record `hook_installed`/`hook_uninstalled` the first time, which
/// starts (or ends) enforcement-gap tracking for that agent.
pub fn record_install(root: &Path, t: Target, installed: bool, config: &Path, now: i64) {
    let mut r = load(root);
    let known = r.contains_key(t.name());
    let changed = if installed {
        r.insert(t.name().to_owned(), true) != Some(true)
    } else {
        r.remove(t.name()).is_some()
    };
    if !changed {
        return;
    }
    // `ensure`, not `create_dir_all`: `install` may be the first command
    // to run, and the data directory must start owner-only.
    let ready = glassbox_store::DataDir::at(root)
        .ensure()
        .map_err(|e| std::io::Error::other(e.to_string()));
    if let Err(e) = ready.and_then(|()| save(root, &r)) {
        eprintln!("Couldn't record the install in {}: {e}", root.display());
    }
    // A repaired (not new) install isn't a new interval.
    if installed && known {
        return;
    }
    let (kind, verb) = if installed {
        ("hook_installed", "installed in")
    } else {
        ("hook_uninstalled", "removed from")
    };
    let _ = glassbox_hooks::record_integrity(
        root,
        kind,
        Some(t.name()),
        format!("glassbox's hooks {verb} {}", config.display()),
        now,
    );
}

/// One settings-watcher pass: compare every watched agent with what was
/// recorded, record `hook_removed` / `hook_restored` integrity events for
/// changes, and return a line for each to print.
pub fn watch_tick(root: &Path, cwd: Option<&Path>, now: i64) -> Vec<String> {
    watch_tick_with(root, cwd, now, &install::config_file)
}

fn watch_tick_with(
    root: &Path,
    cwd: Option<&Path>,
    now: i64,
    config_file: &dyn Fn(Target) -> Option<PathBuf>,
) -> Vec<String> {
    let mut recorded = load(root);
    if recorded.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut changed = false;
    for t in Target::ALL {
        let Some(was_intact) = recorded.get(t.name()).copied() else {
            continue;
        };
        let Some(config) = config_file(t) else {
            continue;
        };
        // The command doesn't matter here: only presence and switches do.
        let state = state_of(t, &config, "", &setup::HookOptions::default(), cwd);
        let intact = state.intact();
        if intact == was_intact {
            continue;
        }
        let (kind, line) = if intact {
            (
                "hook_restored",
                format!("{}: glassbox's hooks are back.", t.label()),
            )
        } else {
            (
                "hook_removed",
                format!(
                    "{}: {} ({}). Run `glassbox doctor --fix`.",
                    t.label(),
                    state.problem(),
                    config.display()
                ),
            )
        };
        let detail = if intact {
            format!("glassbox's hooks are back in {}", config.display())
        } else {
            format!("{} ({})", state.problem(), config.display())
        };
        let _ = glassbox_hooks::record_integrity(root, kind, Some(t.name()), detail, now);
        recorded.insert(t.name().to_owned(), intact);
        changed = true;
        out.push(line);
    }
    if changed && let Err(e) = save(root, &recorded) {
        tracing::warn!(error = %e, "couldn't save the hook state");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, v: &Value) {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).ok();
        }
        std::fs::write(p, v.to_string()).ok();
    }

    #[test]
    fn states_for_installed_missing_stale_and_switched_off() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let cfg = tmp.path().join("claude/settings.json");
        let cmd = "\"/opt/glassbox\" hook --data-dir \"/tmp/demo-data\"";
        assert_eq!(
            state_of(
                Target::ClaudeCode,
                &cfg,
                cmd,
                &setup::HookOptions::default(),
                None
            ),
            HookState::NotInstalled
        );

        let mut v = serde_json::json!({});
        setup::apply(&mut v, Some(cmd))?;
        write(&cfg, &v);
        let s = state_of(
            Target::ClaudeCode,
            &cfg,
            cmd,
            &setup::HookOptions::default(),
            None,
        );
        assert!(s.intact(), "{s:?}");
        assert!(matches!(&s, HookState::Installed { stale, .. } if stale.is_empty()));

        // Another binary: stale, but still intact.
        let s = state_of(
            Target::ClaudeCode,
            &cfg,
            "\"/usr/bin/glassbox\" hook",
            &setup::HookOptions::default(),
            None,
        );
        assert!(s.intact());
        assert!(matches!(&s, HookState::Installed { stale, .. } if stale.len() == 7));

        // One event's hook removed by hand.
        let mut gone = v.clone();
        if let Some(h) = gone["hooks"].as_object_mut() {
            h.remove("PreToolUse");
        }
        write(&cfg, &gone);
        let s = state_of(
            Target::ClaudeCode,
            &cfg,
            cmd,
            &setup::HookOptions::default(),
            None,
        );
        assert!(!s.intact());
        assert!(s.problem().contains("PreToolUse"), "{}", s.problem());

        // Switched off in the project's local settings.
        write(&cfg, &v);
        let project = tmp.path().join("proj");
        write(
            &project.join(".claude/settings.local.json"),
            &serde_json::json!({"disableAllHooks": true}),
        );
        let s = state_of(
            Target::ClaudeCode,
            &cfg,
            cmd,
            &setup::HookOptions::default(),
            Some(&project),
        );
        assert!(!s.intact());
        assert!(s.problem().contains("disableAllHooks"), "{}", s.problem());

        // Codex: `[features] hooks = false` in config.toml.
        let codex = tmp.path().join("codex/hooks.json");
        let mut c = serde_json::json!({});
        install::apply(Target::Codex, &mut c, Some(cmd), false)?;
        write(&codex, &c);
        assert!(
            state_of(
                Target::Codex,
                &codex,
                cmd,
                &setup::HookOptions::default(),
                None
            )
            .intact()
        );
        std::fs::write(
            tmp.path().join("codex/config.toml"),
            "[features]\nhooks = false\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(
            !state_of(
                Target::Codex,
                &codex,
                cmd,
                &setup::HookOptions::default(),
                None
            )
            .intact()
        );

        // Gemini: glassbox disabled by name.
        let gem = tmp.path().join("gemini/settings.json");
        let mut g = serde_json::json!({});
        install::apply(Target::Gemini, &mut g, Some(cmd), false)?;
        g["hooksConfig"] = serde_json::json!({"disabled": ["glassbox"]});
        write(&gem, &g);
        assert!(
            !state_of(
                Target::Gemini,
                &gem,
                cmd,
                &setup::HookOptions::default(),
                None
            )
            .intact()
        );
        Ok(())
    }

    #[test]
    fn install_records_once_and_removal_closes_the_interval() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let cfg = root.join("settings.json");
        record_install(root, Target::ClaudeCode, true, &cfg, 1);
        record_install(root, Target::ClaudeCode, true, &cfg, 2);
        assert_eq!(load(root).get("claude-code"), Some(&true));
        record_install(root, Target::ClaudeCode, false, &cfg, 3);
        assert!(load(root).is_empty());
        let spool =
            std::fs::read_to_string(root.join("spool").join(glassbox_hooks::INTEGRITY_SPOOL))?;
        let kinds: Vec<String> = spool
            .lines()
            .filter_map(|l| glassbox_core::policy::Receipt::from_line(l.as_bytes()))
            .filter_map(|r| match r {
                glassbox_core::policy::Receipt::Integrity(i) => Some(i.kind),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, ["hook_installed", "hook_uninstalled"]);
        Ok(())
    }
    #[test]
    fn the_watcher_records_removal_and_restoration_once() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = tmp.path().join("data");
        let cfg = tmp.path().join("codex/hooks.json");
        let files = |t: Target| (t == Target::Codex).then(|| cfg.clone());
        let cmd = "\"/opt/glassbox\" hook --agent codex";
        let mut v = serde_json::json!({});
        install::apply(Target::Codex, &mut v, Some(cmd), false)?;
        write(&cfg, &v);
        // Not recorded by install: never watched.
        assert!(watch_tick_with(&root, None, 1, &files).is_empty());
        record_install(&root, Target::Codex, true, &cfg, 1);
        assert!(watch_tick_with(&root, None, 2, &files).is_empty());

        write(&cfg, &serde_json::json!({}));
        let lines = watch_tick_with(&root, None, 3, &files);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("Codex CLI"), "{lines:?}");
        assert!(watch_tick_with(&root, None, 4, &files).is_empty(), "once");

        write(&cfg, &v);
        assert_eq!(watch_tick_with(&root, None, 5, &files).len(), 1);

        let spool =
            std::fs::read_to_string(root.join("spool").join(glassbox_hooks::INTEGRITY_SPOOL))
                .map_err(|e| e.to_string())?;
        let kinds: Vec<String> = spool
            .lines()
            .filter_map(|l| glassbox_core::policy::Receipt::from_line(l.as_bytes()))
            .filter_map(|r| match r {
                glassbox_core::policy::Receipt::Integrity(i) => Some(i.kind),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, ["hook_installed", "hook_removed", "hook_restored"]);
        Ok(())
    }
}
