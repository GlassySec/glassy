//! `glassbox setup claude-code`: install (or `--remove`) the glassbox hook in
//! Claude Code's user settings.
//!
//! It changes only `hooks` entries whose command runs `glassbox hook`, keeps
//! everything else (including key order), never touches OTEL settings, is
//! idempotent, backs up the file before any change, writes atomically, and
//! refuses to touch a file that isn't valid JSON.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

/// Hook events glassbox listens to, and whether they take a tool matcher.
pub const EVENTS: [(&str, bool); 7] = [
    ("SessionStart", false),
    ("UserPromptSubmit", false),
    ("PreToolUse", true),
    ("PostToolUse", true),
    ("PostToolUseFailure", true),
    ("Stop", false),
    ("SessionEnd", false),
];

/// Seconds Claude Code allows the hook (it finishes in under 1.5 s).
pub const HOOK_TIMEOUT_SECS: u64 = 5;

/// The settings file: `$CLAUDE_CONFIG_DIR/settings.json` (Claude Code's own
/// override) or `~/.claude/settings.json`. Deliberately not
/// `GLASSBOX_CLAUDE_DIR`, which only says where to *import* from.
pub fn default_settings_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("settings.json"));
    }
    directories::BaseDirs::new().map(|b| b.home_dir().join(".claude").join("settings.json"))
}

/// This binary's absolute path, in a form shells can run. On Windows,
/// `canonicalize` returns verbatim paths (`\\?\C:\…`) that many shells can't
/// execute, so the prefix is dropped (network paths keep theirs).
pub fn current_exe() -> std::io::Result<PathBuf> {
    let p = std::env::current_exe()?.canonicalize()?;
    Ok(simplify(&p))
}

pub fn simplify(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// The command Claude Code should run: this binary's absolute path, quoted.
pub fn hook_command(exe: &Path) -> String {
    format!("\"{}\" hook", exe.display())
}

/// Does `cmd` run `glassbox hook` (any path, quoted or not), or the
/// pre-rename `blackbox hook`?
pub fn is_glassbox_hook(cmd: &str) -> bool {
    let Some(prog) = cmd.trim().strip_suffix(" hook") else {
        return false;
    };
    let prog = prog.trim().trim_matches('"').trim_matches('\'');
    let name = prog
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(prog)
        .to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    // Old installs (before the rename) ran `blackbox hook`; recognize those
    // too so `setup` replaces them and `doctor` reports them.
    name == glassbox_core::product::NAME || name == glassbox_core::product::LEGACY_NAME
}

/// What changed, for the user.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub added: Vec<String>,
    pub replaced: Vec<String>,
    pub removed: Vec<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.replaced.is_empty() && self.removed.is_empty()
    }
}

/// Apply the install (or removal) to parsed settings. Pure: easy to test.
pub fn apply(settings: &mut Value, command: Option<&str>) -> Result<Plan, String> {
    let root = settings
        .as_object_mut()
        .ok_or("settings.json must contain a JSON object")?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks = hooks
        .as_object_mut()
        .ok_or("\"hooks\" in settings.json must be an object")?;
    let mut plan = Plan::default();
    for (event, matcher) in EVENTS {
        let entries = hooks
            .entry(event)
            .or_insert_with(|| Value::Array(Vec::new()));
        let entries = entries
            .as_array_mut()
            .ok_or_else(|| format!("\"hooks.{event}\" in settings.json must be an array"))?;
        let mut current_kept = false;
        let mut had_ours = false;
        for entry in entries.iter_mut() {
            let Some(list) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
                continue;
            };
            list.retain(|h| {
                let Some(cmd) = h.get("command").and_then(Value::as_str) else {
                    return true;
                };
                if !is_glassbox_hook(cmd) {
                    return true;
                }
                had_ours = true;
                let keep = Some(cmd) == command && !current_kept;
                current_kept |= keep;
                keep
            });
        }
        // Drop entries we emptied; never touch other entries.
        entries.retain(|e| {
            e.get("hooks")
                .and_then(Value::as_array)
                .is_none_or(|l| !l.is_empty())
        });
        match command {
            Some(cmd) if !current_kept => {
                let mut entry = json!({
                    "hooks": [{
                        "type": "command",
                        "command": cmd,
                        "timeout": HOOK_TIMEOUT_SECS,
                        "async": true,
                    }]
                });
                if matcher {
                    entry["matcher"] = json!("*");
                }
                entries.push(entry);
                if had_ours {
                    plan.replaced.push(event.to_owned())
                } else {
                    plan.added.push(event.to_owned())
                }
            }
            None if had_ours => plan.removed.push(event.to_owned()),
            _ => {}
        }
        if entries.is_empty() {
            hooks.remove(event);
        }
    }
    if hooks.is_empty() {
        root.remove("hooks");
    }
    Ok(plan)
}

/// Read settings (a missing file counts as `{}`); invalid JSON is an error,
/// so a file we don't understand is never overwritten.
pub fn read_settings(path: &Path) -> Result<Value, String> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(json!({})),
        Ok(text) => serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} isn't valid JSON ({e}); fix it first, nothing was changed",
                path.display()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(format!("can't read {}: {e}", path.display())),
    }
}

/// Back up the existing file (if any), then write atomically. Returns the
/// backup path.
pub fn write_settings(
    path: &Path,
    settings: &Value,
    stamp: &str,
) -> std::io::Result<Option<PathBuf>> {
    let backup = if path.exists() {
        let b = path.with_file_name(format!(
            "{}.glassbox-backup-{stamp}",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        std::fs::copy(path, &b)?;
        Some(b)
    } else {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        None
    };
    let mut text = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    text.push('\n');
    let tmp = path.with_extension("json.glassbox-tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "\"/opt/bin/glassbox\" hook";

    #[test]
    fn verbatim_windows_paths_are_simplified() {
        assert_eq!(
            simplify(Path::new(r"\\?\C:\Tools\glassbox.exe")),
            PathBuf::from(r"C:\Tools\glassbox.exe")
        );
        assert_eq!(
            simplify(Path::new(r"\\?\UNC\server\share\b.exe")),
            PathBuf::from(r"\\?\UNC\server\share\b.exe")
        );
        assert_eq!(
            simplify(Path::new("/usr/bin/glassbox")),
            PathBuf::from("/usr/bin/glassbox")
        );
    }

    #[test]
    fn recognizes_our_command_only() {
        for c in [
            "glassbox hook",
            "\"/usr/local/bin/glassbox\" hook",
            r#""C:\Tools\glassbox.exe" hook"#,
            "/x/glassbox hook",
            // Pre-rename installs.
            "\"/old/bin/blackbox\" hook",
            r#""C:\Tools\blackbox.exe" hook"#,
        ] {
            assert!(is_glassbox_hook(c), "{c}");
        }
        for c in [
            "glassbox hooks",
            "notglassbox hook",
            "echo glassbox hook-ish",
            "my-glassbox hook",
            "python hook.py",
        ] {
            assert!(!is_glassbox_hook(c), "{c}");
        }
    }

    #[test]
    fn installs_keeps_everything_else_and_is_idempotent() -> Result<(), String> {
        let mut s = json!({
            "model": "opus",
            "env": {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318"},
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./guard.sh"}]}]
            },
            "zzz_last": true
        });
        let plan = apply(&mut s, Some(CMD))?;
        assert_eq!(plan.added.len(), EVENTS.len());
        assert!(plan.replaced.is_empty());
        // Someone else's hook is untouched and still first.
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "./guard.sh"
        );
        assert_eq!(s["hooks"]["PreToolUse"][1]["matcher"], "*");
        assert_eq!(s["hooks"]["PreToolUse"][1]["hooks"][0]["async"], true);
        assert!(s["hooks"]["Stop"][0].get("matcher").is_none());
        // OTEL settings are never touched, and key order is preserved.
        assert_eq!(
            s["env"]["OTEL_EXPORTER_OTLP_ENDPOINT"],
            "http://collector:4318"
        );
        let keys: Vec<&String> = s
            .as_object()
            .map(|o| o.keys().collect())
            .unwrap_or_default();
        assert_eq!(keys, ["model", "env", "hooks", "zzz_last"]);

        let before = s.clone();
        assert!(
            apply(&mut s, Some(CMD))?.is_empty(),
            "second run changes nothing"
        );
        assert_eq!(s, before);
        Ok(())
    }

    #[test]
    fn upgrades_pre_rename_hooks() -> Result<(), String> {
        let mut s = json!({});
        apply(&mut s, Some("\"/old/bin/blackbox\" hook"))?;
        let plan = apply(&mut s, Some(CMD))?;
        assert_eq!(
            plan.replaced.len(),
            EVENTS.len(),
            "old hooks are replaced, not duplicated"
        );
        assert_eq!(s["hooks"]["Stop"].as_array().map(Vec::len), Some(1));
        assert_eq!(s["hooks"]["Stop"][0]["hooks"][0]["command"], CMD);
        Ok(())
    }

    #[test]
    fn replaces_a_stale_path_and_removes_cleanly() -> Result<(), String> {
        let mut s = json!({});
        apply(&mut s, Some("\"/old/place/glassbox\" hook"))?;
        let plan = apply(&mut s, Some(CMD))?;
        assert_eq!(plan.replaced.len(), EVENTS.len());
        assert_eq!(s["hooks"]["Stop"].as_array().map(Vec::len), Some(1));
        assert_eq!(s["hooks"]["Stop"][0]["hooks"][0]["command"], CMD);

        let mut with_other = s.clone();
        if let Some(a) = with_other["hooks"]["Stop"].as_array_mut() {
            a.push(json!({"hooks": [{"type": "command", "command": "notify-send done"}]}));
        }
        let plan = apply(&mut with_other, None)?;
        assert_eq!(plan.removed.len(), EVENTS.len());
        assert_eq!(
            with_other,
            json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify-send done"}]}]}})
        );
        let plan = apply(&mut s, None)?;
        assert_eq!(plan.removed.len(), EVENTS.len());
        assert_eq!(
            s,
            json!({}),
            "nothing of ours (or empty containers) left behind"
        );
        Ok(())
    }

    #[test]
    fn refuses_settings_it_does_not_understand() {
        assert!(apply(&mut json!([1, 2]), Some(CMD)).is_err());
        assert!(apply(&mut json!({"hooks": []}), Some(CMD)).is_err());
        assert!(apply(&mut json!({"hooks": {"Stop": {}}}), Some(CMD)).is_err());
    }

    #[test]
    fn file_round_trip_with_backup() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("settings.json");
        assert_eq!(read_settings(&path).ok(), Some(json!({})));
        std::fs::write(&path, "{ not json")?;
        assert!(read_settings(&path).is_err_and(|e| e.contains("nothing was changed")));
        std::fs::write(&path, "{\"b\": 1, \"a\": 2}")?;
        let mut s = read_settings(&path).map_err(std::io::Error::other)?;
        let _ = apply(&mut s, Some(CMD));
        let backup = write_settings(&path, &s, "20260101T000000Z")?;
        assert_eq!(
            std::fs::read_to_string(backup.unwrap_or_default())?,
            "{\"b\": 1, \"a\": 2}"
        );
        let written = std::fs::read_to_string(&path)?;
        assert!(
            written.find("\"b\"") < written.find("\"a\""),
            "key order kept: {written}"
        );
        Ok(())
    }
}
