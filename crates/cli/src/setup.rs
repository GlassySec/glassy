//! `helmlock setup claude-code`: install (or `--remove`) the helmlock hook in
//! Claude Code's user settings.
//!
//! It changes only `hooks` entries whose command runs `helmlock hook`, keeps
//! everything else (including key order), never touches OTEL settings, is
//! idempotent, backs up the file before any change, writes atomically, and
//! refuses to touch a file that isn't valid JSON.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

/// Hook events helmlock listens to, and whether they take a tool matcher.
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

/// Whether Claude Code may run the hook in the background. `PreToolUse` must
/// be synchronous: it is where policy decides before the tool runs (Phase
/// C). The others only record, so they never slow the agent, unless
/// provenance rules enforce (`sync_context`, Phase C, C2): then prompts and
/// tool results must be in the spool before the next tool call is decided.
pub fn is_async_with(event: &str, sync_context: bool) -> bool {
    match event {
        "PreToolUse" => false,
        "UserPromptSubmit" | "PostToolUse" | "PostToolUseFailure" => !sync_context,
        _ => true,
    }
}

/// The settings file: `$CLAUDE_CONFIG_DIR/settings.json` (Claude Code's own
/// override) or `~/.claude/settings.json`. Deliberately not
/// `HELMLOCK_CLAUDE_DIR`, which only says where to *import* from.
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

const PRE_TIMEOUT_FLAG: &str = " --pre-timeout ";

/// `cmd` without a `--pre-timeout N` argument.
pub fn without_pre_timeout(cmd: &str) -> String {
    match cmd.find(PRE_TIMEOUT_FLAG) {
        Some(i) => {
            let rest = &cmd[i + PRE_TIMEOUT_FLAG.len()..];
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            format!("{}{}", &cmd[..i], &rest[digits..])
        }
        None => cmd.to_owned(),
    }
}

/// The hook command as written for `opts`: when a rule asks, it carries the
/// pre-tool timeout (`--pre-timeout`), so the hook knows how long it may
/// wait for an approval before the agent kills it (Phase C, C3).
pub fn effective_command(cmd: &str, opts: &HookOptions) -> String {
    let base = without_pre_timeout(cmd);
    match opts.pre_timeout {
        Some(t) => format!("{base}{PRE_TIMEOUT_FLAG}{t}"),
        None => base,
    }
}

/// Does `cmd` run `helmlock hook` (any path, quoted or not), or the
/// an earlier name's (`glassbox hook`, `blackbox hook`)?
pub fn is_helmlock_hook(cmd: &str) -> bool {
    // Any arguments after `hook` (`--agent`, `--data-dir`): shared with
    // self-protection, which must recognize exactly the same entries.
    helmlock_core::guard::is_helmlock_hook_command(cmd)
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
#[cfg(test)]
pub fn apply(settings: &mut Value, command: Option<&str>) -> Result<Plan, String> {
    apply_with(settings, command, false)
}

/// How helmlock's hooks are written, from the policy (Phase C).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookOptions {
    /// Pre-tool hooks fail closed where the agent supports it (a rule
    /// asks or blocks).
    pub fail_closed: bool,
    /// Prompt and result hooks run synchronously (a provenance rule
    /// enforces).
    pub sync_context: bool,
    /// Pre-tool hook timeout in seconds, long enough to wait for an
    /// approval (a rule asks); `None`: the default.
    pub pre_timeout: Option<u64>,
}

/// [`apply`], with prompt and result hooks synchronous when provenance
/// rules enforce (see [`is_async_with`]).
#[cfg(test)]
pub fn apply_with(
    settings: &mut Value,
    command: Option<&str>,
    sync_context: bool,
) -> Result<Plan, String> {
    apply_opts(
        settings,
        command,
        &HookOptions {
            sync_context,
            ..HookOptions::default()
        },
    )
}

/// [`apply`] with every option.
pub fn apply_opts(
    settings: &mut Value,
    command: Option<&str>,
    opts: &HookOptions,
) -> Result<Plan, String> {
    // Only the pre-tool hook waits for approvals, so only it carries
    // `--pre-timeout`; the other events keep the plain command.
    let pre_command = command.map(|c| effective_command(c, opts));
    let plain_command = command.map(without_pre_timeout);
    let sync_context = opts.sync_context;
    // D2: PreToolUse fails closed once a rule asks or blocks (Claude Code
    // 2.1.295+ `onFailure`), so a broken install can't silently allow.
    let on_failure = |event: &str| (opts.fail_closed && event == "PreToolUse").then_some("block");
    let timeout = |event: &str| match (event, opts.pre_timeout) {
        ("PreToolUse", Some(t)) => t,
        _ => HOOK_TIMEOUT_SECS,
    };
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
        let command = if event == "PreToolUse" {
            pre_command.as_deref()
        } else {
            plain_command.as_deref()
        };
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
                if !is_helmlock_hook(cmd) {
                    return true;
                }
                had_ours = true;
                // Keep our existing entry only if it is exactly what we'd
                // write (an old async PreToolUse can't enforce: replace it).
                let keep = Some(cmd) == command
                    && !current_kept
                    && h.get("async").and_then(Value::as_bool).unwrap_or(false)
                        == is_async_with(event, sync_context)
                    && h.get("timeout").and_then(Value::as_u64) == Some(timeout(event))
                    && h.get("onFailure").and_then(Value::as_str) == on_failure(event);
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
                        "timeout": timeout(event),
                        "async": is_async_with(event, sync_context),
                    }]
                });
                if let Some(f) = on_failure(event) {
                    entry["hooks"][0]["onFailure"] = json!(f);
                }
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
            "{}.helmlock-backup-{stamp}",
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
    let tmp = path.with_extension("json.helmlock-tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(backup)
}

// ---- Claude Code OpenTelemetry → the local receiver (V1 A9) ---------------

/// What `setup claude-code --otel` writes into settings.json `env`. Tool
/// details (commands, MCP server names) go to the local receiver only;
/// prompt text isn't requested (transcripts already have it).
pub fn otel_env(port: u16) -> Vec<(&'static str, String)> {
    vec![
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1".into()),
        ("OTEL_LOGS_EXPORTER", "otlp".into()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf".into()),
        (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            format!("http://127.0.0.1:{port}"),
        ),
        ("OTEL_LOG_TOOL_DETAILS", "1".into()),
    ]
}

fn is_otel_key(k: &str) -> bool {
    k.starts_with("OTEL_") || k == "CLAUDE_CODE_ENABLE_TELEMETRY"
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct OtelPlan {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Add (or remove) helmlock's OpenTelemetry settings. Refuses to install if
/// any OpenTelemetry setting already exists with another value, in the
/// settings file or in the environment (`env_var`): someone else's telemetry
/// is never overwritten or redirected. Removal only deletes entries that
/// still have helmlock's values.
pub fn apply_otel(
    settings: &mut Value,
    install: bool,
    port: u16,
    env_var: &dyn Fn(&str) -> Option<String>,
) -> Result<OtelPlan, String> {
    let ours = otel_env(port);
    let mut plan = OtelPlan::default();
    let obj = settings
        .as_object_mut()
        .ok_or("the settings file isn't a JSON object")?;
    let env = obj
        .entry("env")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let env = env
        .as_object_mut()
        .ok_or("\"env\" in the settings file isn't an object")?;
    if !install {
        for (k, v) in &ours {
            if env.get(*k).and_then(Value::as_str) == Some(v.as_str()) {
                env.remove(*k);
                plan.removed.push((*k).to_owned());
            }
        }
        if env.is_empty() {
            obj.remove("env");
        }
        return Ok(plan);
    }
    let foreign: Vec<String> = env
        .iter()
        .filter(|(k, _)| is_otel_key(k))
        .filter(|(k, v)| {
            ours.iter()
                .find(|(o, _)| o == k)
                .is_none_or(|(_, ov)| v.as_str() != Some(ov.as_str()))
        })
        .map(|(k, _)| format!("{k} in the settings file"))
        .chain(
            [
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "OTEL_LOGS_EXPORTER",
                "OTEL_EXPORTER_OTLP_PROTOCOL",
                "OTEL_METRICS_EXPORTER",
                "CLAUDE_CODE_ENABLE_TELEMETRY",
            ]
            .iter()
            .filter(|k| {
                env_var(k).is_some_and(|v| {
                    ours.iter()
                        .find(|(o, _)| o == *k)
                        .is_none_or(|(_, ov)| *ov != v)
                })
            })
            .map(|k| format!("{k} in your environment")),
        )
        .collect();
    if !foreign.is_empty() {
        return Err(format!(
            "OpenTelemetry is already configured ({}). helmlock never overwrites or redirects existing telemetry. \
             To use helmlock's receiver, add a second exporter yourself or remove those settings first",
            foreign.join(", ")
        ));
    }
    for (k, v) in ours {
        if env.get(k).and_then(Value::as_str) != Some(v.as_str()) {
            env.insert(k.to_owned(), Value::String(v));
            plan.added.push(k.to_owned());
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "\"/opt/bin/helmlock\" hook";

    #[test]
    fn verbatim_windows_paths_are_simplified() {
        assert_eq!(
            simplify(Path::new(r"\\?\C:\Tools\helmlock.exe")),
            PathBuf::from(r"C:\Tools\helmlock.exe")
        );
        assert_eq!(
            simplify(Path::new(r"\\?\UNC\server\share\b.exe")),
            PathBuf::from(r"\\?\UNC\server\share\b.exe")
        );
        assert_eq!(
            simplify(Path::new("/usr/bin/helmlock")),
            PathBuf::from("/usr/bin/helmlock")
        );
    }

    #[test]
    fn recognizes_our_command_only() {
        for c in [
            "helmlock hook",
            "\"/usr/local/bin/helmlock\" hook",
            r#""C:\Tools\helmlock.exe" hook"#,
            "/x/helmlock hook",
            // Installs from before the renames (glassbox, then blackbox).
            "\"/old/bin/glassbox\" hook --agent codex --data-dir \"/d\"",
            r#""C:\Tools\glassbox.exe" hook"#,
            "\"/old/bin/blackbox\" hook",
            r#""C:\Tools\blackbox.exe" hook"#,
        ] {
            assert!(is_helmlock_hook(c), "{c}");
        }
        for c in [
            "helmlock hooks",
            "nothelmlock hook",
            "echo helmlock hook-ish",
            "my-helmlock hook",
            "python hook.py",
        ] {
            assert!(!is_helmlock_hook(c), "{c}");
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
        // PreToolUse decides before the tool runs (Phase C): synchronous.
        assert_eq!(s["hooks"]["PreToolUse"][1]["hooks"][0]["async"], false);
        assert_eq!(s["hooks"]["PostToolUse"][0]["hooks"][0]["async"], true);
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
    fn upgrades_an_async_pre_tool_hook_so_it_can_enforce() -> Result<(), String> {
        // What setup wrote before Phase C.
        let mut s = json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": CMD, "timeout": HOOK_TIMEOUT_SECS, "async": true}
        ]}]}});
        let plan = apply(&mut s, Some(CMD))?;
        assert!(
            plan.replaced.contains(&"PreToolUse".to_owned()),
            "{:?}",
            plan.replaced
        );
        assert_eq!(s["hooks"]["PreToolUse"].as_array().map(Vec::len), Some(1));
        assert_eq!(s["hooks"]["PreToolUse"][0]["hooks"][0]["async"], false);
        // Running setup again changes nothing.
        let again = apply(&mut s, Some(CMD))?;
        assert!(again.replaced.is_empty() && again.added.is_empty());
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
        apply(&mut s, Some("\"/old/place/helmlock\" hook"))?;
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

#[cfg(test)]
mod otel_tests {
    use super::*;
    use serde_json::json;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn installs_removes_and_never_overwrites() {
        let mut s = json!({"model": "x", "env": {"FOO": "1"}});
        let plan = apply_otel(&mut s, true, 4318, &no_env).expect("installs");
        assert_eq!(plan.added.len(), 5);
        assert_eq!(
            s["env"]["OTEL_EXPORTER_OTLP_ENDPOINT"],
            "http://127.0.0.1:4318"
        );
        assert_eq!(s["env"]["FOO"], "1");
        // Idempotent.
        assert_eq!(
            apply_otel(&mut s, true, 4318, &no_env)
                .expect("again")
                .added
                .len(),
            0
        );
        // Removal deletes only ours.
        let plan = apply_otel(&mut s, false, 4318, &no_env).expect("removes");
        assert_eq!(plan.removed.len(), 5);
        assert_eq!(s["env"], json!({"FOO": "1"}));

        // Someone else's telemetry: refused, nothing changed.
        let mut theirs =
            json!({"env": {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example.test"}});
        let before = theirs.clone();
        let err = apply_otel(&mut theirs, true, 4318, &no_env).expect_err("refused");
        assert!(err.contains("OTEL_EXPORTER_OTLP_ENDPOINT"), "{err}");
        assert_eq!(theirs, before);
        let env = |k: &str| (k == "OTEL_LOGS_EXPORTER").then(|| "console".to_owned());
        let err = apply_otel(&mut json!({}), true, 4318, &env).expect_err("env refused");
        assert!(err.contains("your environment"), "{err}");
        // Removal leaves values that aren't ours.
        let mut changed = json!({"env": {"OTEL_LOGS_EXPORTER": "console"}});
        assert!(
            apply_otel(&mut changed, false, 4318, &no_env)
                .expect("ok")
                .removed
                .is_empty()
        );
        assert_eq!(changed["env"]["OTEL_LOGS_EXPORTER"], "console");
    }
}
