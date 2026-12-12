//! Self-protection through the hook (Phase C, C4): on by default, during a
//! pause, for every agent; settings edits that keep helmlock's hooks pass.

use std::path::{Path, PathBuf};
use std::time::Instant;

use helmlock_core::policy::{Decision, Receipt};
use helmlock_hooks::Reply;
use helmlock_hooks::agents::AgentKind;
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const NOW: i64 = 1_790_000_000_000;

struct Home {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    data: PathBuf,
}

fn home() -> R<Home> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let data = home.join(".local/share/helmlock");
    std::fs::create_dir_all(&data)?;
    std::fs::create_dir_all(home.join(".claude"))?;
    Ok(Home {
        _tmp: tmp,
        home,
        data,
    })
}

fn run(h: &Home, agent: AgentKind, payload: Value) -> Reply {
    let home = h.home.to_string_lossy().into_owned();
    let env = move |k: &str| (k == "HOME").then(|| home.clone());
    helmlock_hooks::run_for(
        agent,
        &env,
        Some(&h.data),
        payload.to_string().as_bytes(),
        NOW,
        Instant::now(),
    )
}

fn bash(cmd: &str) -> Value {
    json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo", "tool_name": "Bash", "tool_use_id": "t", "tool_input": {"command": cmd}})
}

fn denied(r: &Reply) -> bool {
    let v: Value = serde_json::from_slice(&r.stdout).unwrap_or(Value::Null);
    v["hookSpecificOutput"]["permissionDecision"] == "deny" || r.exit_code == 2
}

fn receipts(data: &Path) -> Vec<(String, bool, bool)> {
    let mut v = Vec::new();
    for f in std::fs::read_dir(data.join("spool"))
        .into_iter()
        .flatten()
        .flatten()
    {
        for line in std::fs::read_to_string(f.path())
            .unwrap_or_default()
            .lines()
        {
            if let Some(Receipt::Decision(d)) = Receipt::from_line(line.as_bytes()) {
                v.push((
                    d.rules.first().map(|r| r.id.clone()).unwrap_or_default(),
                    d.enforced,
                    d.policy.paused,
                ));
            }
        }
    }
    v
}

#[test]
fn protected_by_default_and_during_a_pause() -> R {
    let h = home()?;
    // The default policy observes everything, yet helmlock protects itself.
    for cmd in [
        "rm -rf ~/.local/share/helmlock",
        "cat ~/.local/share/helmlock/helmlock.db",
        "helmlock pause --for 24h",
    ] {
        assert!(denied(&run(&h, AgentKind::ClaudeCode, bash(cmd))), "{cmd}");
    }
    assert!(
        !denied(&run(
            &h,
            AgentKind::ClaudeCode,
            bash("cat ~/.local/share/helmlock/rules.toml")
        )),
        "policy stays readable"
    );
    assert!(!denied(&run(&h, AgentKind::ClaudeCode, bash("ls -la"))));

    helmlock_hooks::pause::start(&h.data, NOW, std::time::Duration::from_secs(600), "")?;
    let r = run(
        &h,
        AgentKind::ClaudeCode,
        bash("rm -rf ~/.local/share/helmlock/spool"),
    );
    assert!(denied(&r), "a pause doesn't lift self-protection");
    let last = receipts(&h.data).pop().ok_or("receipt")?;
    assert_eq!(last, ("self-protection.data".to_owned(), true, true));
    Ok(())
}

#[test]
fn every_agent_is_protected() -> R {
    let h = home()?;
    let codex = json!({"session_id": "c", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo", "tool_name": "Bash", "tool_use_id": "x", "tool_input": {"command": ["bash", "-lc", "rm -rf ~/.local/share/helmlock"]}});
    let cursor = json!({"conversation_id": "u", "hook_event_name": "beforeShellExecution", "cursor_version": "2", "command": "helmlock install --remove"});
    let gemini = json!({"session_id": "g", "hook_event_name": "BeforeTool", "cwd": "/tmp/demo", "tool_name": "read_file", "tool_input": {"absolute_path": h.data.join("helmlock.db").to_string_lossy()}});
    for (agent, p) in [
        (AgentKind::Codex, codex),
        (AgentKind::Cursor, cursor),
        (AgentKind::Gemini, gemini),
    ] {
        let r = run(&h, agent, p);
        assert_eq!(r.exit_code, 2, "{agent:?}");
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("helmlock"),
            "{agent:?}"
        );
    }
    Ok(())
}

#[test]
fn settings_edits_that_keep_the_hooks_pass() -> R {
    let h = home()?;
    let settings = h.home.join(".claude/settings.json");
    std::fs::write(
        &settings,
        r#"{"permissions": {"allow": ["Bash(ls)"]}, "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "\"/opt/helmlock\" hook", "async": false}]}]}}"#,
    )?;
    let edit = |old: &str, new: &str| {
        json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo", "tool_name": "Edit", "tool_use_id": "e",
               "tool_input": {"file_path": settings.to_string_lossy(), "old_string": old, "new_string": new}})
    };
    assert!(!denied(&run(
        &h,
        AgentKind::ClaudeCode,
        edit("Bash(ls)", "Bash(ls)\", \"Bash(pwd)")
    )));
    assert!(denied(&run(
        &h,
        AgentKind::ClaudeCode,
        edit("\"/opt/helmlock\" hook", "true")
    )));
    assert!(denied(&run(
        &h,
        AgentKind::ClaudeCode,
        edit(
            "{\"permissions\"",
            "{\"disableAllHooks\": true, \"permissions\""
        )
    )));
    assert!(denied(&run(
        &h,
        AgentKind::ClaudeCode,
        // Quoted: unquoted, a shell (and the guard) would eat a Windows
        // path's backslashes.
        bash(&format!(
            "sed -i 's/hook/x/' '{}'",
            settings.to_string_lossy()
        ))
    )));
    // The project's own settings file is protected the same way.
    let project = json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo", "tool_name": "Write", "tool_use_id": "w",
                         "tool_input": {"file_path": "/tmp/demo/.claude/settings.json", "content": "{\"disableAllHooks\": true}"}});
    assert!(denied(&run(&h, AgentKind::ClaudeCode, project)));
    // Unrelated decisions keep working.
    let r = run(&h, AgentKind::ClaudeCode, bash("cat ~/.ssh/id_rsa"));
    assert!(!denied(&r));
    assert!(
        receipts(&h.data)
            .iter()
            .all(|(id, _, _)| id.starts_with("self-protection."))
    );
    let _ = Decision::Block;
    Ok(())
}
