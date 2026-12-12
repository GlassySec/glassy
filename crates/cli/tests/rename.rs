//! Compatibility with the product's earlier names (glassbox, then blackbox),
//! with the real binary (docs/RENAMING.md): old environment variables,
//! database files, data directories, hook entries and hook files keep
//! working or are cleanly replaced.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::json;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The binary with every agent and directory pointed into `tmp`, and no
/// `HELMLOCK_DATA_DIR`: callers choose how the data directory is given.
fn helmlock(tmp: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_helmlock"));
    let none = tmp.join("absent");
    c.env_remove("HELMLOCK_DATA_DIR")
        .env_remove("GLASSBOX_DATA_DIR")
        .env("HELMLOCK_LOG", "error")
        .env("HELMLOCK_CLAUDE_DIR", none.join("claude"))
        .env("CLAUDE_CONFIG_DIR", none.join("claude-config"))
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("HELMLOCK_CURSOR_USER_DIR", none.join("cursor-user"));
    c
}

fn hook(mut cmd: Command, payload: &serde_json::Value) -> R<Output> {
    let mut child = cmd
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(payload.to_string().as_bytes())?;
    Ok(child.wait_with_output()?)
}

#[test]
fn old_environment_variables_still_work_with_a_warning_except_in_the_hook() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("old-data");
    let out = helmlock(tmp.path())
        .env("GLASSBOX_DATA_DIR", &data)
        .args(["policy", "set", "secret-read.ssh", "block"])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GLASSBOX_DATA_DIR is deprecated; set HELMLOCK_DATA_DIR instead"),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("deprecated").count(),
        1,
        "warned once: {stderr}"
    );
    assert!(
        data.join("rules.toml").exists(),
        "the old variable chose the data directory"
    );

    // The hook honors it too (the block applies), but prints no warning: its
    // stderr goes to the agent.
    let mut cmd = helmlock(tmp.path());
    cmd.env("GLASSBOX_DATA_DIR", &data);
    let out = hook(
        cmd,
        &json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": "t", "tool_input": {"command": "cat ~/.ssh/id_rsa"}}),
    )?;
    let reply = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(reply.contains("\"deny\""), "{reply}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("deprecated"));

    // The new name wins when both are set.
    let new = tmp.path().join("new-data");
    let out = helmlock(tmp.path())
        .env("GLASSBOX_DATA_DIR", &data)
        .env("HELMLOCK_DATA_DIR", &new)
        .args(["policy", "set", "secret-read.ssh", "block"])
        .output()?;
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("deprecated"));
    assert!(new.join("rules.toml").exists());
    Ok(())
}

#[test]
fn a_data_directory_with_an_old_database_file_is_used_as_is() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    // Create a database, then give it the previous name, as a folder moved
    // over from a glassbox install would have.
    let projects = tmp.path().join("projects");
    std::fs::create_dir_all(&projects)?;
    let out = helmlock(tmp.path())
        .env("HELMLOCK_DATA_DIR", &data)
        .args(["import", "--path"])
        .arg(&projects)
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::rename(data.join("helmlock.db"), data.join("glassbox.db"))?;
    for ext in ["-wal", "-shm"] {
        let _ = std::fs::rename(
            data.join(format!("helmlock.db{ext}")),
            data.join(format!("glassbox.db{ext}")),
        );
    }
    let out = helmlock(tmp.path())
        .env("HELMLOCK_DATA_DIR", &data)
        .arg("verify")
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !data.join("helmlock.db").exists(),
        "the old file was used, not a new empty database"
    );
    Ok(())
}

#[test]
fn install_replaces_an_old_copilot_hooks_file() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let copilot = tmp.path().join("copilot");
    std::fs::create_dir_all(copilot.join("hooks"))?;
    // What `glassbox install --agent copilot-cli` wrote.
    let old = copilot.join("hooks").join("glassbox.json");
    std::fs::write(
        &old,
        json!({"version": 1, "hooks": {"PreToolUse": [
            {"type": "command", "bash": "\"/old/bin/glassbox\" hook --agent copilot-cli", "timeoutSec": 10}
        ]}})
        .to_string(),
    )?;
    // Someone else's file in the same folder is left alone.
    let theirs = copilot.join("hooks").join("team.json");
    std::fs::write(
        &theirs,
        json!({"version": 1, "hooks": {"PreToolUse": [{"type": "command", "bash": "./audit.sh"}]}})
            .to_string(),
    )?;
    let out = helmlock(tmp.path())
        .env("HELMLOCK_DATA_DIR", &data)
        .env("COPILOT_HOME", &copilot)
        .args(["install", "--agent", "copilot-cli"])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!old.exists(), "the old file is gone");
    assert!(copilot.join("hooks").join("helmlock.json").exists());
    assert!(theirs.exists());
    Ok(())
}

/// Linux only: the default data directory follows `XDG_DATA_HOME` there;
/// macOS and Windows use system folders a test can't redirect.
#[cfg(target_os = "linux")]
#[test]
fn an_old_default_data_directory_is_detected_and_protected() -> R {
    let tmp = tempfile::tempdir()?;
    let xdg = tmp.path().join("xdg");
    let old = xdg.join("glassbox");
    std::fs::create_dir_all(&old)?;
    std::fs::write(old.join("glassbox.db"), b"")?;

    // `doctor` says how to move it, and never moves it.
    let out = helmlock(tmp.path())
        .env("XDG_DATA_HOME", &xdg)
        .arg("doctor")
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("found data from an earlier name"),
        "{stderr}"
    );
    assert!(stderr.contains(&old.display().to_string()), "{stderr}");
    assert!(old.join("glassbox.db").exists());

    // Self-protection covers it: an agent can't read or delete it.
    let mut cmd = helmlock(tmp.path());
    cmd.env("XDG_DATA_HOME", &xdg)
        .env("HELMLOCK_DATA_DIR", tmp.path().join("data"));
    let out = hook(
        cmd,
        &json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": "t",
            "tool_input": {"command": format!("rm -rf {}", old.display())}}),
    )?;
    let reply = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(reply.contains("\"deny\""), "{reply}");
    assert!(reply.contains("protects its own data"), "{reply}");
    Ok(())
}
