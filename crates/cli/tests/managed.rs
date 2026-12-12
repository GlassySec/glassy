//! Managed installs (Phase C, C8b): `install --managed` staged under a
//! temporary `--system-root`, so it runs unprivileged on every OS. The org
//! floor then holds from the managed copy alone (no login, a user's own
//! `team.json` can't swap the key), pausing is refused, login is pinned to
//! the managed server, and `doctor --managed` checks it all.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use helmlock_core::org_policy::OrgPolicy;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn helmlock(data: &Path, managed: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_helmlock"));
    let none = data.with_file_name("none");
    c.arg("--managed-dir")
        .arg(managed)
        .env("HELMLOCK_DATA_DIR", data)
        .env("HELMLOCK_LOG", "error")
        .env("HELMLOCK_CLAUDE_DIR", none.join("claude"))
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("HELMLOCK_CURSOR_USER_DIR", none.join("cursor-user"));
    c
}

/// A system path under the staging root, as `--system-root` places it.
fn staged(root: &Path, system: &str) -> PathBuf {
    let rel: PathBuf = Path::new(system)
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .collect();
    root.join(rel)
}

fn managed_dir(root: &Path) -> PathBuf {
    if cfg!(windows) {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        staged(root, &format!(r"{pd}\helmlock"))
    } else if cfg!(target_os = "macos") {
        staged(root, "/Library/Application Support/helmlock")
    } else {
        staged(root, "/etc/helmlock")
    }
}

fn hook(data: &Path, managed: &Path, cmd: &str) -> R<Output> {
    let mut child = helmlock(data, managed)
        .args(["hook", "--agent", "codex"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(
        serde_json::json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": "t", "tool_input": {"command": cmd}})
        .to_string()
        .as_bytes(),
    )?;
    Ok(child.wait_with_output()?)
}

#[test]
fn managed_install_holds_the_floor_and_doctor_checks_it() -> R {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("system");
    let data = tmp.path().join("data");
    let mdir = managed_dir(&root);
    let org_key = helmlock_core::ledger::signing_key_from_seed(&[11u8; 32]);
    let public = hexs(org_key.verifying_key().as_bytes());
    let mut doc = OrgPolicy {
        org: "acme".into(),
        version: 4,
        policy: "[decisions]\n\"secret-read.ssh\" = \"block\"\n".into(),
        exemptions: vec![],
        allow_pause: true,
        created_at: 1,
        signature: String::new(),
    };
    doc.sign(&org_key);
    let policy_file = tmp.path().join("org-policy.json");
    std::fs::write(&policy_file, serde_json::to_vec(&doc)?)?;

    // A policy file signed by another key is refused before anything is written.
    let out = helmlock(&data, &mdir)
        .args(["install", "--managed", "--org", "acme", "--policy-key"])
        .arg(hexs(
            helmlock_core::ledger::signing_key_from_seed(&[12u8; 32])
                .verifying_key()
                .as_bytes(),
        ))
        .arg("--policy-file")
        .arg(&policy_file)
        .arg("--system-root")
        .arg(&root)
        .output()?;
    assert!(!out.status.success());
    assert!(!root.exists(), "nothing written");

    let out = helmlock(&data, &mdir)
        .args([
            "install",
            "--managed",
            "--server",
            "https://helmlock.example.test",
            "--org",
            "acme",
            "--policy-key",
            &public,
            "--no-pause",
            "--lock",
        ])
        .arg("--policy-file")
        .arg(&policy_file)
        .arg("--system-root")
        .arg(&root)
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(mdir.join("managed.toml").exists());
    assert!(mdir.join("org-policy.json").exists());
    // Claude Code's drop-in: managed hooks only, calling the staged binary.
    let claude = if cfg!(windows) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        staged(
            &root,
            &format!(r"{pf}\ClaudeCode\managed-settings.d\helmlock.json"),
        )
    } else if cfg!(target_os = "macos") {
        staged(
            &root,
            "/Library/Application Support/ClaudeCode/managed-settings.d/helmlock.json",
        )
    } else {
        staged(&root, "/etc/claude-code/managed-settings.d/helmlock.json")
    };
    let settings: serde_json::Value = serde_json::from_slice(&std::fs::read(&claude)?)?;
    assert_eq!(settings["allowManagedHooksOnly"], true);
    let cmd = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .ok_or("command")?;
    assert!(
        cmd.contains("--managed-dir") && cmd.contains(" hook"),
        "{cmd}"
    );
    assert!(
        !cmd.contains("--data-dir"),
        "per-user data directories: {cmd}"
    );

    // The developer loosens the rule and pins another key: the floor holds.
    std::fs::create_dir_all(&data)?;
    std::fs::write(
        data.join("rules.toml"),
        "[decisions]\n\"secret-read.ssh\" = \"observe\"\n",
    )?;
    let other = hexs(
        helmlock_core::ledger::signing_key_from_seed(&[13u8; 32])
            .verifying_key()
            .as_bytes(),
    );
    std::fs::write(
        data.join("team.json"),
        serde_json::json!({"server": "https://elsewhere.example.test", "token": "t", "device_id": "d", "org": "acme", "policy_key": other}).to_string(),
    )?;
    let out = hook(&data, &mdir, "cat ~/.ssh/id_rsa")?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "blocked by the managed floor: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hook(&data, &mdir, "ls -la")?.status.code(), Some(0));

    // Pausing is refused, and login is pinned to the managed server.
    let out = helmlock(&data, &mdir)
        .args(["pause", "--for", "10m"])
        .output()?;
    assert!(!out.status.success());
    std::fs::remove_file(data.join("team.json"))?;
    let out = helmlock(&data, &mdir)
        .args(["login", "http://127.0.0.1:9"])
        .output()?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("managed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // doctor --managed: everything present and valid; ownership is the
    // test user's, so it fails there (unless the test runs as root).
    let out = helmlock(&data, &mdir)
        .args(["doctor", "--managed"])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("managed.toml is valid"), "{text}");
    assert!(text.contains("policy version 4 verifies"), "{text}");
    assert!(text.contains("Claude Code: managed hooks in"), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata(tmp.path())?.uid() != 0 {
            assert!(!out.status.success());
            assert!(text.contains("not root"), "{text}");
        }
    }
    #[cfg(windows)]
    assert!(text.contains("icacls"), "{text}");

    // A tampered managed policy copy is caught.
    let good = std::fs::read_to_string(mdir.join("org-policy.json"))?;
    std::fs::write(mdir.join("org-policy.json"), good.replace("block", "warn"))?;
    let text = String::from_utf8_lossy(
        &helmlock(&data, &mdir)
            .args(["doctor", "--managed"])
            .output()?
            .stdout,
    )
    .into_owned();
    assert!(text.contains("doesn't verify"), "{text}");
    std::fs::write(mdir.join("org-policy.json"), good)?;

    // Removal takes it all out again.
    let out = helmlock(&data, &mdir)
        .args(["install", "--managed", "--remove", "--system-root"])
        .arg(&root)
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!mdir.join("managed.toml").exists());
    assert!(!claude.exists());
    Ok(())
}
