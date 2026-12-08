//! Runs the real `glassbox` binary against the synthetic fixtures.

use std::path::Path;
use std::process::Command;

type R = Result<(), Box<dyn std::error::Error>>;

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

fn glassbox(data: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_glassbox"));
    let none = data.join("absent");
    c.env("GLASSBOX_DATA_DIR", data)
        .env("GLASSBOX_LOG", "error")
        // Never read real agent data on the test machine (Claude Code included).
        .env("GLASSBOX_CLAUDE_DIR", none.join("claude"))
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("GLASSBOX_CURSOR_USER_DIR", none.join("cursor-user"));
    c
}

#[test]
fn import_path_reports_and_is_idempotent() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");

    let out = glassbox(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("Imported 35 new events"), "{stdout}");
    assert!(
        stdout.contains("4 sessions, 35 events in total"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Skipped 1 malformed lines, 1 records of unknown type"),
        "{stdout}"
    );
    assert!(data.join("glassbox.db").exists());

    let again = glassbox(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    let stdout = String::from_utf8(again.stdout)?;
    assert!(stdout.contains("Imported 0 new events"), "{stdout}");
    assert!(stdout.contains("35 events in total"), "{stdout}");
    Ok(())
}

#[test]
fn import_of_missing_dir_explains_and_succeeds() -> R {
    let tmp = tempfile::tempdir()?;
    let out = glassbox(&tmp.path().join("data"))
        .arg("import")
        .arg("--path")
        .arg(tmp.path().join("nope"))
        .output()?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("No Claude Code transcripts found"));
    // Nothing is created when there's nothing to import.
    assert!(!tmp.path().join("data").exists());
    Ok(())
}

#[test]
fn verify_passes_then_reports_tampering_at_the_record() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let empty = glassbox(&data).arg("verify").output()?;
    assert!(String::from_utf8(empty.stdout)?.contains("Nothing recorded yet"));

    let import = glassbox(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    assert!(import.status.success());

    let ok = glassbox(&data).arg("verify").output()?;
    let out = String::from_utf8(ok.stdout)?;
    assert!(ok.status.success(), "{out}");
    assert!(out.contains("Checked 38 ledger records"), "{out}");
    assert!(
        out.contains("The latest checkpoint covers records 1–38"),
        "{out}"
    );
    assert!(out.contains("OK: the ledger is intact."), "{out}");

    // Someone with file access edits a record behind the triggers' back.
    {
        let store = glassbox_store::Store::open_data_dir(&glassbox_store::DataDir::at(&data))?;
        store.conn().execute_batch(
            "DROP TRIGGER ledger_no_update;
             UPDATE ledger SET record = replace(record, '\"line\":', '\"line\": ') WHERE seq = 5;",
        )?;
    }
    let bad = glassbox(&data).arg("verify").output()?;
    let out = String::from_utf8(bad.stdout)?;
    assert_eq!(bad.status.code(), Some(1), "{out}");
    assert!(out.contains("FAILED at record 5"), "{out}");

    // A replaced signing key is reported too.
    std::fs::write(data.join("checkpoint-signing.key"), "22".repeat(32))?;
    let key = glassbox(&data).arg("verify").output()?;
    assert_eq!(key.status.code(), Some(1));
    assert!(String::from_utf8(key.stdout)?.contains("signing key was replaced"));
    Ok(())
}

#[test]
fn search_prints_highlighted_hits_and_exit_codes() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    assert!(
        glassbox(&data)
            .arg("import")
            .arg("--path")
            .arg(fixtures())
            .output()?
            .status
            .success()
    );

    let hit = glassbox(&data)
        .args(["search", "\"cannot find\""])
        .output()?;
    let out = String::from_utf8(hit.stdout)?;
    assert!(hit.status.success(), "{out}");
    assert!(out.contains("[cannot find]"), "non-TTY highlight: {out}");
    assert!(out.contains("session sess-normal"), "{out}");
    assert!(out.contains("1 result."), "{out}");

    let none = glassbox(&data).args(["search", "zzzzzz"]).output()?;
    assert_eq!(none.status.code(), Some(1));
    let bad = glassbox(&data).args(["search", "ab"]).output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8(bad.stderr)?.contains("at least 3 characters"));
    Ok(())
}

#[test]
fn search_output_never_carries_terminal_escapes() -> R {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("projects");
    std::fs::create_dir_all(root.join("p"))?;
    // A prompt containing an ANSI escape sequence (hostile content).
    std::fs::write(
        root.join("p/evil.jsonl"),
        "{\"type\":\"user\",\"uuid\":\"e1\",\"sessionId\":\"evil\",\"timestamp\":\"2026-03-01T00:00:00Z\",\"message\":{\"content\":\"EVILMARK \\u001b[2J\\u001b]0;pwned\\u0007 done\"}}\n",
    )?;
    let data = tmp.path().join("data");
    assert!(
        glassbox(&data)
            .arg("import")
            .arg("--path")
            .arg(&root)
            .output()?
            .status
            .success()
    );
    let out = glassbox(&data).args(["search", "EVILMARK"]).output()?;
    assert!(out.status.success());
    assert!(
        !out.stdout.contains(&0x1b),
        "escape byte leaked to the terminal"
    );
    assert!(!out.stdout.contains(&0x07));
    assert!(String::from_utf8(out.stdout)?.contains("EVILMARK"));
    Ok(())
}

#[test]
fn export_formats_redaction_and_errors() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    assert!(
        glassbox(&data)
            .arg("import")
            .arg("--path")
            .arg(fixtures())
            .output()?
            .status
            .success()
    );

    let md = glassbox(&data)
        .args(["export", "sess-normal", "--format", "md"])
        .output()?;
    assert!(md.status.success());
    let text = String::from_utf8(md.stdout)?;
    assert!(text.starts_with("# `Fix the failing build`"), "{text}");
    assert!(text.contains("Exit code 101 (best-effort)"), "{text}");
    // Findings name the controls they are evidence for, never "unverified".
    assert!(text.contains("relevant to `SOC2:"), "{text}");
    assert!(!text.contains("unverified"), "{text}");

    // Raw records only for JSON, and only into an owner-only file.
    let refused = glassbox(&data)
        .args(["export", "sess-normal", "--format", "html", "--no-redact"])
        .output()?;
    assert_eq!(refused.status.code(), Some(2));
    let out = tmp.path().join("raw.json");
    let raw = glassbox(&data)
        .args([
            "export",
            "sess-normal",
            "--format",
            "json",
            "--no-redact",
            "-o",
        ])
        .arg(&out)
        .output()?;
    assert!(
        raw.status.success(),
        "{}",
        String::from_utf8_lossy(&raw.stderr)
    );
    assert!(String::from_utf8(raw.stderr)?.contains("NOT redacted"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
    assert_eq!(v["redacted"], false);
    assert!(
        v["events"][0]["raw_record"]
            .as_str()
            .is_some_and(|r| r.contains("\"promptId\""))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    }

    let missing = glassbox(&data)
        .args(["export", "nope", "--format", "json"])
        .output()?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stderr)?.contains("no session \"nope\""));

    // HTML goes to glassbox-<id>.html in the current directory (if this
    // build includes the export bundle).
    let html = glassbox(&data)
        .current_dir(tmp.path())
        .args(["export", "sess-normal"])
        .output()?;
    if html.status.success() {
        let file = std::fs::read_to_string(tmp.path().join("glassbox-sess-normal.html"))?;
        assert!(file.contains("default-src 'none'"));
    } else {
        assert!(String::from_utf8(html.stderr)?.contains("pnpm -C web build"));
    }
    Ok(())
}

/// Run `glassbox hook` with `payload` on stdin.
fn run_hook(
    data: &Path,
    payload: &[u8],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    use std::io::Write as _;
    let mut child = glassbox(data)
        .arg("hook")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(payload)?;
    Ok(child.wait_with_output()?)
}

#[test]
fn hook_spools_silently_and_always_exits_zero() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let out = run_hook(
        &data,
        br#"{"session_id":"s-1","hook_event_name":"UserPromptSubmit","prompt_id":"p","prompt":"hello hook","cwd":"/tmp/demo"}"#,
    )?;
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "the hook prints nothing"
    );
    let spool = std::fs::read_to_string(data.join("spool/s-1.jsonl"))?;
    assert_eq!(spool.lines().count(), 1);

    for junk in [
        &b"not json at all"[..],
        b"",
        b"{\"session_id\":\"../../x\"}",
    ] {
        assert_eq!(run_hook(&data, junk)?.status.code(), Some(0));
    }
    assert!(!tmp.path().join("x.jsonl").exists(), "no path traversal");

    // A stdin that never closes: the hook still exits 0 within its deadline.
    let started = std::time::Instant::now();
    let mut child = glassbox(&data)
        .arg("hook")
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let _keep_open = child.stdin.take();
    let status = child.wait()?;
    assert_eq!(status.code(), Some(0));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );

    // The spooled prompt is imported.
    let import = glassbox(&data)
        .env("GLASSBOX_LOG", "warn")
        .arg("import")
        .arg("--path")
        .arg(tmp.path().join("none"))
        .output()?;
    let import_log = format!(
        "import stdout: {}\nimport stderr: {}",
        String::from_utf8_lossy(&import.stdout),
        String::from_utf8_lossy(&import.stderr)
    );
    assert!(import.status.success(), "{import_log}");
    let hit = glassbox(&data)
        .args(["search", "\"hello hook\""])
        .output()?;
    let found = String::from_utf8_lossy(&hit.stdout).into_owned();
    assert!(
        found.contains("session s-1"),
        "search exit {:?}\nsearch stdout: {found}\nsearch stderr: {}\n{import_log}\nspool: {:?}",
        hit.status.code(),
        String::from_utf8_lossy(&hit.stderr),
        std::fs::read_dir(data.join("spool"))?
            .flatten()
            .map(|e| (e.file_name(), e.metadata().map(|m| m.len()).unwrap_or(0)))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn setup_and_doctor_round_trip() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let settings = tmp.path().join("claude/settings.json");
    std::fs::create_dir_all(tmp.path().join("claude"))?;
    std::fs::write(
        &settings,
        "{\"theme\": \"dark\", \"env\": {\"OTEL_LOGS_EXPORTER\": \"otlp\"}}",
    )?;

    let dry = glassbox(&data)
        .args(["setup", "claude-code", "--dry-run", "--settings"])
        .arg(&settings)
        .output()?;
    assert!(dry.status.success());
    assert!(String::from_utf8(dry.stdout)?.contains("Dry run"));
    assert!(
        !std::fs::read_to_string(&settings)?.contains("hook"),
        "dry run writes nothing"
    );

    let install = glassbox(&data)
        .args(["setup", "claude-code", "--settings"])
        .arg(&settings)
        .output()?;
    assert!(install.status.success());
    let text = std::fs::read_to_string(&settings)?;
    assert!(
        text.contains("\"async\": true") && text.contains(" hook --data-dir "),
        "{text}"
    );
    assert!(
        text.contains("OTEL_LOGS_EXPORTER"),
        "OTEL settings untouched"
    );
    assert!(
        text.find("\"theme\"") < text.find("\"env\""),
        "key order kept"
    );
    let backups = std::fs::read_dir(tmp.path().join("claude"))?
        .filter(|e| {
            e.as_ref()
                .is_ok_and(|e| e.file_name().to_string_lossy().contains("glassbox-backup"))
        })
        .count();
    assert_eq!(backups, 1);

    let again = glassbox(&data)
        .args(["setup", "claude-code", "--settings"])
        .arg(&settings)
        .output()?;
    assert!(String::from_utf8(again.stdout)?.contains("already installed"));

    let doctor = glassbox(&data)
        .args(["doctor", "--settings"])
        .arg(&settings)
        .output()?;
    let report = String::from_utf8(doctor.stdout)?;
    assert!(report.contains("Claude Code: hooks intact"), "{report}");
    assert!(!report.contains("[FAIL]"), "{report}");

    // Broken JSON is never overwritten.
    std::fs::write(&settings, "{ broken")?;
    let refused = glassbox(&data)
        .args(["setup", "claude-code", "--settings"])
        .arg(&settings)
        .output()?;
    assert!(!refused.status.success());
    assert_eq!(std::fs::read_to_string(&settings)?, "{ broken");

    std::fs::write(&settings, "{}")?;
    let _ = glassbox(&data)
        .args(["setup", "claude-code", "--settings"])
        .arg(&settings)
        .output()?;
    let removed = glassbox(&data)
        .args(["setup", "claude-code", "--remove", "--settings"])
        .arg(&settings)
        .output()?;
    assert!(removed.status.success());
    assert_eq!(std::fs::read_to_string(&settings)?.trim(), "{}");
    Ok(())
}

#[test]
fn purge_deletes_only_glassbox_files_and_needs_confirmation() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let out = glassbox(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    assert!(out.status.success());
    // Something glassbox didn't create, e.g. GLASSBOX_DATA_DIR pointed at a busy folder.
    std::fs::write(data.join("notes.txt"), "keep me")?;

    // No terminal and no --yes: refuses, deletes nothing.
    let out = glassbox(&data)
        .arg("purge")
        .stdin(std::process::Stdio::null())
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(data.join("glassbox.db").exists());

    let out = glassbox(&data).args(["purge", "--yes"]).output()?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("Deleted."), "{stdout}");
    assert!(!data.join("glassbox.db").exists());
    assert!(!data.join("checkpoint-signing.key").exists());
    assert_eq!(std::fs::read_to_string(data.join("notes.txt"))?, "keep me");

    // Nothing left to delete.
    let out = glassbox(&data).args(["purge", "--yes"]).output()?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("Nothing to delete"));
    Ok(())
}

#[test]
fn demo_serves_synthetic_data_without_touching_the_real_data_dir() -> R {
    use std::io::{BufRead as _, BufReader};
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let scratch = tmp.path().join("tmp");
    std::fs::create_dir(&scratch)?;
    let mut child = glassbox(&data)
        .args(["demo", "--no-open", "--port", "0"])
        .env("TMPDIR", &scratch)
        .env("TMP", &scratch)
        .env("TEMP", &scratch)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut url = None;
    for line in BufReader::new(stdout).lines() {
        let line = line?;
        if let Some(u) = line.trim().strip_prefix("http://127.0.0.1:") {
            url = Some(u.to_owned());
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(url.is_some(), "the demo printed no sign-in link");
    let demo = scratch.join("glassbox-demo");
    assert!(demo.join(".glassbox-demo").exists());
    assert!(demo.join("data").join("glassbox.db").exists());
    assert!(!data.exists(), "demo must not create the real data dir");
    Ok(())
}

#[test]
fn import_reads_other_agents_from_their_homes() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    let codex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/codex");
    let gemini_home = tmp.path().join("gemini-home");
    // GEMINI_CLI_HOME holds `.gemini/tmp`.
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ingest/tests/fixtures/gemini/tmp/abc123/chats");
    let dst = gemini_home.join(".gemini/tmp/abc123/chats");
    std::fs::create_dir_all(&dst)?;
    for f in std::fs::read_dir(&src)? {
        let f = f?;
        std::fs::copy(f.path(), dst.join(f.file_name()))?;
    }
    let out = glassbox(&data)
        .arg("import")
        .env("CODEX_HOME", &codex)
        .env("GEMINI_CLI_HOME", &gemini_home)
        .output()?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("2 sessions"), "{stdout}");
    assert!(
        !stdout.contains("No Claude Code transcripts") || stdout.contains("Imported"),
        "{stdout}"
    );
    let hits = glassbox(&data).args(["search", "cargo test"]).output()?;
    assert_eq!(
        hits.status.code(),
        Some(0),
        "the Codex command is searchable"
    );
    Ok(())
}
