//! Runs the real `blackbox` binary against the synthetic fixtures.

use std::path::Path;
use std::process::Command;

type R = Result<(), Box<dyn std::error::Error>>;

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

fn blackbox(data: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_blackbox"));
    c.env("BLACKBOX_DATA_DIR", data)
        .env("BLACKBOX_LOG", "error")
        .env_remove("BLACKBOX_CLAUDE_DIR");
    c
}

#[test]
fn import_path_reports_and_is_idempotent() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");

    let out = blackbox(&data)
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
    assert!(data.join("blackbox.db").exists());

    let again = blackbox(&data)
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
    let out = blackbox(&tmp.path().join("data"))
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
    let empty = blackbox(&data).arg("verify").output()?;
    assert!(String::from_utf8(empty.stdout)?.contains("Nothing recorded yet"));

    let import = blackbox(&data)
        .arg("import")
        .arg("--path")
        .arg(fixtures())
        .output()?;
    assert!(import.status.success());

    let ok = blackbox(&data).arg("verify").output()?;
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
        let store = blackbox_store::Store::open_data_dir(&blackbox_store::DataDir::at(&data))?;
        store.conn().execute_batch(
            "DROP TRIGGER ledger_no_update;
             UPDATE ledger SET record = replace(record, '\"line\":', '\"line\": ') WHERE seq = 5;",
        )?;
    }
    let bad = blackbox(&data).arg("verify").output()?;
    let out = String::from_utf8(bad.stdout)?;
    assert_eq!(bad.status.code(), Some(1), "{out}");
    assert!(out.contains("FAILED at record 5"), "{out}");

    // A replaced signing key is reported too.
    std::fs::write(data.join("checkpoint-signing.key"), "22".repeat(32))?;
    let key = blackbox(&data).arg("verify").output()?;
    assert_eq!(key.status.code(), Some(1));
    assert!(String::from_utf8(key.stdout)?.contains("signing key was replaced"));
    Ok(())
}

#[test]
fn search_prints_highlighted_hits_and_exit_codes() -> R {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    assert!(
        blackbox(&data)
            .arg("import")
            .arg("--path")
            .arg(fixtures())
            .output()?
            .status
            .success()
    );

    let hit = blackbox(&data)
        .args(["search", "\"cannot find\""])
        .output()?;
    let out = String::from_utf8(hit.stdout)?;
    assert!(hit.status.success(), "{out}");
    assert!(out.contains("[cannot find]"), "non-TTY highlight: {out}");
    assert!(out.contains("session sess-normal"), "{out}");
    assert!(out.contains("1 result."), "{out}");

    let none = blackbox(&data).args(["search", "zzzzzz"]).output()?;
    assert_eq!(none.status.code(), Some(1));
    let bad = blackbox(&data).args(["search", "ab"]).output()?;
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
        blackbox(&data)
            .arg("import")
            .arg("--path")
            .arg(&root)
            .output()?
            .status
            .success()
    );
    let out = blackbox(&data).args(["search", "EVILMARK"]).output()?;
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
        blackbox(&data)
            .arg("import")
            .arg("--path")
            .arg(fixtures())
            .output()?
            .status
            .success()
    );

    let md = blackbox(&data)
        .args(["export", "sess-normal", "--format", "md"])
        .output()?;
    assert!(md.status.success());
    let text = String::from_utf8(md.stdout)?;
    assert!(text.starts_with("# `Fix the failing build`"), "{text}");
    assert!(text.contains("Exit code 101 (best-effort)"), "{text}");

    // Raw records only for JSON, and only into an owner-only file.
    let refused = blackbox(&data)
        .args(["export", "sess-normal", "--format", "html", "--no-redact"])
        .output()?;
    assert_eq!(refused.status.code(), Some(2));
    let out = tmp.path().join("raw.json");
    let raw = blackbox(&data)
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

    let missing = blackbox(&data)
        .args(["export", "nope", "--format", "json"])
        .output()?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stderr)?.contains("no session \"nope\""));

    // HTML goes to blackbox-<id>.html in the current directory (if this
    // build includes the export bundle).
    let html = blackbox(&data)
        .current_dir(tmp.path())
        .args(["export", "sess-normal"])
        .output()?;
    if html.status.success() {
        let file = std::fs::read_to_string(tmp.path().join("blackbox-sess-normal.html"))?;
        assert!(file.contains("default-src 'none'"));
    } else {
        assert!(String::from_utf8(html.stderr)?.contains("pnpm -C web build"));
    }
    Ok(())
}
