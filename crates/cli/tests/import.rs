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
