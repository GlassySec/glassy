//! Enforcement gaps (Phase C, C4b): while glassbox's hooks are installed,
//! a transcript tool call that ran without the pre-execution hook seeing it
//! is a finding; a session the hook never saw gets one session finding.

use std::path::Path;

use glassbox_core::policy::{IntegrityReceipt, Receipt};
use glassbox_ingest::{ClaudeCodeAdapter, HookSpoolAdapter};
use glassbox_store::gaps::{GAP_RULE, UNHOOKED_RULE};
use glassbox_store::{DataDir, IngestWriter, Store};
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// 2026-04-01T08:00:00Z, an hour before the calls.
const INSTALLED: i64 = 1_775_030_400_000;
const LATER: i64 = 1_776_000_000_000;

fn call(session: &str, uuid: &str, ts: &str, id: &str) -> Value {
    json!({"type": "assistant", "uuid": uuid, "sessionId": session, "timestamp": ts, "cwd": "/tmp/demo",
        "message": {"id": uuid, "role": "assistant", "model": "m", "content": [
            {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": "ls"}}]}})
}

fn result(session: &str, uuid: &str, ts: &str, id: &str, error: bool) -> Value {
    json!({"type": "user", "uuid": uuid, "sessionId": session, "timestamp": ts, "cwd": "/tmp/demo",
        "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "is_error": error, "content": if error { "Error: refused" } else { "ok" }}]}})
}

fn write_lines(path: &Path, lines: &[Value]) -> R {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(
        path,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )?;
    Ok(())
}

fn rules(store: &Store) -> R<Vec<(String, String)>> {
    Ok(store
        .conn()
        .prepare(
            "SELECT e.tool_use_id, t.rule_id FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE t.rule_id LIKE 'integrity.%' ORDER BY e.tool_use_id",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?)
}

#[test]
fn calls_the_hook_never_saw_are_gaps() -> R {
    let tmp = tempfile::tempdir()?;
    let projects = tmp.path().join("projects");
    let spool = tmp.path().join("data/spool");
    // Session A: the hook saw toolu_1 and toolu_2, not toolu_3; toolu_4
    // failed (never ran); toolu_0 came before the install.
    write_lines(
        &projects.join("-tmp-demo/sess-a.jsonl"),
        &[
            call("sess-a", "a0", "2026-04-01T07:00:00.000Z", "toolu_0"),
            call("sess-a", "a1", "2026-04-01T09:00:01.000Z", "toolu_1"),
            call("sess-a", "a2", "2026-04-01T09:00:02.000Z", "toolu_2"),
            call("sess-a", "a3", "2026-04-01T09:00:03.000Z", "toolu_3"),
            call("sess-a", "a4", "2026-04-01T09:00:04.000Z", "toolu_4"),
            result("sess-a", "r4", "2026-04-01T09:00:05.000Z", "toolu_4", true),
        ],
    )?;
    // Session B: the hook saw nothing at all.
    write_lines(
        &projects.join("-tmp-demo/sess-b.jsonl"),
        &[
            call("sess-b", "b1", "2026-04-01T10:00:01.000Z", "toolu_b1"),
            call("sess-b", "b2", "2026-04-01T10:00:02.000Z", "toolu_b2"),
        ],
    )?;
    let pre = |id: &str, ts: i64| {
        let payload = json!({"session_id": "sess-a", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": id, "tool_input": {"command": "ls"}});
        let line = glassbox_ingest::hook::spool_line(payload.to_string().as_bytes(), ts);
        serde_json::from_slice::<Value>(&line)
    };
    write_lines(
        &spool.join("sess-a.jsonl"),
        &[
            pre("toolu_1", 1_775_034_001_000)?,
            pre("toolu_2", 1_775_034_002_000)?,
        ],
    )?;
    let installed = Receipt::Integrity(IntegrityReceipt {
        id: "int_test".into(),
        time: INSTALLED,
        kind: "hook_installed".into(),
        agent: Some("claude-code".into()),
        session: None,
        detail: "glassbox's hooks installed".into(),
    });
    std::fs::write(spool.join("glassbox-integrity.jsonl"), installed.to_line())?;

    let mut store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    {
        let mut w = IngestWriter::new(&mut store);
        HookSpoolAdapter::new(&spool).poll(&mut w)?;
        ClaudeCodeAdapter::new(&projects).poll(&mut w)?;
    }
    // Inside the grace period nothing is judged yet.
    assert_eq!(store.check_enforcement_gaps(1_775_034_003_500)?, 0);
    assert_eq!(store.check_enforcement_gaps(LATER)?, 2);
    assert_eq!(
        rules(&store)?,
        [
            ("toolu_3".to_owned(), GAP_RULE.to_owned()),
            ("toolu_b1".to_owned(), UNHOOKED_RULE.to_owned()),
        ]
    );
    // Judged once.
    assert_eq!(store.check_enforcement_gaps(LATER + 1)?, 0);
    Ok(())
}

#[test]
fn nothing_is_a_gap_without_an_install() -> R {
    let tmp = tempfile::tempdir()?;
    let projects = tmp.path().join("projects");
    write_lines(
        &projects.join("-tmp-demo/sess-c.jsonl"),
        &[call("sess-c", "c1", "2026-04-01T09:00:01.000Z", "toolu_c1")],
    )?;
    let mut store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(&projects).poll(&mut w)?;
    }
    assert_eq!(store.check_enforcement_gaps(LATER)?, 0);
    assert!(rules(&store)?.is_empty());
    Ok(())
}
