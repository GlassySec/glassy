//! Hook and transcript observations of the same action merge into one event.

use std::path::{Path, PathBuf};

use helmlock_ingest::hook::spool_line;
use helmlock_ingest::{ClaudeCodeAdapter, HookSpoolAdapter};
use helmlock_store::{DataDir, IngestWriter, Store};
use serde_json::json;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

/// Hook payloads for actions that are also in `sess-normal.jsonl`, plus one
/// the transcript doesn't have.
fn write_spool(dir: &Path) -> R {
    std::fs::create_dir_all(dir)?;
    let lines = [
        json!({"session_id": "sess-normal", "hook_event_name": "UserPromptSubmit", "prompt_id": "p-001",
               "cwd": "/tmp/demo", "prompt": "The build is failing, can you fix it?"}),
        json!({"session_id": "sess-normal", "hook_event_name": "PostToolUseFailure", "cwd": "/tmp/demo",
               "tool_name": "Bash", "tool_use_id": "toolu_bash1", "tool_input": {"command": "cargo build"},
               "error": "Exit code 101\nerror[E0425]: cannot find value `x` in this scope", "duration_ms": 2300}),
        json!({"session_id": "sess-normal", "hook_event_name": "PostToolUse", "cwd": "/tmp/demo",
               "tool_name": "Bash", "tool_use_id": "toolu_hookonly", "tool_input": {"command": "date"},
               "tool_response": {"stdout": "Thu Jan 15", "stderr": "", "interrupted": false}}),
        json!({"session_id": "sess-normal", "hook_event_name": "Stop"}),
    ];
    let text: Vec<u8> = lines
        .iter()
        .enumerate()
        .flat_map(|(i, l)| {
            spool_line(
                l.to_string().as_bytes(),
                1_768_471_200_000 + i as i64 * 1000,
            )
        })
        .collect();
    std::fs::write(dir.join("sess-normal.jsonl"), text)?;
    Ok(())
}

fn import(store: &mut Store, spool: &Path, hook_first: bool) -> R {
    let mut w = IngestWriter::new(store);
    let mut hook = HookSpoolAdapter::new(spool);
    let mut transcripts = ClaudeCodeAdapter::new(fixtures());
    if hook_first {
        hook.poll(&mut w)?;
        transcripts.poll(&mut w)?;
    } else {
        transcripts.poll(&mut w)?;
        hook.poll(&mut w)?;
    }
    w.checkpoint()?;
    Ok(())
}

fn n(store: &Store, sql: &str) -> R<i64> {
    Ok(store.conn().query_row(sql, [], |r| r.get(0))?)
}

fn check(store: &Store) -> R {
    // 15 transcript events + the hook-only call and result; nothing doubled.
    assert_eq!(
        n(
            store,
            "SELECT count(*) FROM events WHERE session_id = 'sess-normal'"
        )?,
        17
    );
    let (sources, exit, duration, output): (String, i64, i64, String) = store.conn().query_row(
        "SELECT sources, exit_code, duration_ms, output_preview FROM events
         WHERE tool_use_id = 'toolu_bash1' AND kind = 'tool_result'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    assert_eq!(sources, r#"["transcript","hook"]"#);
    assert_eq!(exit, 101);
    assert_eq!(duration, 2300, "only the hook knows the duration");
    assert!(output.starts_with("Exit code 101"));
    let prompt_sources: String = n_str(
        store,
        "SELECT sources FROM events WHERE kind = 'user_prompt' AND session_id = 'sess-normal'",
    )?;
    assert_eq!(prompt_sources, r#"["transcript","hook"]"#);
    // The call that only the hook saw.
    assert_eq!(
        n_str(
            store,
            "SELECT sources FROM events WHERE tool_use_id = 'toolu_hookonly' AND kind = 'shell_command'"
        )?,
        r#"["hook"]"#
    );
    // Hook lines are chained in the ledger too, and everything verifies.
    assert!(n(store, "SELECT count(*) FROM ledger WHERE source = 'hook'")? >= 4);
    assert_eq!(store.verify()?.problem, None);
    // Search finds the merged event once.
    let hits = store.search(
        &helmlock_store::search::parse("\"cannot find\" kind:result")?,
        10,
        0,
    )?;
    assert_eq!(hits.hits.len(), 1);
    // Exactly one search row per event, each found through `fts_rowid`
    // (merges replace an event's row instead of adding one).
    assert_eq!(
        n(store, "SELECT count(*) FROM events_fts")?,
        n(store, "SELECT count(*) FROM events")?
    );
    assert_eq!(
        n(
            store,
            "SELECT count(*) FROM events e JOIN events_fts f ON f.rowid = e.fts_rowid AND f.event_id = e.id"
        )?,
        n(store, "SELECT count(*) FROM events")?
    );
    Ok(())
}

#[test]
fn old_search_index_is_rebuilt_with_row_links() -> R {
    let tmp = tempfile::tempdir()?;
    let spool = tmp.path().join("spool");
    write_spool(&spool)?;
    let dd = DataDir::at(tmp.path().join("data"));
    {
        let mut store = Store::open_data_dir(&dd)?;
        import(&mut store, &spool, false)?;
        // Simulate a database from before FTS_VERSION 2: no row links.
        store.conn().execute_batch(
            "UPDATE events SET fts_rowid = NULL;
             UPDATE meta SET value = '1' WHERE key LIKE '%fts%';",
        )?;
    }
    let store = Store::open_data_dir(&dd)?;
    check(&store)
}

fn n_str(store: &Store, sql: &str) -> R<String> {
    Ok(store.conn().query_row(sql, [], |r| r.get(0))?)
}

#[test]
fn hook_first_then_transcript_merges() -> R {
    let tmp = tempfile::tempdir()?;
    let spool = tmp.path().join("spool");
    write_spool(&spool)?;
    let mut store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    import(&mut store, &spool, true)?;
    check(&store)?;
    // Re-reading both sources changes nothing.
    store.conn().execute("DELETE FROM ingest_cursors", [])?;
    let before = n(&store, "SELECT max(seq) FROM events")?;
    import(&mut store, &spool, true)?;
    assert_eq!(n(&store, "SELECT max(seq) FROM events")?, before);
    check(&store)
}

#[test]
fn transcript_first_then_hook_merges() -> R {
    let tmp = tempfile::tempdir()?;
    let spool = tmp.path().join("spool");
    write_spool(&spool)?;
    let mut store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    import(&mut store, &spool, false)?;
    check(&store)
}
