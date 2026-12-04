//! End-to-end: synthetic Claude Code fixtures → adapter → IngestWriter → SQLite.

use std::io::Write;
use std::path::{Path, PathBuf};

use glassbox_ingest::{ClaudeCodeAdapter, PollStats};
use glassbox_store::{DataDir, IngestWriter, Store};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &dest)?;
        } else {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    store: Store,
}

fn setup() -> R<Env> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("projects");
    copy_dir(&fixtures(), &root)?;
    let store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    Ok(Env {
        _tmp: tmp,
        root,
        store,
    })
}

fn import(env: &mut Env) -> R<PollStats> {
    let mut adapter = ClaudeCodeAdapter::new(&env.root);
    let mut writer = IngestWriter::new(&mut env.store);
    Ok(adapter.poll(&mut writer)?)
}

fn q<T: rusqlite::types::FromSql>(store: &Store, sql: &str) -> R<T> {
    Ok(store.conn().query_row(sql, [], |r| r.get(0))?)
}

#[test]
fn imports_fixtures_into_sessions_and_events() -> R {
    let mut env = setup()?;
    let stats = import(&mut env)?;
    assert_eq!(stats.files_scanned, 5);
    assert_eq!(stats.malformed, 1);
    assert_eq!(stats.unknown, 1);
    assert_eq!(stats.events_emitted, 35);
    assert_eq!(env.store.session_count()?, 4);
    assert_eq!(env.store.event_count()?, 35);

    let s = &env.store;
    let row: (String, String, String, i64, i64, f64, String) = s.conn().query_row(
        "SELECT project_path, git_branch, title, started_at, ended_at, cost_usd, models
         FROM sessions WHERE id = 'sess-normal'",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    )?;
    assert_eq!(row.0, "/tmp/demo");
    assert_eq!(row.1, "main");
    assert_eq!(row.2, "Fix the failing build");
    assert_eq!(row.3, 1_768_471_200_000); // 10:00:00
    assert_eq!(row.4, 1_768_471_560_000); // 10:06:00
    assert!((row.5 - 0.0123).abs() < 1e-9);
    assert_eq!(row.6, r#"["claude-sonnet-4-5","claude-opus-4-1"]"#);
    Ok(())
}

#[test]
fn tokens_count_each_message_once() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let t: (i64, i64, i64, i64) = env.store.conn().query_row(
        "SELECT input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens
         FROM sessions WHERE id = 'sess-normal'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    // msg_01 and msg_02 each appear on two lines but count once.
    assert_eq!(t, (316, 97, 1000, 10));
    Ok(())
}

#[test]
fn aggregates_and_tool_names() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let s = &env.store;
    assert_eq!(
        q::<i64>(
            s,
            "SELECT action_count FROM sessions WHERE id = 'sess-normal'"
        )?,
        4
    );
    assert_eq!(
        q::<i64>(
            s,
            "SELECT files_changed FROM sessions WHERE id = 'sess-edits'"
        )?,
        2
    );
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM file_touches WHERE session_id = 'sess-edits'"
        )?,
        5
    );
    // Results inherit the tool name from their call.
    assert_eq!(
        q::<String>(
            s,
            "SELECT tool_name FROM events WHERE tool_use_id = 'toolu_bash1' AND kind = 'tool_result'"
        )?,
        "Bash"
    );
    assert_eq!(
        q::<String>(
            s,
            "SELECT exit_code_origin FROM events WHERE tool_use_id = 'toolu_bash1' AND kind = 'tool_result'"
        )?,
        "parsed_from_text"
    );
    // Subagent events live in the parent session.
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE agent_id = 'a1' AND session_id = 'sess-sub'"
        )?,
        4
    );
    // Readable dedupe keys are stored.
    assert_eq!(
        q::<String>(
            s,
            "SELECT dedupe_key FROM events WHERE kind = 'user_prompt' AND session_id = 'sess-normal'"
        )?,
        r#"["prompt","sess-normal","p-001"]"#
    );
    Ok(())
}

#[test]
fn raw_lines_and_outputs_round_trip_through_blobs() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let s = &env.store;

    let (raw_blob, line): (String, i64) = s.conn().query_row(
        "SELECT raw_blob, raw_line FROM events WHERE tool_use_id = 'toolu_web1' AND kind = 'web_fetch'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let text = std::fs::read_to_string(env.root.join("-tmp-demo/sess-normal.jsonl"))?;
    let expected = text
        .lines()
        .nth(usize::try_from(line)? - 1)
        .unwrap_or_default();
    assert_eq!(s.read_blob(&raw_blob)?, Some(expected.as_bytes().to_vec()));

    let spill_blob: String = q(
        s,
        "SELECT output_blob FROM events WHERE tool_use_id = 'toolu_spill' AND kind = 'tool_result'",
    )?;
    let spill = std::fs::read(
        env.root
            .join("-tmp-demo/sess-edits/tool-results/spill1.txt"),
    )?;
    assert_eq!(s.read_blob(&spill_blob)?, Some(spill));

    let (long_blob, preview, bytes, truncated): (String, String, i64, bool) = s.conn().query_row(
        "SELECT output_blob, output_preview, output_bytes, output_truncated FROM events
         WHERE tool_use_id = 'toolu_long' AND kind = 'tool_result'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let full = s.read_blob(&long_blob)?.unwrap_or_default();
    assert_eq!(full.len() as i64, bytes);
    assert!(truncated);
    assert!(full.starts_with(preview.as_bytes()));

    // Raw blobs are compressed where that helps.
    assert!(q::<i64>(s, "SELECT count(*) FROM blobs WHERE codec = 'zstd'")? > 0);
    Ok(())
}

#[test]
fn reimport_is_idempotent_even_from_scratch() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let events = env.store.event_count()?;
    let max_seq: i64 = q(&env.store, "SELECT max(seq) FROM events")?;
    let blobs: i64 = q(&env.store, "SELECT count(*) FROM blobs")?;

    // Unchanged files are skipped by their cursors.
    let again = import(&mut env)?;
    assert_eq!(again.records_read, 0);

    // Forgetting every cursor forces a full rescan, which must change nothing.
    env.store.conn().execute("DELETE FROM ingest_cursors", [])?;
    let rescan = import(&mut env)?;
    assert!(rescan.records_read > 0);
    assert_eq!(env.store.event_count()?, events);
    assert_eq!(
        q::<i64>(&env.store, "SELECT max(seq) FROM events")?,
        max_seq
    );
    assert_eq!(q::<i64>(&env.store, "SELECT count(*) FROM blobs")?, blobs);
    let t: i64 = q(
        &env.store,
        "SELECT input_tokens FROM sessions WHERE id = 'sess-normal'",
    )?;
    assert_eq!(t, 316);
    Ok(())
}

#[test]
fn appended_lines_are_picked_up_incrementally() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let before = env.store.event_count()?;
    let file = env.root.join("-tmp-demo").join("sess-messy.jsonl");
    let mut f = std::fs::OpenOptions::new().append(true).open(&file)?;
    f.write_all(b"ten\"}],\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n")?;
    drop(f);
    let stats = import(&mut env)?;
    assert_eq!(stats.records_read, 1);
    assert_eq!(env.store.event_count()?, before + 1);
    let (text, seq): (String, i64) = env.store.conn().query_row(
        "SELECT text_preview, seq FROM events WHERE session_id = 'sess-messy' ORDER BY seq DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(text, "still being written");
    assert_eq!(seq, 3);
    let cur = env
        .store
        .cursor(&file.to_string_lossy())?
        .ok_or("cursor saved")?;
    assert_eq!(cur.byte_offset, std::fs::metadata(&file)?.len());
    Ok(())
}

// ---- Event model v2 (V1 milestone A1) -------------------------------------

#[test]
fn every_event_gets_trace_span_and_surface() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let s = &env.store;
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE trace_id IS NULL OR span_id IS NULL OR surface IS NULL"
        )?,
        0
    );
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE length(trace_id) <> 32 OR length(span_id) <> 16"
        )?,
        0
    );
    // One trace per session.
    assert_eq!(
        q::<i64>(s, "SELECT count(DISTINCT trace_id) FROM events")?,
        q::<i64>(s, "SELECT count(DISTINCT session_id) FROM events")?
    );
    // A tool result's parent span is its call's span.
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events r JOIN events c ON c.id = r.parent_id
             WHERE r.kind = 'tool_result' AND r.parent_span_id <> c.span_id"
        )?,
        0
    );
    assert!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE kind = 'tool_result' AND parent_span_id IS NOT NULL"
        )? > 0
    );
    // Surfaces follow the kinds.
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE kind IN ('thinking','user_prompt','assistant_message') AND surface <> 'cognitive'"
        )?,
        0
    );
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE kind IN ('tool_result','web_fetch','file_read') AND surface <> 'contextual'"
        )?,
        0
    );
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE kind = 'shell_command' AND surface <> 'operational'"
        )?,
        0
    );
    // Web fetches carry their domain.
    assert!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE kind = 'web_fetch' AND json_array_length(context, '$.domains') > 0"
        )? > 0
    );
    // `surface:` search filter.
    let hits = env.store.search(
        &glassbox_store::search::parse("surface:contextual")?,
        100,
        0,
    )?;
    assert!(!hits.hits.is_empty());
    assert!(glassbox_store::search::parse("surface:nope").is_err());
    Ok(())
}

#[test]
fn backfill_rebuilds_identical_v2_fields() -> R {
    let mut env = setup()?;
    import(&mut env)?;
    let snapshot = |s: &Store| -> R<String> {
        q::<String>(
            s,
            "SELECT group_concat(id || trace_id || span_id || COALESCE(parent_span_id, '-') || surface || COALESCE(context, '-'), '|')
             FROM (SELECT * FROM events ORDER BY id)",
        )
    };
    let before = snapshot(&env.store)?;
    env.store.conn().execute_batch(
        "UPDATE events SET trace_id = NULL, span_id = NULL, parent_span_id = NULL, surface = NULL, context = NULL;
         DELETE FROM meta WHERE key = 'event_model'",
    )?;
    let data = env._tmp.path().join("data");
    drop(env.store);
    let store = Store::open_data_dir(&DataDir::at(data))?;
    assert_eq!(snapshot(&store)?, before);
    Ok(())
}

#[test]
fn invalid_events_are_quarantined_not_stored() -> R {
    let mut env = setup()?;
    let dir = env.root.join("-tmp-demo");
    std::fs::write(
        dir.join("sess-bad.jsonl"),
        concat!(
            r#"{"type":"user","uuid":"u-bad","sessionId":"sess-bad","promptId":"p-bad","timestamp":"9999-01-01T00:00:00.000Z","cwd":"/tmp/demo","message":{"role":"user","content":"from the far future"}}"#,
            "\n",
            r#"{"type":"user","uuid":"u-ok","sessionId":"sess-bad","promptId":"p-ok","timestamp":"2026-01-15T10:00:00.000Z","cwd":"/tmp/demo","message":{"role":"user","content":"a normal prompt"}}"#,
            "\n"
        ),
    )?;
    import(&mut env)?;
    let s = &env.store;
    assert_eq!(q::<i64>(s, "SELECT count(*) FROM quarantine")?, 1);
    assert!(q::<String>(s, "SELECT reason FROM quarantine")?.contains("timestamp"));
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM events WHERE session_id = 'sess-bad'"
        )?,
        1
    );
    assert!(
        q::<i64>(s, "SELECT ended_at FROM sessions WHERE id = 'sess-bad'")?
            < glassbox_core::schema::MAX_TIMESTAMP_MS
    );
    // The raw record is still kept and chained; the ledger verifies.
    assert_eq!(
        q::<i64>(
            s,
            "SELECT count(*) FROM ledger l JOIN quarantine x ON x.raw_blob = l.raw_blob"
        )?,
        1
    );
    assert_eq!(s.verify()?.problem, None);
    // Re-import doesn't duplicate the quarantine entry.
    s.conn().execute("DELETE FROM ingest_cursors", [])?;
    import(&mut env)?;
    assert_eq!(q::<i64>(&env.store, "SELECT count(*) FROM quarantine")?, 1);
    Ok(())
}
