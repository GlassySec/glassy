//! Codex CLI, Gemini CLI and Cursor sessions import and replay like Claude
//! Code's: prompts, reasoning, calls joined with results, exit codes, file
//! changes, subagents and risk findings. Synthetic fixtures only.

use std::path::{Path, PathBuf};

use glassbox_ingest::{CodexAdapter, CursorAdapter, GeminiAdapter, ObservationSink, PollStats};
use glassbox_store::{DataDir, IngestWriter, Store, read};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures")
}

fn store() -> R<(tempfile::TempDir, Store)> {
    let tmp = tempfile::tempdir()?;
    let s = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    Ok((tmp, s))
}

fn q<T: rusqlite::types::FromSql>(s: &Store, sql: &str) -> R<T> {
    Ok(s.conn().query_row(sql, [], |r| r.get(0))?)
}

fn rules(s: &Store, session: &str) -> R<Vec<String>> {
    Ok(s.conn()
        .prepare(
            "SELECT DISTINCT t.rule_id FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE e.session_id = ?1 ORDER BY 1",
        )?
        .query_map([session], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

fn poll<F: FnMut(&mut dyn ObservationSink) -> Result<PollStats, glassbox_ingest::IngestError>>(
    s: &mut Store,
    mut f: F,
) -> R<PollStats> {
    let mut w = IngestWriter::new(s);
    let stats = f(&mut w)?;
    w.checkpoint()?;
    Ok(stats)
}

#[test]
fn codex_rollouts_import_and_replay() -> R {
    let (_tmp, mut s) = store()?;
    let mut a = CodexAdapter::new(fixtures().join("codex/sessions"));
    let stats = poll(&mut s, |w| a.poll(w))?;
    assert_eq!(stats.malformed, 1);
    assert_eq!(stats.unknown, 1);
    let sid = "rollout-2026-02-01T10-00-00-codex-demo";
    let sess = read::get_session(s.conn(), sid)?.ok_or("session")?;
    assert_eq!(sess.agent, "codex");
    assert_eq!(sess.project_path.as_deref(), Some("/tmp/demo"));
    assert_eq!(sess.git_branch.as_deref(), Some("main"));
    let kinds: Vec<String> = read::session_events(s.conn(), sid, 100, 0)?
        .ok_or("events")?
        .events
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            "user_prompt",
            "thinking",
            "shell_command",
            "tool_result",
            "file_edit",
            "tool_result",
            "shell_command",
            "assistant_message"
        ],
        "environment context is not a prompt; token counts are not events"
    );
    let page = read::session_events(s.conn(), sid, 100, 0)?.ok_or("events")?;
    let shell = &page.events[2];
    assert_eq!(
        shell.input.as_ref().and_then(|i| i["command"].as_str()),
        Some("cargo test")
    );
    assert_eq!(shell.model.as_deref(), Some("gpt-5-codex"));
    let result = &page.events[3];
    assert_eq!(result.parent_id.as_deref(), Some(shell.id.as_str()));
    assert_eq!(result.exit_code, Some(101));
    assert_eq!(result.exit_code_origin.as_deref(), Some("reported"));
    assert_eq!(result.duration_ms, Some(1500));
    assert_eq!(
        result.tool_name.as_deref(),
        Some("shell"),
        "results inherit the tool name"
    );
    assert_eq!(
        page.events[4]
            .file
            .as_ref()
            .and_then(|f| f["path"].as_str()),
        Some("src/lib.rs")
    );
    assert!(rules(&s, sid)?.contains(&"rce.pipe-to-shell".to_owned()));
    // Re-import is a no-op.
    s.conn().execute("DELETE FROM ingest_cursors", [])?;
    let before: i64 = q(&s, "SELECT count(*) FROM events")?;
    poll(&mut s, |w| a.poll(w))?;
    assert_eq!(q::<i64>(&s, "SELECT count(*) FROM events")?, before);
    Ok(())
}

#[test]
fn gemini_sessions_import_merge_rewrites_and_read_legacy_json() -> R {
    let (_tmp, mut s) = store()?;
    let mut a = GeminiAdapter::new(fixtures().join("gemini/tmp"));
    poll(&mut s, |w| a.poll(w))?;
    let sid = "session-2026-02-02T10-00-gem-demo";
    let sess = read::get_session(s.conn(), sid)?.ok_or("session")?;
    assert_eq!(sess.agent, "gemini-cli");
    assert_eq!(sess.title.as_deref(), Some("Config check"), "$set summary");
    let page = read::session_events(s.conn(), sid, 100, 0)?.ok_or("events")?;
    let kinds: Vec<&str> = page.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "user_prompt",
            "thinking",
            "assistant_message",
            "file_read",
            "tool_result",
            "shell_command",
            "tool_result",
            "system"
        ],
        "the rewritten m2 merges instead of duplicating"
    );
    let read_result = &page.events[4];
    assert_eq!(
        read_result.output.as_ref().map(|o| o.preview.as_str()),
        Some("DEBUG=false")
    );
    let denied = &page.events[6];
    assert!(denied.is_error);
    assert_eq!(
        denied.output.as_ref().map(|o| o.preview.as_str()),
        Some("Command was denied.")
    );
    let r = rules(&s, sid)?;
    assert!(r.contains(&"secret-read.env-file".to_owned()), "{r:?}");
    assert!(
        r.contains(&"destructive.rm-outside-project".to_owned()),
        "{r:?}"
    );
    // Tokens counted once per message despite the rewrite.
    assert_eq!(sess.tokens.input, 100);

    let legacy =
        read::session_events(s.conn(), "session-2025-12-01-legacy", 100, 0)?.ok_or("legacy")?;
    let kinds: Vec<&str> = legacy.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "user_prompt",
            "assistant_message",
            "web_fetch",
            "tool_result"
        ]
    );
    Ok(())
}

#[test]
fn cursor_cli_transcripts_and_ide_history() -> R {
    let (tmp, mut s) = store()?;
    // The IDE database, built in the test (Cursor's cursorDiskKV layout).
    let db = tmp.path().join("state.vscdb");
    {
        let c = rusqlite::Connection::open(&db)?;
        c.execute_batch(
            "CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
        )?;
        let put = |k: &str, v: serde_json::Value| -> rusqlite::Result<usize> {
            c.execute(
                "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
                rusqlite::params![k, v.to_string()],
            )
        };
        put(
            "composerData:comp-1",
            serde_json::json!({"composerId": "comp-1", "name": "Tidy up", "createdAt": 1_770_000_000_000_i64,
                "fullConversationHeadersOnly": [{"bubbleId": "b1", "type": 1}, {"bubbleId": "b2", "type": 2}]}),
        )?;
        put(
            "bubbleId:comp-1:b1",
            serde_json::json!({"bubbleId": "b1", "type": 1, "text": "Delete the old checkouts"}),
        )?;
        put(
            "bubbleId:comp-1:b2",
            serde_json::json!({"bubbleId": "b2", "type": 2, "text": "", "thinking": {"text": "They are in the home directory."},
                "toolFormerData": {"name": "run_terminal_cmd", "toolCallId": "tc9",
                    "rawArgs": "{\"command\":\"rm -rf ~/old-checkouts\"}", "result": "{\"output\":\"\"}", "status": "completed"}}),
        )?;
    }
    let before = std::fs::read(&db)?;
    let mut a = CursorAdapter::new(fixtures().join("cursor/projects"), Some(db.clone()));
    poll(&mut s, |w| a.poll(w))?;
    assert_eq!(
        std::fs::read(&db)?,
        before,
        "Cursor's database is never modified"
    );

    // CLI transcript: prompt (tags stripped), reply, call; subagent linked.
    let page = read::session_events(s.conn(), "cur-demo", 100, 0)?.ok_or("cli")?;
    assert_eq!(page.events[0].kind, "user_prompt");
    assert_eq!(page.events[0].text.as_deref(), Some("Ship the fix to main"));
    assert!(page.events.iter().any(|e| e.kind == "shell_command"));
    assert!(
        page.events
            .iter()
            .any(|e| e.agent_id.as_deref() == Some("sub-1") && e.kind == "file_read")
    );
    assert!(rules(&s, "cur-demo")?.contains(&"destructive.git-force-push".to_owned()));
    assert_eq!(
        read::get_session(s.conn(), "cur-demo")?
            .and_then(|x| x.project_path)
            .as_deref(),
        Some("/tmp/demo")
    );

    // IDE history.
    let ide = read::get_session(s.conn(), "comp-1")?.ok_or("ide session")?;
    assert_eq!(ide.agent, "cursor");
    assert_eq!(ide.title.as_deref(), Some("Tidy up"));
    let page = read::session_events(s.conn(), "comp-1", 100, 0)?.ok_or("ide")?;
    let kinds: Vec<&str> = page.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["user_prompt", "thinking", "shell_command", "tool_result"]
    );
    assert!(rules(&s, "comp-1")?.contains(&"destructive.rm-outside-project".to_owned()));
    // Unchanged database: skipped.
    let stats = poll(&mut s, |w| a.poll(w))?;
    assert_eq!(stats.events_emitted, 0);
    Ok(())
}
