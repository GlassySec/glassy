//! Claude Code adapter tests over synthetic fixtures (never real transcripts).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use glassbox_core::{DedupeKey, Event, EventKind, ExitCodeOrigin, Phase};
use glassbox_ingest::{
    ClaudeCodeAdapter, FileCursor, IngestError, Observation, ObservationSink, PollStats,
};
use serde_json::{Value, json};

#[derive(Default)]
struct VecSink {
    cursors: HashMap<String, FileCursor>,
    pending: Vec<Observation>,
    committed: Vec<Observation>,
    commits: usize,
}

impl ObservationSink for VecSink {
    fn cursor(&mut self, path: &str) -> Result<Option<FileCursor>, IngestError> {
        Ok(self.cursors.get(path).cloned())
    }
    fn accept(&mut self, obs: Observation) -> Result<(), IngestError> {
        self.pending.push(obs);
        Ok(())
    }
    fn commit(&mut self, cursor: &FileCursor) -> Result<(), IngestError> {
        self.cursors.insert(cursor.path.clone(), cursor.clone());
        self.committed.append(&mut self.pending);
        self.commits += 1;
        Ok(())
    }
}

impl VecSink {
    fn events(&self) -> Vec<&Event> {
        self.committed
            .iter()
            .flat_map(|o| o.events.iter())
            .collect()
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/projects")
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

fn poll_one(root: &Path, file: &str) -> Result<(VecSink, PollStats), IngestError> {
    let mut adapter = ClaudeCodeAdapter::new(root);
    let mut sink = VecSink::default();
    let mut stats = PollStats::default();
    for f in adapter.transcript_files() {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with(file) {
            stats.add(adapter.poll_file(&f, &mut sink)?);
        }
    }
    Ok((sink, stats))
}

fn clip(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if out.len() < s.len() {
        out.push('…');
    }
    out
}

/// A stable, readable projection of an event for snapshots.
fn project(e: &Event) -> Value {
    let mut v = json!({
        "key": e.dedupe_key,
        "id": e.id.as_str(),
        "kind": e.kind.as_str(),
        "ts": e.timestamp,
        "raw": format!("{}:{}", e.raw.as_ref().map(|r| r.origin.as_str()).unwrap_or("?"),
                       e.raw.as_ref().and_then(|r| r.line).unwrap_or(0)),
    });
    let m = v.as_object_mut().expect("object");
    let mut put = |k: &str, val: Value| {
        if !val.is_null() {
            m.insert(k.to_owned(), val);
        }
    };
    put("parent", json!(e.parent_id.as_ref().map(|p| p.as_str())));
    put("agent", json!(e.agent_id));
    put("tool", json!(e.tool_name));
    put("tool_use_id", json!(e.tool_use_id));
    put("prompt_id", json!(e.prompt_id));
    put("model", json!(e.model));
    put("text", json!(e.text.as_deref().map(|t| clip(t, 80))));
    put("input", e.input.clone().unwrap_or(Value::Null));
    if let Some(o) = &e.output {
        put(
            "output",
            json!({
                "preview": clip(&o.preview, 80),
                "preview_bytes": o.preview.len(),
                "total_bytes": o.total_bytes,
                "truncated": o.truncated,
                "has_blob": o.blob.is_some(),
            }),
        );
    }
    put("exit_code", json!(e.exit_code));
    put("exit_code_origin", json!(e.exit_code_origin));
    if e.is_error {
        put("is_error", json!(true));
    }
    put("duration_ms", json!(e.duration_ms));
    put("file", json!(e.file));
    v
}

fn snapshot_of(sink: &VecSink) -> Value {
    let sessions: Vec<Value> = sink
        .committed
        .iter()
        .filter_map(|o| o.session.as_ref())
        .filter(|s| s.title.is_some() || s.cost_usd.is_some())
        .map(|s| json!({"id": s.id, "title": s.title, "cost_usd": s.cost_usd}))
        .collect();
    let usage: Vec<Value> = sink
        .committed
        .iter()
        .filter_map(|o| o.usage.as_ref())
        .map(|u| {
            json!([
                u.message_id,
                u.usage.input,
                u.usage.output,
                u.usage.cache_read,
                u.usage.cache_creation
            ])
        })
        .collect();
    json!({
        "events": sink.events().into_iter().map(project).collect::<Vec<_>>(),
        "session_metadata": sessions,
        "usage_per_line": usage,
    })
}

#[test]
fn normal_session_snapshot() -> Result<(), IngestError> {
    let (sink, stats) = poll_one(&fixtures(), "-tmp-demo/sess-normal")?;
    assert_eq!(stats.malformed, 0);
    assert_eq!(stats.unknown, 0);
    insta::assert_json_snapshot!(snapshot_of(&sink));
    Ok(())
}

#[test]
fn edits_and_spilled_output_snapshot() -> Result<(), IngestError> {
    let (sink, _) = poll_one(&fixtures(), "-tmp-demo/sess-edits")?;
    insta::assert_json_snapshot!(snapshot_of(&sink));

    // The spilled file is retained as a blob, keyed by its content hash.
    let spill = std::fs::read(fixtures().join("-tmp-demo/sess-edits/tool-results/spill1.txt"))
        .map_err(|e| IngestError::Sink(e.to_string()))?;
    let ev = sink
        .events()
        .into_iter()
        .find(|e| {
            e.tool_use_id.as_deref() == Some("toolu_spill") && e.kind == EventKind::ToolResult
        })
        .expect("spill result");
    let out = ev.output.as_ref().expect("output");
    assert_eq!(out.total_bytes, spill.len() as u64);
    let blob = sink
        .committed
        .iter()
        .flat_map(|o| &o.blobs)
        .find(|b| Some(&b.hash) == out.blob.as_ref())
        .expect("spill blob shipped with the observation");
    assert_eq!(blob.bytes, spill);

    // A long inline output is truncated in the preview and kept whole in a blob.
    let long = sink
        .events()
        .into_iter()
        .find(|e| e.tool_use_id.as_deref() == Some("toolu_long") && e.kind == EventKind::ToolResult)
        .expect("long result");
    let out = long.output.as_ref().expect("output");
    assert!(out.truncated);
    assert_eq!(out.preview.len(), glassbox_core::preview::PREVIEW_MAX_BYTES);
    assert!(out.total_bytes > out.preview.len() as u64);
    assert_eq!(long.exit_code_origin, Some(ExitCodeOrigin::InferredSuccess));
    Ok(())
}

#[test]
fn subagent_snapshot_and_links() -> Result<(), IngestError> {
    let (sink, _) = poll_one(&fixtures(), "-tmp-demo/sess-sub")?;
    insta::assert_json_snapshot!(snapshot_of(&sink));

    let launch = DedupeKey::Tool {
        session_id: "sess-sub".into(),
        tool_use_id: "toolu_agent1".into(),
        phase: Phase::Call,
    }
    .event_id();
    let events = sink.events();
    let sub: Vec<&&Event> = events
        .iter()
        .filter(|e| e.agent_id.as_deref() == Some("a1"))
        .collect();
    assert_eq!(sub.len(), 4);
    for e in &sub {
        assert_eq!(e.session_id, "sess-sub");
        if e.kind != EventKind::ToolResult {
            assert_eq!(e.parent_id.as_ref(), Some(&launch), "{:?}", e.kind);
        }
    }
    // The subagent's task prompt reuses the parent's promptId; it must not
    // collapse into the parent's prompt.
    let prompts: Vec<&&Event> = events
        .iter()
        .filter(|e| e.kind == EventKind::UserPrompt)
        .collect();
    assert_eq!(prompts.len(), 2);
    assert_ne!(prompts[0].id, prompts[1].id);
    Ok(())
}

#[test]
fn messy_file_counts_and_leaves_partial_line() -> Result<(), IngestError> {
    let tmp = tempfile::tempdir().map_err(|e| IngestError::Sink(e.to_string()))?;
    copy_dir(&fixtures(), tmp.path()).map_err(|e| IngestError::Sink(e.to_string()))?;
    let root = tmp.path();
    let file = root.join("-tmp-demo/sess-messy.jsonl");

    let mut adapter = ClaudeCodeAdapter::new(root);
    let mut sink = VecSink::default();
    let stats = adapter.poll_file(&file, &mut sink)?;
    assert_eq!(stats.malformed, 1);
    assert_eq!(stats.unknown, 1);
    assert_eq!(stats.records_read, 4);
    assert_eq!(stats.events_emitted, 2);
    insta::assert_json_snapshot!(snapshot_of(&sink));

    // Nothing new: the partial line is not consumed, and the file is skipped.
    let again = adapter.poll_file(&file, &mut sink)?;
    assert_eq!(again.records_read, 0);

    // The writer finishes the line: exactly that record is read next.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .map_err(|e| IngestError::Sink(e.to_string()))?;
    f.write_all(b"ten\"}],\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n")
        .map_err(|e| IngestError::Sink(e.to_string()))?;
    drop(f);
    let more = adapter.poll_file(&file, &mut sink)?;
    assert_eq!(more.records_read, 1);
    assert_eq!(more.events_emitted, 1);
    let last = sink
        .events()
        .last()
        .map(|e| e.text.clone())
        .unwrap_or_default();
    assert_eq!(last.as_deref(), Some("still being written"));
    Ok(())
}

#[test]
fn rewritten_file_is_rescanned() -> Result<(), IngestError> {
    let tmp = tempfile::tempdir().map_err(|e| IngestError::Sink(e.to_string()))?;
    let file = tmp.path().join("s.jsonl");
    let line = |uuid: &str, text: &str| {
        format!(
            "{{\"type\":\"user\",\"uuid\":\"{uuid}\",\"sessionId\":\"s\",\"timestamp\":\"2026-01-01T00:00:00Z\",\"message\":{{\"content\":\"{text}\"}}}}\n"
        )
    };
    std::fs::write(&file, line("a", "first")).map_err(|e| IngestError::Sink(e.to_string()))?;
    let mut adapter = ClaudeCodeAdapter::new(tmp.path());
    let mut sink = VecSink::default();
    assert_eq!(adapter.poll_file(&file, &mut sink)?.events_emitted, 1);

    // Same length, different head: treated as a new file.
    std::fs::write(&file, line("b", "other")).map_err(|e| IngestError::Sink(e.to_string()))?;
    // Make sure size/mtime differ from the cursor even on coarse clocks.
    let mut cur = sink.cursors.values().next().cloned().expect("cursor");
    cur.mtime_ms -= 10_000;
    sink.cursors.insert(cur.path.clone(), cur);
    let stats = adapter.poll_file(&file, &mut sink)?;
    assert_eq!(stats.records_read, 1);
    assert_eq!(stats.events_emitted, 1);
    Ok(())
}

#[test]
fn discovery_skips_memory_and_tool_results_and_orders_subagents_last() {
    let adapter = ClaudeCodeAdapter::new(fixtures());
    let files: Vec<String> = adapter
        .transcript_files()
        .iter()
        .map(|p| {
            p.strip_prefix(fixtures())
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        files,
        [
            "-tmp-demo/sess-edits.jsonl",
            "-tmp-demo/sess-messy.jsonl",
            "-tmp-demo/sess-normal.jsonl",
            "-tmp-demo/sess-sub.jsonl",
            "-tmp-demo/sess-sub/subagents/agent-a1.jsonl",
        ]
    );
    assert!(
        ClaudeCodeAdapter::new("/definitely/not/here")
            .transcript_files()
            .is_empty()
    );
}

#[test]
fn huge_generated_session_commits_in_batches() -> Result<(), IngestError> {
    let tmp = tempfile::tempdir().map_err(|e| IngestError::Sink(e.to_string()))?;
    let file = tmp.path().join("huge.jsonl");
    let mut f = std::io::BufWriter::new(
        std::fs::File::create(&file).map_err(|e| IngestError::Sink(e.to_string()))?,
    );
    let n = 25_000;
    for i in 0..n {
        writeln!(
            f,
            "{{\"type\":\"assistant\",\"uuid\":\"g-{i}\",\"sessionId\":\"huge\",\"timestamp\":\"2026-01-01T00:00:00Z\",\"message\":{{\"id\":\"m-{i}\",\"model\":\"m\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"toolu_{i}\",\"name\":\"Bash\",\"input\":{{\"command\":\"echo {i}\"}}}}],\"usage\":{{\"input_tokens\":1,\"output_tokens\":1}}}}}}"
        )
        .map_err(|e| IngestError::Sink(e.to_string()))?;
    }
    drop(f);
    let mut adapter = ClaudeCodeAdapter::new(tmp.path());
    let mut sink = VecSink::default();
    let stats = adapter.poll_file(&file, &mut sink)?;
    assert_eq!(stats.records_read, n);
    assert_eq!(stats.events_emitted, n);
    assert_eq!(
        sink.commits, 3,
        "two mid-file batches plus the final commit"
    );
    let cur = sink.cursors.values().next().expect("cursor");
    assert_eq!(cur.line_no, n);
    assert!(cur.mtime_ms >= 0, "final cursor is complete");
    Ok(())
}
