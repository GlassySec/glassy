//! The Claude Code hook's write side (`glassbox hook`).
//!
//! Claude Code runs the hook for every configured event and passes a JSON
//! payload on stdin. The hook must never slow down or break the agent, so it:
//! - reads stdin with a hard deadline (and a size cap);
//! - touches no database and no network;
//! - appends exactly one line to `spool/<session_id>.jsonl`, in one `write`
//!   on an append-mode handle, under an advisory lock it gives up on at the
//!   deadline (the line is still written: a rare interleave beats losing it);
//! - always exits 0 (the CLI wraps this in `catch_unwind`).
//!
//! The spool is read back by [`crate::adapters::claude_hook`].

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Hard limit for the whole hook (read + write).
pub const DEADLINE: Duration = Duration::from_millis(1500);

/// Larger payloads are cut (a tool's full output can be huge; the transcript
/// has it anyway).
pub const MAX_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Spool line format version.
pub const SPOOL_VERSION: u64 = 1;

/// Read all of stdin, or give up at `deadline`. `None` if nothing complete
/// arrived in time. The reader thread is abandoned on timeout; the process
/// exits right after, which ends it.
pub fn read_stdin_until(deadline: Instant) -> Option<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let r = io::stdin()
            .lock()
            .take(MAX_PAYLOAD_BYTES)
            .read_to_end(&mut buf);
        let _ = tx.send(r.map(|_| buf));
    });
    let wait = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait) {
        Ok(Ok(buf)) if !buf.is_empty() => Some(buf),
        _ => None,
    }
}

/// The spool line for a payload: `{"v":1,"received_at":<ms>,"payload":…}`
/// plus a newline. Non-JSON input is kept as text so nothing is lost.
pub fn spool_line(payload: &[u8], received_at: i64) -> Vec<u8> {
    let value = serde_json::from_slice::<Value>(payload)
        .unwrap_or_else(|_| json!({ "unparsed": String::from_utf8_lossy(payload) }));
    let mut line = serde_json::to_vec(&json!({
        "v": SPOOL_VERSION,
        "received_at": received_at,
        "payload": value,
    }))
    .unwrap_or_default();
    line.push(b'\n');
    line
}

/// `<session_id>.jsonl`, with anything but `[A-Za-z0-9_-]` replaced, so a
/// payload can't choose another path.
pub fn spool_file_name(payload: &[u8]) -> String {
    let sid = serde_json::from_slice::<Value>(payload)
        .ok()
        .and_then(|v| {
            v.get("session_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let safe: String = sid
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{}.jsonl", if safe.is_empty() { "unknown" } else { &safe })
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    // Read access too: on Windows, locking (`LockFileEx`) needs read or
    // write-data access, which an append-only handle lacks.
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Raw payloads are as sensitive as transcripts.
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Append `line` to `dir/name` with a single write, holding an advisory lock
/// if one can be had before `deadline`.
pub fn append_line(dir: &Path, name: &str, line: &[u8], deadline: Instant) -> io::Result<PathBuf> {
    let path = dir.join(name);
    let mut f = open_append(&path)?;
    let locked = loop {
        match f.try_lock() {
            Ok(()) => break true,
            // Only real contention is worth waiting for; any other error
            // (no locking on this file system) means write unlocked now.
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(_) => break false,
        }
    };
    let r = f.write_all(line);
    if locked {
        let _ = f.unlock();
    }
    r.map(|()| path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_line_wraps_payload_or_keeps_text() -> Result<(), serde_json::Error> {
        let line = spool_line(br#"{"session_id":"s1","hook_event_name":"Stop"}"#, 42);
        assert_eq!(line.last(), Some(&b'\n'));
        let v: Value = serde_json::from_slice(&line)?;
        assert_eq!(v["v"], 1);
        assert_eq!(v["received_at"], 42);
        assert_eq!(v["payload"]["hook_event_name"], "Stop");
        let bad: Value = serde_json::from_slice(&spool_line(b"not json\n", 1))?;
        assert_eq!(bad["payload"]["unparsed"], "not json\n");
        Ok(())
    }

    #[test]
    fn file_names_cannot_escape_the_spool_dir() {
        assert_eq!(
            spool_file_name(br#"{"session_id":"abc-123_x"}"#),
            "abc-123_x.jsonl"
        );
        assert_eq!(
            spool_file_name(br#"{"session_id":"../../etc/passwd"}"#),
            "______etc_passwd.jsonl"
        );
        assert_eq!(
            spool_file_name(br#"{"session_id":"a/b\\c"}"#),
            "a_b_c.jsonl"
        );
        assert_eq!(spool_file_name(b"garbage"), "unknown.jsonl");
        assert_eq!(spool_file_name(br#"{"session_id":""}"#), "unknown.jsonl");
    }

    #[test]
    fn concurrent_appends_never_interleave() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().to_path_buf();
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
                        let body = format!(
                            "{{\"t\":{t},\"i\":{i},\"pad\":\"{}\"}}\n",
                            "x".repeat(20_000)
                        );
                        let _ = append_line(
                            &path,
                            "s.jsonl",
                            body.as_bytes(),
                            Instant::now() + DEADLINE,
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            let _ = h.join();
        }
        let text = std::fs::read_to_string(path.join("s.jsonl"))?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400);
        for l in lines {
            assert!(serde_json::from_str::<Value>(l).is_ok(), "torn line");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path.join("s.jsonl"))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        Ok(())
    }

    #[test]
    fn append_line_locks_without_waiting_for_the_deadline() -> io::Result<()> {
        // Regression (Windows): an append-only handle can't be locked, and
        // every append used to spin until its deadline.
        let dir = tempfile::tempdir()?;
        let started = Instant::now();
        for _ in 0..3 {
            append_line(
                dir.path(),
                "s.jsonl",
                b"{}\n",
                Instant::now() + Duration::from_secs(10),
            )?;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("s.jsonl"))?,
            "{}\n{}\n{}\n"
        );
        Ok(())
    }
}
