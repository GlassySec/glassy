//! Live watching of a transcript directory.
//!
//! File-system notifications (via `notify`) trigger a poll after a short
//! debounce. A periodic fallback poll runs as well. Notifications are not
//! delivered on every filesystem (WSL drvfs and other bind mounts, network
//! shares, exhausted inotify limits), and polling is cheap because unchanged
//! files are skipped by size and mtime.

use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use notify::{RecursiveMode, Watcher};

/// Quiet period after the last notification before polling.
pub const DEBOUNCE: Duration = Duration::from_millis(250);
/// Poll at least this often even without notifications.
pub const FALLBACK_INTERVAL: Duration = Duration::from_secs(5);
/// Under a steady stream of writes, poll at least this often.
const MAX_DELAY: Duration = Duration::from_secs(1);

/// Timing knobs for [`watch_with`].
#[derive(Debug, Clone, Copy)]
pub struct WatchTiming {
    pub debounce: Duration,
    pub fallback: Duration,
}

impl Default for WatchTiming {
    fn default() -> Self {
        Self {
            debounce: DEBOUNCE,
            fallback: FALLBACK_INTERVAL,
        }
    }
}

/// Call `on_change` whenever something under any of `roots` may have changed, until
/// it returns `false`. Blocks the calling thread.
pub fn watch(roots: &[&Path], on_change: impl FnMut() -> bool) {
    watch_with(roots, WatchTiming::default(), on_change);
}

pub fn watch_with(roots: &[&Path], timing: WatchTiming, mut on_change: impl FnMut() -> bool) {
    let (tx, rx) = mpsc::channel::<()>();
    let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(ev) = res
            && !matches!(ev.kind, notify::EventKind::Access(_))
        {
            let _ = tx.send(());
        }
    })
    .and_then(|mut w| {
        // Watch the roots that exist; missing ones are covered by polling.
        for root in roots.iter().filter(|r| r.exists()) {
            w.watch(root, RecursiveMode::Recursive)?;
        }
        Ok(w)
    });
    // Keep the watcher alive for the whole loop. If it couldn't start, the
    // sender is dropped and the loop below degrades to plain polling.
    let _watcher = match watcher {
        Ok(w) => Some(w),
        Err(e) => {
            tracing::warn!(
                roots = ?roots,
                error = %e,
                "file notifications unavailable; polling every {:?}",
                timing.fallback
            );
            None
        }
    };

    loop {
        match rx.recv_timeout(timing.fallback) {
            Ok(()) => {
                let start = Instant::now();
                while start.elapsed() < MAX_DELAY {
                    match rx.recv_timeout(timing.debounce) {
                        Ok(()) => continue,
                        Err(_) => break,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(timing.fallback),
        }
        if !on_change() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn notices_a_new_file() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_path_buf();
        let (done_tx, done_rx) = mpsc::channel();
        let watched = root.clone();
        std::thread::spawn(move || {
            let timing = WatchTiming {
                debounce: Duration::from_millis(50),
                fallback: Duration::from_millis(200),
            };
            watch_with(&[watched.as_path()], timing, || {
                let seen = watched.join("s.jsonl").exists();
                if seen {
                    let _ = done_tx.send(());
                }
                !seen
            });
        });
        std::fs::write(root.join("s.jsonl"), "{}\n")?;
        assert!(
            done_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "watcher never reported the new file"
        );
        Ok(())
    }
}
