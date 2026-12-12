//! The agents besides Claude Code: Codex CLI, Gemini CLI and Cursor. Each is
//! read from its default location when that exists on this machine.

use std::path::PathBuf;

use helmlock_ingest::otlp::OtlpSpoolAdapter;
use helmlock_ingest::{
    CodexAdapter, CursorAdapter, GeminiAdapter, IngestError, ObservationSink, PollStats,
};

pub struct OtherAgents {
    codex: Option<CodexAdapter>,
    gemini: Option<GeminiAdapter>,
    cursor: Option<CursorAdapter>,
    /// OpenTelemetry data received by `helmlock up`.
    otlp: Option<OtlpSpoolAdapter>,
}

impl OtherAgents {
    /// Adapters for the agents found on this machine.
    pub fn detect() -> Self {
        Self {
            codex: CodexAdapter::from_env().filter(|a| a.root().is_dir()),
            gemini: GeminiAdapter::from_env().filter(|a| a.root().is_dir()),
            cursor: CursorAdapter::from_env().filter(|a| a.roots().iter().any(|r| r.exists())),
            otlp: None,
        }
    }

    /// None (for `import --path`, which reads one Claude Code location).
    pub fn none() -> Self {
        Self {
            codex: None,
            gemini: None,
            cursor: None,
            otlp: None,
        }
    }

    /// Also read the OTLP spool under the data dir's `spool` directory.
    pub fn with_otlp(mut self, spool: &std::path::Path) -> Self {
        self.otlp = Some(OtlpSpoolAdapter::new(helmlock_ingest::otlp::spool_dir(
            spool,
        )));
        self
    }

    /// Names of the agents found, for messages.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.codex.is_some() {
            v.push("Codex CLI");
        }
        if self.gemini.is_some() {
            v.push("Gemini CLI");
        }
        if self.cursor.is_some() {
            v.push("Cursor");
        }
        v
    }

    /// Directories to watch for live updates.
    pub fn roots(&self) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(a) = &self.codex {
            v.push(a.root().to_path_buf());
        }
        if let Some(a) = &self.gemini {
            v.push(a.root().to_path_buf());
        }
        if let Some(a) = &self.cursor {
            v.extend(a.roots().into_iter().filter(|r| r.exists()));
        }
        if let Some(a) = &self.otlp {
            v.push(a.dir().to_path_buf());
        }
        v
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        if let Some(a) = &mut self.codex {
            stats.add(a.poll(sink)?);
        }
        if let Some(a) = &mut self.gemini {
            stats.add(a.poll(sink)?);
        }
        if let Some(a) = &mut self.cursor {
            stats.add(a.poll(sink)?);
        }
        if let Some(a) = &mut self.otlp {
            stats.add(a.poll(sink)?);
        }
        Ok(stats)
    }
}
