//! Cursor adapter — **stub** (not in v0.1).
//!
//! To implement:
//! 1. Cursor keeps agent/composer history in SQLite `state.vscdb` files in its
//!    workspace storage (location and schema are undocumented and change
//!    between versions; verify on a real install).
//! 2. Open those databases read-only (never write to Cursor's files), map
//!    composer bubbles and tool calls to [`glassbox_core::Event`]s.
//! 3. Use Cursor's own ids for dedupe keys; poll by row id / timestamp.
//! 4. Add synthetic fixtures; never commit real data.

use std::path::PathBuf;

use glassbox_core::Agent;

use crate::SourceAdapter;

pub struct CursorAdapter;

impl SourceAdapter for CursorAdapter {
    fn name(&self) -> &'static str {
        "cursor"
    }
    fn agent(&self) -> Agent {
        Agent::Cursor
    }
    fn discover(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}
