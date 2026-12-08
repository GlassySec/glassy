//! Read-only facts the hook needs for session context (Phase C, C2): the
//! install's secret-fingerprint key, where a secret was seen before, and
//! whether a domain or MCP server was contacted before. The hook never
//! writes the database; it opens it read-only, and only when a rule that
//! enforces needs context.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension};

/// A read-only handle on the store, for the hook.
pub struct HookFacts {
    conn: Connection,
}

impl HookFacts {
    /// `None` if there is no database yet (nothing imported), or it can't
    /// be opened.
    pub fn open(db: &Path) -> Option<Self> {
        if !db.exists() {
            return None;
        }
        let conn = Connection::open_with_flags(
            db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        conn.busy_timeout(std::time::Duration::from_millis(200))
            .ok()?;
        Some(Self { conn })
    }

    /// The install's secret-fingerprint key (created by the first import).
    pub fn secret_key(&self) -> Option<Vec<u8>> {
        crate::secrets::load_or_create_key(&self.conn, false)
            .ok()
            .flatten()
    }

    /// Where a secret with this fingerprint was first seen in an earlier
    /// session (the kind of event), if it was.
    pub fn secret_seen(&self, fingerprint: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT e.kind FROM secret_sightings s JOIN events e ON e.id = s.event_id
                 WHERE s.fingerprint = ?1 AND s.direction = 'seen' ORDER BY s.ts LIMIT 1",
                [fingerprint],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|k| format!("an earlier session ({})", k.replace('_', " ")))
    }

    /// Whether a domain (`domain`) or MCP server (`mcp_server`) was seen
    /// before. Unknown (an error) counts as seen: no false "first contact".
    pub fn contacted(&self, kind: &str, value: &str) -> bool {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM seen_entities WHERE kind = ?1 AND value = ?2)",
                [kind, value],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(true)
    }
}
