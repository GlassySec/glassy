//! MCP server and tool inventory (V1 A7). See `glassbox_core::inventory`.

use glassbox_core::inventory::{InventoryChange, mcp_server, normalize};
use glassbox_core::{Event, EventKind};
use glassbox_ingest::ToolInfo;
use rusqlite::{Connection, OptionalExtension, params};

use crate::Error;

const MAX_DESCRIPTION: usize = 2_000;

fn clean(text: &str) -> String {
    let r = glassbox_core::redact::redact(text);
    let mut s: String = r.chars().take(MAX_DESCRIPTION).collect();
    if r.chars().count() > MAX_DESCRIPTION {
        s.push('…');
    }
    s
}

/// Count one use of the event's tool (calls only, not results).
pub(crate) fn record_use(conn: &Connection, e: &Event) -> Result<(), Error> {
    let Some(name) = e.tool_name.as_deref() else {
        return Ok(());
    };
    if e.kind == EventKind::ToolResult {
        return Ok(());
    }
    let (server, tool) = mcp_server(name).unwrap_or(("", name));
    conn.prepare_cached(
        "INSERT INTO tools (agent, server, name, uses, first_seen, last_seen, first_event_id)
         SELECT agent, ?2, ?3, 1, ?4, ?4, ?5 FROM sessions WHERE id = ?1
         ON CONFLICT (agent, server, name) DO UPDATE SET uses = uses + 1,
           first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)",
    )?
    .execute(params![e.session_id, server, tool, e.timestamp, e.id.as_str()])?;
    if !server.is_empty() {
        conn.prepare_cached(
            "INSERT INTO mcp_servers (agent, server, first_seen, last_seen, first_event_id)
             SELECT agent, ?2, ?3, ?3, ?4 FROM sessions WHERE id = ?1
             ON CONFLICT (agent, server) DO UPDATE SET
               first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)",
        )?
        .execute(params![e.session_id, server, e.timestamp, e.id.as_str()])?;
    }
    Ok(())
}

fn log_change(
    conn: &Connection,
    info: &ToolInfo,
    agent: &str,
    server: &str,
    change: InventoryChange,
    old: &str,
    new: &str,
) -> Result<bool, Error> {
    let n = conn
        .prepare_cached(
            "INSERT OR IGNORE INTO inventory_changes (ts, agent, server, tool, change, old_value, new_value, event_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?
        .execute(params![
            info.timestamp,
            agent,
            server,
            info.tool,
            change.as_str(),
            old,
            new,
            info.event_id.as_ref().map(|i| i.as_str())
        ])?;
    Ok(n > 0)
}

/// Record reported metadata. Returns the changes detected (new ones only).
pub(crate) fn record_info(
    conn: &Connection,
    info: &ToolInfo,
) -> Result<Vec<InventoryChange>, Error> {
    let agent = info.agent.as_str();
    let server = info.server.as_deref().unwrap_or("");
    let mut changes = Vec::new();
    if let Some(version) = info
        .server_version
        .as_deref()
        .filter(|_| !server.is_empty())
    {
        let old: Option<Option<String>> = conn
            .prepare_cached("SELECT version FROM mcp_servers WHERE agent = ?1 AND server = ?2")?
            .query_row(params![agent, server], |r| r.get(0))
            .optional()?;
        if let Some(Some(old)) = &old
            && old != version
            && log_change(
                conn,
                info,
                agent,
                server,
                InventoryChange::ServerVersion,
                &clean(old),
                &clean(version),
            )?
        {
            changes.push(InventoryChange::ServerVersion);
        }
        conn.prepare_cached(
            "INSERT INTO mcp_servers (agent, server, version, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT (agent, server) DO UPDATE SET version = excluded.version,
               last_seen = max(last_seen, excluded.last_seen)",
        )?
        .execute(params![agent, server, clean(version), info.timestamp])?;
    }
    if let (Some(tool), Some(desc)) = (info.tool.as_deref(), info.description.as_deref()) {
        let hash = glassbox_core::ids::sha256_hex(normalize(desc).as_bytes());
        let old: Option<(Option<String>, Option<String>)> = conn
            .prepare_cached(
                "SELECT description_hash, description FROM tools WHERE agent = ?1 AND server = ?2 AND name = ?3",
            )?
            .query_row(params![agent, server, tool], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let changed = matches!(&old, Some((Some(h), _)) if *h != hash);
        if changed
            && log_change(
                conn,
                info,
                agent,
                server,
                InventoryChange::ToolDescription,
                old.as_ref().and_then(|o| o.1.as_deref()).unwrap_or(""),
                &clean(desc),
            )?
        {
            changes.push(InventoryChange::ToolDescription);
        }
        conn.prepare_cached(
            "INSERT INTO tools (agent, server, name, description, description_hash, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT (agent, server, name) DO UPDATE SET description = excluded.description,
               description_hash = excluded.description_hash,
               changed_at = CASE WHEN tools.description_hash IS NOT NULL AND tools.description_hash <> excluded.description_hash
                                 THEN excluded.last_seen ELSE tools.changed_at END,
               last_seen = max(last_seen, excluded.last_seen)",
        )?
        .execute(params![agent, server, tool, clean(desc), hash, info.timestamp])?;
    }
    Ok(changes)
}

/// Changes recorded with an event (for tagging and re-tagging).
pub(crate) fn changes_for(
    conn: &Connection,
    event_id: &str,
) -> Result<Vec<InventoryChange>, Error> {
    Ok(conn
        .prepare_cached("SELECT DISTINCT change FROM inventory_changes WHERE event_id = ?1")?
        .query_map([event_id], |r| r.get::<_, String>(0))?
        .filter_map(|r| r.ok().and_then(|s| InventoryChange::parse(&s)))
        .collect())
}
