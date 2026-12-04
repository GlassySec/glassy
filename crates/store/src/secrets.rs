//! Secret exposure tracking (V1 A6): which secrets an agent saw and where
//! they went, by keyed fingerprint only.
//!
//! At ingest, every event is scanned with the redaction patterns *before*
//! redaction: secrets in content the agent saw (prompts, tool results) are
//! recorded as `seen`, secrets in content it sent (network commands, web
//! fetches, MCP calls, file writes) as `sent`. A `sent` secret with an
//! earlier `seen` sighting is a secret exposure, which the
//! `secret-exposure.*` rules turn into findings. Secret values are never
//! stored: only `HMAC-SHA256(install key, value)` truncated to 128 bits.

use glassbox_core::Event;
use glassbox_core::secrets::{self, Channel, SecretFlow, SecretSource};
use rusqlite::{Connection, OptionalExtension, params};

use crate::db::Db;

use crate::Error;

const META_KEY: &str = "secret_fingerprint_key";

/// The install's fingerprint key, created on first use. `None` for stores
/// opened read-only that have no key yet.
pub(crate) fn load_or_create_key(
    conn: &Connection,
    create: bool,
) -> Result<Option<Vec<u8>>, Error> {
    let existing: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [META_KEY], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(h) = existing {
        return Ok(hex::decode(h).ok());
    }
    if !create {
        return Ok(None);
    }
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    conn.execute(
        "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
        params![META_KEY, hex::encode(key)],
    )?;
    Ok(Some(key.to_vec()))
}

fn record(
    conn: &Connection,
    e: &Event,
    fp: &str,
    kind: &str,
    direction: &str,
    channel: Option<Channel>,
) -> Result<(), Error> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO secret_sightings (fingerprint, kind, event_id, session_id, direction, channel, ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        fp,
        kind,
        e.id.as_str(),
        e.session_id,
        direction,
        channel.map(Channel::as_str),
        e.timestamp
    ])?;
    Ok(())
}

/// Record the sightings of one event. `full` is unredacted content of what
/// the agent saw: the full tool output blob, or the raw source record
/// (previews are already redacted, so they can't be used). Returns the event's
/// secret flow if it sends anything out.
pub(crate) fn observe(
    conn: &Connection,
    key: &[u8],
    e: &Event,
    full: Option<&str>,
) -> Result<Option<SecretFlow>, Error> {
    if secrets::is_seen_surface(e.kind) {
        let mut texts: Vec<&str> = Vec::new();
        if let Some(t) = e.text.as_deref() {
            texts.push(t);
        }
        texts.extend(full);
        for t in texts {
            for (kind, value) in glassbox_core::redact::find(t) {
                record(
                    conn,
                    e,
                    &secrets::fingerprint(key, &value),
                    kind,
                    "seen",
                    None,
                )?;
            }
        }
    }
    let Some((channel, text)) = secrets::outbound(e.kind, e.tool_name.as_deref(), e.input.as_ref())
    else {
        return Ok(None);
    };
    for (kind, value) in glassbox_core::redact::find(&text) {
        record(
            conn,
            e,
            &secrets::fingerprint(key, &value),
            kind,
            "sent",
            Some(channel),
        )?;
    }
    flow(conn, e.id.as_str()).map(|f| {
        f.or(Some(SecretFlow {
            channel,
            sources: Vec::new(),
        }))
    })
}

/// The stored secret flow of an event (for re-tagging), if it sent secrets.
pub(crate) fn flow(db: &dyn Db, event_id: &str) -> Result<Option<SecretFlow>, Error> {
    let Some(channel) = db
        .query_one(
            "SELECT channel FROM secret_sightings WHERE event_id = ?1 AND direction = 'sent' ORDER BY channel LIMIT 1",
            &[event_id.into()],
        )?
        .map(|r| r.opt_text(0))
        .transpose()?
        .flatten()
        .as_deref()
        .and_then(Channel::parse)
    else {
        return Ok(None);
    };
    let Some(me) = db.query_one(
        "SELECT ts, seq, session_id FROM events WHERE id = ?1",
        &[event_id.into()],
    )?
    else {
        return Ok(Some(SecretFlow {
            channel,
            sources: Vec::new(),
        }));
    };
    let (ts, seq, session) = (me.int(0)?, me.int(1)?, me.text(2)?);
    // For each secret this event sent, the earliest sighting before it.
    let mut found: Vec<(i64, i64, SecretSource)> = Vec::new();
    for sent in db.query(
        "SELECT fingerprint, kind FROM secret_sightings WHERE event_id = ?1 AND direction = 'sent' ORDER BY fingerprint",
        &[event_id.into()],
    )? {
        let Some(seen) = db.query_one(
            "SELECT seen.event_id, e.kind, seen.ts, e.seq
             FROM secret_sightings seen JOIN events e ON e.id = seen.event_id
             WHERE seen.fingerprint = ?1 AND seen.direction = 'seen' AND seen.event_id <> ?2
               AND (seen.ts < ?3 OR (seen.ts = ?3 AND e.session_id = ?4 AND e.seq < ?5))
             ORDER BY seen.ts, e.seq, seen.event_id
             LIMIT 1",
            &[sent.text(0)?.into(), event_id.into(), ts.into(), session.as_str().into(), seq.into()],
        )?
        else {
            continue;
        };
        found.push((
            seen.int(2)?,
            seen.int(3)?,
            SecretSource {
                kind: sent.text(1)?,
                event_id: seen.text(0)?,
                event_kind: seen.text(1)?,
            },
        ));
    }
    found.sort_by(|a, b| (a.0, a.1, &a.2.event_id).cmp(&(b.0, b.1, &b.2.event_id)));
    Ok(Some(SecretFlow {
        channel,
        sources: found.into_iter().map(|(_, _, s)| s).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_created_once_and_reused() -> Result<(), Error> {
        let store = crate::Store::open_in_memory()?;
        let c = store.conn();
        assert!(load_or_create_key(c, false)?.is_some(), "created at open");
        let a = load_or_create_key(c, true)?;
        let b = load_or_create_key(c, true)?;
        assert_eq!(a, b);
        assert_eq!(a.map(|k| k.len()), Some(32));
        Ok(())
    }
}
