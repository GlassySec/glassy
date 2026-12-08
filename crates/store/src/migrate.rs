//! Embedded, forward-only schema migrations tracked in `PRAGMA user_version`.
//!
//! Each migration runs in its own transaction. Never edit a released
//! migration; add a new one.

use rusqlite::Connection;

use crate::Error;

/// `(version, sql)` in ascending order.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_message_usage.sql")),
    (3, include_str!("../migrations/0003_ledger_raw.sql")),
    (4, include_str!("../migrations/0004_fts_rowid.sql")),
    (5, include_str!("../migrations/0005_event_model_v2.sql")),
    (6, include_str!("../migrations/0006_risk_controls.sql")),
    (7, include_str!("../migrations/0007_finding_confidence.sql")),
    (8, include_str!("../migrations/0008_secret_sightings.sql")),
    (9, include_str!("../migrations/0009_inventory.sql")),
    (10, include_str!("../migrations/0010_decisions.sql")),
    (11, include_str!("../migrations/0011_hook_integrity.sql")),
    (12, include_str!("../migrations/0012_approvals.sql")),
];

/// Latest schema version this build understands.
pub fn latest_version() -> i64 {
    MIGRATIONS.last().map(|(v, _)| *v).unwrap_or(0)
}

pub fn current_version(conn: &Connection) -> Result<i64, Error> {
    Ok(conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

/// Apply all pending migrations. Returns the resulting version.
pub fn migrate(conn: &mut Connection) -> Result<i64, Error> {
    let current = current_version(conn)?;
    let latest = latest_version();
    if current > latest {
        return Err(Error::SchemaTooNew {
            found: current,
            supported: latest,
        });
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > current) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", version)?;
        tx.commit()?;
        tracing::info!(version, "applied schema migration");
    }
    current_version(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_strictly_ascending() {
        assert!(MIGRATIONS.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(MIGRATIONS.first().map(|m| m.0), Some(1));
    }

    #[test]
    fn migrate_is_idempotent() -> Result<(), Error> {
        let mut conn = Connection::open_in_memory()?;
        assert_eq!(migrate(&mut conn)?, latest_version());
        assert_eq!(migrate(&mut conn)?, latest_version());
        Ok(())
    }

    #[test]
    fn refuses_newer_schema() -> Result<(), Error> {
        let mut conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "user_version", latest_version() + 1)?;
        assert!(matches!(
            migrate(&mut conn),
            Err(Error::SchemaTooNew { .. })
        ));
        Ok(())
    }
}
