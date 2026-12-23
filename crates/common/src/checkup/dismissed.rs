//! Advice the administrator has set aside, by check id.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, params};

/// Made when it is first written to, so databases of earlier versions need
/// nothing done to them.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS dismissed_checks (
        id TEXT PRIMARY KEY,
        dismissed_at INTEGER NOT NULL
    ) WITHOUT ROWID;
";

pub(super) fn list(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut statement = conn.prepare("SELECT id FROM dismissed_checks")?;
    let ids = statement.query_map([], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}

/// Set the advice `id` aside. The caller has seen that it is advice; should
/// it be a warning by now, the entry has no effect.
pub fn dismiss(db: &Path, id: &str) -> Result<()> {
    let conn = crate::sqlite_pool::connection(db)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT OR IGNORE INTO dismissed_checks (id, dismissed_at) VALUES (?1, ?2)",
        params![id, super::local::unix_now()],
    )?;
    Ok(())
}

/// Show the advice `id` again. False when it was not dismissed.
pub fn restore(db: &Path, id: &str) -> Result<bool> {
    let conn = crate::sqlite_pool::connection(db)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn.execute("DELETE FROM dismissed_checks WHERE id = ?1", params![id])? > 0)
}
