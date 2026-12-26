//! Advice the administrator has set aside: by check id, and with what it was
//! about, so that it is shown again once it is about something else or more.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use super::Check;

/// Made when it is first written to, so databases of earlier versions need
/// nothing done to them.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS dismissed_checks (
        id TEXT PRIMARY KEY,
        dismissed_at INTEGER NOT NULL,
        extent TEXT
    ) WITHOUT ROWID;
";

/// What a piece of advice is about, as far as it can change without becoming
/// a warning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extent {
    /// Which of the things that the check can say.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub what: String,
    /// The accounts, addresses or records it names.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub names: BTreeSet<String>,
    /// How much of it there is.
    #[serde(default)]
    pub amount: u64,
}

impl Extent {
    /// Whether somebody who did not mind this does not mind `now` either:
    /// the same thing, about nobody new, and not clearly more of it.
    pub(super) fn includes(&self, now: &Self) -> bool {
        self.what == now.what
            && now.names.is_subset(&self.names)
            && now.amount
                <= self
                    .amount
                    .saturating_mul(2)
                    .max(self.amount.saturating_add(10))
    }
}

/// A row without an extent is from a version that did not note it. What it
/// was about is not known, so it hides nothing.
pub(super) fn list(conn: &Connection) -> Result<BTreeMap<String, Extent>> {
    if !has_extent(conn)? {
        // Also when there is no such table.
        return Ok(BTreeMap::new());
    }
    let mut statement = conn.prepare("SELECT id, extent FROM dismissed_checks")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })?;
    let mut found = BTreeMap::new();
    for row in rows {
        let (id, extent) = row?;
        if let Some(extent) = extent.and_then(|text| serde_json::from_str(&text).ok()) {
            found.insert(id, extent);
        }
    }
    Ok(found)
}

fn has_extent(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('dismissed_checks') WHERE name = 'extent')",
        [],
        |row| row.get(0),
    )?)
}

fn open(db: &Path) -> Result<crate::sqlite_pool::SqliteConnection> {
    let conn = crate::sqlite_pool::connection(db)?;
    conn.execute_batch(SCHEMA)?;
    if !has_extent(&conn)? {
        let added = conn.execute("ALTER TABLE dismissed_checks ADD COLUMN extent TEXT", []);
        // Another process may have been faster.
        if let Err(error) = added
            && !has_extent(&conn)?
        {
            return Err(error.into());
        }
    }
    Ok(conn)
}

/// Set `advice` aside as it is now. The caller has seen that it is advice;
/// should it be a warning by now, the entry has no effect.
pub fn dismiss(db: &Path, advice: &Check) -> Result<()> {
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO dismissed_checks (id, dismissed_at, extent) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET dismissed_at = excluded.dismissed_at,
             extent = excluded.extent",
        params![
            advice.id,
            super::local::unix_now(),
            serde_json::to_string(&advice.extent)?
        ],
    )?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Show the advice `id` again. False when it was not dismissed.
pub fn restore(db: &Path, id: &str) -> Result<bool> {
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let shown = tx.execute("DELETE FROM dismissed_checks WHERE id = ?1", params![id])? > 0;
    if !shown {
        crate::activity::note_unchanged();
    }
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(shown)
}
