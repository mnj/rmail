//! When backups last worked, for the setup check.
//!
//! A backup that stops working is noticed on the day it is needed, unless
//! something looks. The backup commands note each outcome here.

use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, params};

/// A table of its own, made when it is first written to, so databases of
/// earlier versions need nothing done to them.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS backup_state (
        kind TEXT PRIMARY KEY,
        place TEXT NOT NULL,
        last_success INTEGER,
        last_failure INTEGER
    );
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A full backup on this machine.
    Local,
    /// Its copy on another one.
    Offsite,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Offsite => "offsite",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Where the latest one went.
    pub place: String,
    /// Unix seconds.
    pub last_success: Option<i64>,
    /// Set when the latest attempt failed.
    pub last_failure: Option<i64>,
}

/// Note how a backup went. The reason of a failure is not kept: it may quote
/// an address with credentials in it, and the journal has it.
pub fn record(db: &Path, kind: Kind, place: &str, worked: bool, now: i64) -> Result<()> {
    let conn = crate::sqlite_pool::connection(db)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT INTO backup_state (kind, place, last_success, last_failure)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(kind) DO UPDATE SET place = excluded.place,
             last_success = COALESCE(excluded.last_success, last_success),
             last_failure = excluded.last_failure",
        params![
            kind.key(),
            place,
            worked.then_some(now),
            (!worked).then_some(now)
        ],
    )?;
    Ok(())
}

pub(crate) fn load(conn: &Connection, kind: Kind) -> Result<Option<Outcome>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT place, last_success, last_failure FROM backup_state WHERE kind = ?1",
            params![kind.key()],
            |row| {
                Ok(Outcome {
                    place: row.get(0)?,
                    last_success: row.get(1)?,
                    last_failure: row.get(2)?,
                })
            },
        )
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_keeps_the_last_success_and_a_success_ends_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        // As an earlier version leaves it: without the table.
        crate::db::init_db(&db).unwrap();
        let load = |kind| load(&Connection::open(&db).unwrap(), kind);
        assert!(
            load(Kind::Local)
                .unwrap_err()
                .to_string()
                .contains("no such table")
        );

        record(&db, Kind::Local, "/var/backups", true, 100).unwrap();
        record(&db, Kind::Local, "/var/backups", false, 200).unwrap();
        let outcome = load(Kind::Local).unwrap().unwrap();
        assert_eq!(
            (outcome.last_success, outcome.last_failure),
            (Some(100), Some(200))
        );
        assert_eq!(load(Kind::Offsite).unwrap(), None);

        record(&db, Kind::Local, "/mnt/new", true, 300).unwrap();
        let outcome = load(Kind::Local).unwrap().unwrap();
        assert_eq!(outcome.place, "/mnt/new");
        assert_eq!(
            (outcome.last_success, outcome.last_failure),
            (Some(300), None)
        );
    }
}
