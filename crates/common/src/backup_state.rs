//! When backups last worked, for the setup check and the console.
//!
//! A backup that stops working is noticed on the day it is needed, unless
//! something looks. The backup commands note each outcome here.

use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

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

/// Columns that came later.
const ADDED: [(&str, &str); 4] = [
    ("name", "TEXT"),
    ("bytes", "INTEGER"),
    ("contents", "INTEGER"),
    ("reason", "TEXT"),
];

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

/// Why a backup failed, as far as that can be told without quoting the error:
/// it may have an address with credentials in it, and the journal has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    DiskFull,
    NotAllowed,
    Refused,
    Unreachable,
    /// What was written could not be read back.
    Damaged,
    Other,
}

impl Reason {
    const ALL: [(Self, &str); 6] = [
        (Self::DiskFull, "disk_full"),
        (Self::NotAllowed, "not_allowed"),
        (Self::Refused, "refused"),
        (Self::Unreachable, "unreachable"),
        (Self::Damaged, "damaged"),
        (Self::Other, "other"),
    ];

    pub fn of(error: &anyhow::Error) -> Self {
        use std::io::ErrorKind::*;
        for cause in error.chain() {
            if let Some(refused) = cause.downcast_ref::<crate::offsite::Refused>() {
                return match refused.status {
                    401 | 403 => Self::Refused,
                    _ => Self::Other,
                };
            }
            if let Some(error) = cause.downcast_ref::<reqwest::Error>()
                && (error.is_connect() || error.is_timeout())
            {
                return Self::Unreachable;
            }
            if let Some(rusqlite::Error::SqliteFailure(error, _)) = cause.downcast_ref()
                && error.code == rusqlite::ErrorCode::DiskFull
            {
                return Self::DiskFull;
            }
            match cause.downcast_ref::<std::io::Error>().map(|it| it.kind()) {
                Some(StorageFull | QuotaExceeded) => return Self::DiskFull,
                Some(PermissionDenied | ReadOnlyFilesystem) => return Self::NotAllowed,
                Some(ConnectionRefused | HostUnreachable | NetworkUnreachable | TimedOut) => {
                    return Self::Unreachable;
                }
                _ => {}
            }
        }
        // Last: the disk may have been full when it was read back.
        match error.is::<crate::backup::Damaged>() {
            true => Self::Damaged,
            false => Self::Other,
        }
    }

    fn key(self) -> &'static str {
        let known = Self::ALL.iter().find(|(reason, _)| *reason == self);
        known.map_or("other", |(_, key)| key)
    }

    /// A sentence for people.
    pub fn text(self) -> &'static str {
        match self {
            Self::DiskFull => "There was no room left on the disk.",
            Self::NotAllowed => "The rmail user may not read or write something it has to.",
            Self::Refused => "The storage refused the credentials, or does not let them write.",
            Self::Unreachable => "The storage could not be reached.",
            Self::Damaged => {
                "What was written could not be read back, so it was deleted. The disk may be failing."
            }
            Self::Other => "The log says why.",
        }
    }
}

/// A backup that was made, or its copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Made<'a> {
    pub name: &'a str,
    /// Size of the file.
    pub bytes: u64,
    /// Size of what is in it.
    pub contents: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Where the latest one went.
    pub place: String,
    /// Unix seconds.
    pub last_success: Option<i64>,
    /// Set when the latest attempt failed.
    pub last_failure: Option<i64>,
    pub reason: Option<Reason>,
    /// The latest one that worked. Not known of those that earlier versions
    /// made, which did not read them back either.
    pub name: Option<String>,
    pub bytes: Option<u64>,
    pub contents: Option<u64>,
}

fn has_columns(conn: &Connection) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM pragma_table_info('backup_state') WHERE name = ?1")?
        .exists([ADDED[ADDED.len() - 1].0])
}

/// Note how a backup went.
pub fn record(
    db: &Path,
    kind: Kind,
    place: &str,
    went: Result<Made<'_>, Reason>,
    now: i64,
) -> Result<()> {
    let mut conn = crate::sqlite_pool::connection(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    if !has_columns(&tx)? {
        for (name, kind) in ADDED {
            tx.execute_batch(&format!(
                "ALTER TABLE backup_state ADD COLUMN {name} {kind}"
            ))?;
        }
    }
    match went {
        Ok(made) => tx.execute(
            "INSERT INTO backup_state (kind, place, last_success, name, bytes, contents)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(kind) DO UPDATE SET place = excluded.place,
                 last_success = excluded.last_success, last_failure = NULL, reason = NULL,
                 name = excluded.name, bytes = excluded.bytes, contents = excluded.contents",
            params![
                kind.key(),
                place,
                now,
                made.name,
                i64::try_from(made.bytes)?,
                i64::try_from(made.contents)?
            ],
        )?,
        Err(reason) => tx.execute(
            "INSERT INTO backup_state (kind, place, last_failure, reason) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(kind) DO UPDATE SET place = excluded.place,
                 last_failure = excluded.last_failure, reason = excluded.reason",
            params![kind.key(), place, now, reason.key()],
        )?,
    };
    tx.commit()?;
    Ok(())
}

pub fn load(conn: &Connection, kind: Kind) -> Result<Option<Outcome>> {
    // Columns are only added when a backup is made.
    let later = match has_columns(conn)? {
        true => "reason, name, bytes, contents",
        false => "NULL, NULL, NULL, NULL",
    };
    let size = |value: Option<i64>| value.and_then(|value| u64::try_from(value).ok());
    Ok(conn
        .query_row(
            &format!(
                "SELECT place, last_success, last_failure, {later} FROM backup_state
                 WHERE kind = ?1"
            ),
            params![kind.key()],
            |row| {
                let reason: Option<String> = row.get(3)?;
                let known = |key: String| {
                    let found = Reason::ALL.iter().find(|(_, known)| *known == key);
                    found.map_or(Reason::Other, |(reason, _)| *reason)
                };
                Ok(Outcome {
                    place: row.get(0)?,
                    last_success: row.get(1)?,
                    last_failure: row.get(2)?,
                    reason: reason.map(known),
                    name: row.get(4)?,
                    bytes: size(row.get(5)?),
                    contents: size(row.get(6)?),
                })
            },
        )
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MADE: Made<'_> = Made {
        name: "rmail-20260102-031500.tar.zst",
        bytes: 10,
        contents: 30,
    };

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

        record(&db, Kind::Local, "/var/backups", Ok(MADE), 100).unwrap();
        record(&db, Kind::Local, "/var/backups", Err(Reason::DiskFull), 200).unwrap();
        let outcome = load(Kind::Local).unwrap().unwrap();
        assert_eq!(
            (outcome.last_success, outcome.last_failure, outcome.reason),
            (Some(100), Some(200), Some(Reason::DiskFull))
        );
        assert_eq!(
            (outcome.name.as_deref(), outcome.bytes),
            (Some(MADE.name), Some(10))
        );
        assert_eq!(load(Kind::Offsite).unwrap(), None);

        record(&db, Kind::Local, "/mnt/new", Ok(MADE), 300).unwrap();
        let outcome = load(Kind::Local).unwrap().unwrap();
        assert_eq!(outcome.place, "/mnt/new");
        assert_eq!(
            (outcome.last_success, outcome.last_failure, outcome.reason),
            (Some(300), None, None)
        );
    }

    #[test]
    fn the_table_of_an_earlier_version_is_read_and_then_extended() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        crate::db::init_db(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute_batch(
            "INSERT INTO backup_state (kind, place, last_success) VALUES ('local', '/b', 5)",
        )
        .unwrap();
        let old = load(&conn, Kind::Local).unwrap().unwrap();
        assert_eq!(
            (old.last_success, old.name, old.bytes),
            (Some(5), None, None)
        );
        for at in [6, 7] {
            record(&db, Kind::Local, "/b", Err(Reason::Damaged), at).unwrap();
        }
        let new = load(&conn, Kind::Local).unwrap().unwrap();
        assert_eq!((new.last_success, new.last_failure), (Some(5), Some(7)));
        assert_eq!(new.reason, Some(Reason::Damaged));
    }

    #[test]
    fn reasons_are_told_apart_and_quote_nothing() {
        use std::io::{Error, ErrorKind};
        let io = |kind| anyhow::Error::from(Error::from(kind)).context("writing /secret");
        for (error, reason) in [
            (io(ErrorKind::StorageFull), Reason::DiskFull),
            (io(ErrorKind::PermissionDenied), Reason::NotAllowed),
            (io(ErrorKind::TimedOut), Reason::Unreachable),
            (
                anyhow::anyhow!("https://user:secret@example.com"),
                Reason::Other,
            ),
            (
                anyhow::anyhow!("a secret").context(crate::backup::Damaged),
                Reason::Damaged,
            ),
            (
                io(ErrorKind::StorageFull).context(crate::backup::Damaged),
                Reason::DiskFull,
            ),
        ] {
            assert_eq!(Reason::of(&error), reason);
            assert!(!reason.text().contains("secret"));
        }
        for (reason, key) in Reason::ALL {
            assert_eq!(reason.key(), key);
        }
    }
}
