//! Ending connections whose sign-in no longer holds.
//!
//! A mail session can stay open for days, so checking the password when it
//! starts is not enough: once the password is changed, an app password is
//! removed or the account is deleted, the session has to end, and it must
//! never go on in a new account that was given the same address.
//!
//! An [`Access`] is taken from the account the password was checked against
//! and asked before each command. That has to be cheap. SQLite counts the
//! commits of other connections (`PRAGMA data_version`, read from shared
//! memory), so while nothing was written to the accounts database nothing is
//! looked up; after a write one indexed query tells whether this account is
//! affected.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use anyhow::Result;
use rusqlite::{Connection, OpenFlags};

use crate::db::Mailbox;

/// A state of the accounts database: which opening of the file, and
/// SQLite's count, which only that connection can compare.
type Version = (u64, i64);

/// The connection that watches one database. It never writes, so no change
/// is its own.
struct Watch {
    conn: Connection,
    opened: u64,
}

#[derive(Default)]
struct Watches {
    open: HashMap<PathBuf, Watch>,
    opened: u64,
}

static WATCHES: LazyLock<Mutex<Watches>> = LazyLock::new(Default::default);

fn version(db: &Path) -> Result<Version> {
    let mut watches = WATCHES.lock().unwrap_or_else(|p| p.into_inner());
    let watched = watches.open.get(db);
    if watched.is_none_or(|watch| crate::sqlite_pool::file_replaced(&watch.conn)) {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db, flags)?;
        // Held up by a writer: look the account up instead of waiting.
        conn.busy_timeout(std::time::Duration::ZERO)?;
        watches.opened += 1;
        let opened = watches.opened;
        watches
            .open
            .insert(db.to_path_buf(), Watch { conn, opened });
    }
    let watch = &watches.open[db];
    let count = watch
        .conn
        .query_row("PRAGMA data_version", [], |row| row.get(0))?;
    Ok((watch.opened, count))
}

/// What one connection signed in to.
#[derive(Debug, Clone)]
pub struct Access {
    address: String,
    stamp: String,
    /// The database when the stamp was last known to hold.
    seen: Option<Version>,
}

impl Access {
    /// For the account as it was read *before* the password was checked, so
    /// that a change made during the check counts.
    pub fn to(mailbox: &Mailbox) -> Self {
        Self {
            address: mailbox.address.clone(),
            stamp: mailbox.access_stamp(),
            seen: None,
        }
    }

    /// The account's address, in lower case.
    pub fn address(&self) -> String {
        self.address.to_ascii_lowercase()
    }

    /// Whether the connection has to end. A database that cannot be read
    /// ends nothing; the next call looks again.
    pub async fn ended(&mut self, db: &Path) -> bool {
        let now = version(db).ok();
        if now.is_none() && !db.is_file() {
            // Opening it would be tried for seconds.
            return false;
        }
        if now.is_some() && now == self.seen {
            return false;
        }
        let (path, address) = (db.to_path_buf(), self.address.clone());
        let current =
            tokio::task::spawn_blocking(move || crate::two_factor::access_stamp(&path, &address));
        match current.await {
            Ok(Ok(Some(stamp))) if stamp == self.stamp => {
                // Read before the account was, so a change since is seen.
                self.seen = now;
                false
            }
            Ok(Ok(_)) => true,
            Ok(Err(_)) | Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{accounts, db, two_factor};

    const WHO: &str = "ann@example.test";

    fn signed_in(db: &Path) -> Access {
        Access::to(&db::get_mailbox(db, WHO).unwrap().unwrap())
    }

    #[tokio::test]
    async fn access_ends_with_what_it_was_given_for() {
        let dir = tempfile::tempdir().unwrap();
        let (path, root) = (dir.path().join("rmail.db"), dir.path().join("mail"));
        db::init_db(&path).unwrap();
        // Without a password, as with OAuth, nothing but the count differs.
        db::add_mailbox(&path, WHO, None, None, None).unwrap();
        let mut access = signed_in(&path);
        assert!(!access.ended(&path).await);
        assert!(access.seen.is_some());
        assert!(!access.ended(&path).await);

        // Other writes, another account and a new app password end nothing.
        db::add_mailbox(&path, "bo@example.test", Some("plain:x"), None, None).unwrap();
        let (phone, _) = two_factor::create_app_password(&path, WHO, "Phone").unwrap();
        assert!(!access.ended(&path).await);

        assert!(two_factor::revoke_app_password(&path, WHO, phone.id).unwrap());
        assert!(access.ended(&path).await);

        let mut access = signed_in(&path);
        assert!(!access.ended(&path).await);
        db::add_mailbox(&path, WHO, Some("plain:new"), None, None).unwrap();
        assert!(access.ended(&path).await);

        db::add_mailbox(&path, WHO, None, None, None).unwrap();
        let mut access = signed_in(&path);
        accounts::remove(&path, &root, WHO).unwrap();
        assert!(access.clone().ended(&path).await);
        db::add_mailbox(&path, WHO, None, None, None).unwrap();
        assert!(access.ended(&path).await, "a new account of that name");
        assert!(!signed_in(&path).ended(&path).await);
    }

    #[tokio::test]
    async fn an_unreadable_database_ends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rmail.db");
        db::init_db(&path).unwrap();
        db::add_mailbox(&path, WHO, Some("plain:x"), None, None).unwrap();
        let mut access = signed_in(&path);
        assert!(!access.ended(&dir.path().join("missing/rmail.db")).await);
        assert!(!access.ended(&path).await);
    }
}
