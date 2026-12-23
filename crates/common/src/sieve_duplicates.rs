//! Message IDs that Sieve's `duplicate` test tracks per account (RFC 7352).

use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

/// IDs one account can have; the ones that expire first make room. They come
/// from the messages, so strangers decide how many there are.
const MAX_PER_ACCOUNT: i64 = 10_000;

/// An ID a run asked about, to be remembered for `seconds`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedId {
    pub handle: String,
    pub id: String,
    pub seconds: u32,
    /// Count from the last message with this ID, not from the first.
    pub from_last: bool,
}

pub(crate) fn ensure_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sieve_duplicate (
            account TEXT NOT NULL,
            -- SHA-256 of the handle and the ID, which can be any length.
            tracked BLOB NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY (account, tracked)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_sieve_duplicate_expiry
            ON sieve_duplicate (account, expires_at);",
    )
}

fn tracked(handle: &str, id: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((handle.len() as u64).to_le_bytes());
    hash.update(handle);
    hash.update(id);
    hash.finalize().into()
}

/// Whether the account had a message with this ID that still counts.
pub fn seen(path: &Path, account: &str, handle: &str, id: &str) -> Result<bool> {
    seen_at(path, account, handle, id, chrono::Utc::now().timestamp())
}

fn seen_at(path: &Path, account: &str, handle: &str, id: &str, now: i64) -> Result<bool> {
    let conn = crate::sqlite_pool::connection(path)?;
    let found = conn
        .query_row(
            "SELECT 1 FROM sieve_duplicate WHERE account = ?1 AND tracked = ?2 AND expires_at > ?3",
            params![account.to_ascii_lowercase(), tracked(handle, id), now],
            |_| Ok(()),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Remember the IDs of a message that was delivered. This comes after the
/// delivery and not with the check: two copies that arrive at the same moment
/// can then both be delivered, but a message whose delivery failed is not
/// taken for a duplicate when it is sent again.
pub fn remember(path: &Path, account: &str, ids: &[TrackedId]) -> Result<()> {
    remember_at(path, account, ids, chrono::Utc::now().timestamp())
}

fn remember_at(path: &Path, account: &str, ids: &[TrackedId], now: i64) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let account = account.to_ascii_lowercase();
    let mut conn = crate::sqlite_pool::connection(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A delivery that outlived its account must leave nothing for the next
    // one with the address.
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailboxes WHERE lower(address) = ?1)",
        params![account],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM sieve_duplicate WHERE account = ?1 AND expires_at <= ?2",
        params![account, now],
    )?;
    for id in ids {
        tx.execute(
            "INSERT INTO sieve_duplicate (account, tracked, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(account, tracked) DO UPDATE SET expires_at = excluded.expires_at
             WHERE ?4",
            params![
                account,
                tracked(&id.handle, &id.id),
                now + i64::from(id.seconds),
                id.from_last
            ],
        )?;
    }
    tx.execute(
        "DELETE FROM sieve_duplicate WHERE account = ?1 AND tracked IN (
             SELECT tracked FROM sieve_duplicate WHERE account = ?1
             ORDER BY expires_at DESC, tracked LIMIT -1 OFFSET ?2)",
        params![account, MAX_PER_ACCOUNT],
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "bob@x.test";
    const EVE: &str = "eve@x.test";

    fn id(id: &str, seconds: u32, from_last: bool) -> TrackedId {
        TrackedId {
            handle: String::new(),
            id: id.to_string(),
            seconds,
            from_last,
        }
    }

    fn database() -> (tempfile::TempDir, std::path::PathBuf) {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("config.db");
        crate::db::init_db(&path).unwrap();
        for account in [BOB, EVE] {
            crate::db::add_mailbox(&path, account, Some("plain:x"), None, None).unwrap();
        }
        (td, path)
    }

    fn count(path: &Path) -> i64 {
        crate::sqlite_pool::connection(path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM sieve_duplicate", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn ids_are_remembered_until_they_expire() {
        let (_td, path) = database();
        let seen = |account: &str, handle: &str, id: &str, now: i64| {
            seen_at(&path, account, handle, id, now).unwrap()
        };
        assert!(!seen(BOB, "", "<1>", 1000));
        remember_at(&path, BOB, &[id("<1>", 60, false)], 1000).unwrap();
        assert!(seen("Bob@x.test", "", "<1>", 1059));
        assert!(!seen(BOB, "", "<1>", 1060));
        // Accounts, handles and IDs are apart, however they are joined.
        assert!(!seen(EVE, "", "<1>", 1000));
        assert!(!seen(BOB, "<", "1>", 1000));
        assert!(!seen(BOB, "", "<2>", 1000));

        // The first message sets the time, unless :last asks otherwise.
        remember_at(&path, BOB, &[id("<1>", 60, false)], 1030).unwrap();
        assert!(!seen(BOB, "", "<1>", 1060));
        remember_at(&path, BOB, &[id("<1>", 60, true)], 1050).unwrap();
        assert!(seen(BOB, "", "<1>", 1109));
        // An expired one starts over and leaves nothing behind.
        remember_at(&path, BOB, &[id("<1>", 60, false)], 2000).unwrap();
        assert!(seen(BOB, "", "<1>", 2059));
        assert_eq!(count(&path), 1);
    }

    #[test]
    fn an_account_keeps_a_limited_number() {
        let (_td, path) = database();
        remember_at(&path, EVE, &[id("<1>", 5, false)], 1000).unwrap();
        let many: Vec<_> = (0..MAX_PER_ACCOUNT as u32 + 5)
            .map(|n| id(&format!("<{n}>"), 100 + n, false))
            .collect();
        remember_at(&path, BOB, &many, 1000).unwrap();
        assert_eq!(count(&path), MAX_PER_ACCOUNT + 1);
        assert!(!seen_at(&path, BOB, "", "<4>", 1000).unwrap());
        assert!(seen_at(&path, BOB, "", "<5>", 1000).unwrap());
    }

    /// A database from before the table gets it, and a deleted account takes
    /// its IDs with it.
    #[test]
    fn the_table_is_added_and_cleared_with_the_account() {
        let (_td, path) = database();
        let conn = crate::sqlite_pool::connection(&path).unwrap();
        conn.execute_batch("DROP TABLE sieve_duplicate;").unwrap();
        drop(conn);
        assert!(seen(&path, BOB, "", "<1>").is_err());
        crate::db::init_db(&path).unwrap();
        crate::db::init_db(&path).unwrap();
        remember(&path, BOB, &[id("<1>", 60, false)]).unwrap();
        remember(&path, EVE, &[id("<1>", 60, false)]).unwrap();
        assert!(seen(&path, BOB, "", "<1>").unwrap());
        crate::db::remove_mailbox(&path, BOB).unwrap();
        assert!(!seen(&path, BOB, "", "<1>").unwrap());
        assert_eq!(count(&path), 1);
        // Nor does a delivery still under way bring them back.
        remember(&path, BOB, &[id("<1>", 60, false)]).unwrap();
        assert_eq!(count(&path), 1);
    }
}
