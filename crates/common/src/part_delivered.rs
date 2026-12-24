//! Recipients that already have a message whose client was told to send it
//! again.
//!
//! SMTP has one reply for all recipients. When one of them could not be
//! reached, for a reason that may pass or with a sender that cannot be told,
//! the client is asked to keep the message; those it did reach should not get
//! it a second time.
//!
//! Mail that is lost is worse than mail that comes twice. So this is only for
//! messages that are the same beyond doubt, it is forgotten once the message
//! was accepted for all, and it does not last much longer than a client
//! waits between two tries.

use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::trace_headers;

/// From the last try. Clients try again within hours, even after days.
const KEPT_SECS: i64 = 24 * 3600;

/// Rows in all; the oldest make room. Strangers decide how many there are.
const MAX_ROWS: i64 = 100_000;

/// What makes it the same message when it comes again.
pub type Fingerprint = [u8; 32];

pub(crate) fn ensure_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS part_delivered (
            account TEXT NOT NULL,
            message BLOB NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY (account, message)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_part_delivered_expiry ON part_delivered (expires_at);",
    )
}

/// `None` for a message without a Message-ID or a date: a notice that is sent
/// every day may well have the same text each time.
///
/// The Message-ID alone would let a stranger who knows one keep the genuine
/// message out, so what a reader sees counts as well. The rest of the header
/// does not: trace and scanner fields differ each time.
pub fn fingerprint(mail_from: &str, data: &[u8]) -> Option<Fingerprint> {
    let has = |name| trace_headers::values(data, name).any(|value| !value.trim_ascii().is_empty());
    if !has("Message-ID") || !has("Date") {
        return None;
    }
    let mut hash = Sha256::new();
    let mut add = |part: &[u8]| {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    };
    add(mail_from.as_bytes());
    for name in [
        "Message-ID",
        "Date",
        "From",
        "Sender",
        "Reply-To",
        "To",
        "Cc",
        "Subject",
        "Content-Type",
        "Content-Transfer-Encoding",
    ] {
        add(name.as_bytes());
        trace_headers::values(data, name).for_each(&mut add);
    }
    add(b"body");
    add(&data[trace_headers::header_len(data)..]);
    Some(hash.finalize().into())
}

/// Those of `accounts` that have the message.
pub fn have(path: &Path, message: &Fingerprint, accounts: &[String]) -> Result<Vec<String>> {
    have_at(path, message, accounts, chrono::Utc::now().timestamp())
}

fn have_at(
    path: &Path,
    message: &Fingerprint,
    accounts: &[String],
    now: i64,
) -> Result<Vec<String>> {
    let conn = crate::sqlite_pool::connection(path)?;
    let mut query = conn.prepare_cached(
        "SELECT 1 FROM part_delivered WHERE account = ?1 AND message = ?2 AND expires_at > ?3",
    )?;
    let mut found = Vec::new();
    for account in accounts {
        let row = params![account.to_ascii_lowercase(), message, now];
        if query.query_row(row, |_| Ok(())).optional()?.is_some() {
            found.push(account.clone());
        }
    }
    Ok(found)
}

/// Remember that `accounts` have the message.
pub fn remember(path: &Path, message: &Fingerprint, accounts: &[String]) -> Result<()> {
    remember_at(
        path,
        message,
        accounts,
        chrono::Utc::now().timestamp(),
        MAX_ROWS,
    )
}

fn remember_at(
    path: &Path,
    message: &Fingerprint,
    accounts: &[String],
    now: i64,
    max_rows: i64,
) -> Result<()> {
    let mut conn = crate::sqlite_pool::connection(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM part_delivered WHERE expires_at <= ?1",
        params![now],
    )?;
    for account in accounts {
        tx.execute(
            "INSERT OR REPLACE INTO part_delivered (account, message, expires_at)
             VALUES (?1, ?2, ?3)",
            params![account.to_ascii_lowercase(), message, now + KEPT_SECS],
        )?;
    }
    tx.execute(
        "DELETE FROM part_delivered WHERE (account, message) IN (
             SELECT account, message FROM part_delivered
             ORDER BY expires_at DESC LIMIT -1 OFFSET ?1)",
        params![max_rows],
    )?;
    tx.commit()?;
    Ok(())
}

/// The message was accepted, so its client will not send it again.
pub fn forget(path: &Path, message: &Fingerprint, accounts: &[String]) -> Result<()> {
    let mut conn = crate::sqlite_pool::connection(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for account in accounts {
        tx.execute(
            "DELETE FROM part_delivered WHERE account = ?1 AND message = ?2",
            params![account.to_ascii_lowercase(), message],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_known_by_what_does_not_change_on_the_way() {
        let message = |fields: &str, body: &str| {
            let known = "Message-ID: <1@a>\r\nDate: Mon, 1 Jun 2026 10:00:00 +0000\r\n";
            format!("{fields}{known}Subject: s\r\n\r\n{body}").into_bytes()
        };
        let first = message("Received: x\r\n", "body");
        let known = fingerprint("", &first);
        assert!(known.is_some());
        let again = message("X-Spam: no\r\nReceived: y\r\n", "body");
        assert_eq!(fingerprint("", &again), known);
        assert_ne!(fingerprint("a@b", &first), known);
        assert_ne!(fingerprint("", &message("", "other")), known);
        for field in [
            "Message-ID: <2@a>",
            "From: b@c",
            "Reply-To: b@c",
            "Content-Type: text/html",
        ] {
            let other = message(&format!("{field}\r\n"), "body");
            assert_ne!(fingerprint("", &other), known, "{field}");
        }
    }

    #[test]
    fn what_may_be_a_new_message_is_not_known() {
        for data in [
            "Subject: s\r\n\r\nbody",
            "Message-ID: <1@a>\r\n\r\nbody",
            "Date: Mon, 1 Jun 2026 10:00:00 +0000\r\n\r\nbody",
            "Message-ID: <1@a>\r\nDate: \r\n\r\nbody",
        ] {
            assert_eq!(fingerprint("", data.as_bytes()), None, "{data:?}");
        }
    }

    #[test]
    fn deliveries_are_remembered_for_a_while_and_not_without_limit() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("db");
        ensure_schema(&crate::sqlite_pool::connection(&path).unwrap()).unwrap();
        let accounts = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let (a, both) = (accounts(&["A@x"]), accounts(&["a@x", "b@x"]));
        remember_at(&path, &[1; 32], &a, 1000, 9).unwrap();
        assert_eq!(
            have_at(&path, &[1; 32], &both, 1001).unwrap(),
            accounts(&["a@x"])
        );
        assert!(have_at(&path, &[2; 32], &both, 1001).unwrap().is_empty());
        assert!(
            have_at(&path, &[1; 32], &both, 1000 + KEPT_SECS)
                .unwrap()
                .is_empty()
        );
        remember_at(&path, &[2; 32], &both, 1002, 2).unwrap();
        assert!(have_at(&path, &[1; 32], &a, 1003).unwrap().is_empty());
        assert_eq!(have_at(&path, &[2; 32], &both, 1003).unwrap(), both);
        forget(&path, &[2; 32], &a).unwrap();
        assert_eq!(
            have_at(&path, &[2; 32], &both, 1003).unwrap(),
            accounts(&["b@x"])
        );
    }

    #[test]
    fn a_database_from_an_earlier_version_gains_the_table() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("db");
        crate::db::init_db(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("DROP TABLE part_delivered").unwrap();
        drop(conn);
        crate::db::init_db(&path).unwrap();
        let accounts = ["a@x".to_string()];
        remember(&path, &[1; 32], &accounts).unwrap();
        assert_eq!(have(&path, &[1; 32], &accounts).unwrap(), accounts);
    }
}
