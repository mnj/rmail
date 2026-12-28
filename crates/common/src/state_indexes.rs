//! The indexes that lists are read from, and how a large account gets them.
//!
//! They came with schema versions 6 and 8. A new account has them from the start. In
//! one from an earlier version, making an index reads a whole table under the
//! write lock, and on a slow disk that has not read it yet this takes a minute
//! or more: longer than a delivery waits. So the upgrade leaves them out, and
//! [`finish_later`] adds them while the account is in use:
//!
//! - **No query needs them.** They make lists faster; without one, SQLite
//!   reads the folder or the account once, as every version before did. That is
//!   not a matter of course: with some of the indexes, SQLite may choose one
//!   that makes it read the folder once per email. A test measures every query
//!   with each number of them.
//! - **The table is read before the lock is taken**, a little at a time, so
//!   that making the index finds it in memory and is short.
//! - **An index that takes long after all is given up** ([`FIRST_LIMIT`]) and
//!   tried again after another reading, with more time, up to [`LAST_LIMIT`].
//!   After that it waits for a minute, or for the next start.
//! - **Each index is a transaction of its own.** A crash loses the one that
//!   was being made.
//!
//! What cannot be cut short is the commit, which writes the new index (some 7 MB
//! for 100,000 messages) and waits until the disk has it.
//!
//! **An account can be replaced meanwhile**, by a backup or a new account with
//! its address. SQLite finds a journal by the path of its database, so a
//! connection to the old one could take the new one's for its own, and damage
//! the old one with it. `replace_dir` prevents that by keeping the old database
//! locked for longer than any session waits. The work here takes longer, so it
//! looks before every read and write whether its database is still the one at
//! the path ([`check_current`]), and stops if not. One that is replaced just
//! after that is still locked when the read or write begins.

use crate::folder_sync::{SLICE_GAP, hooks};
use crate::imap_state::state_db_path;
use crate::sqlite_pool::{LargeCache, file_replaced};
use anyhow::Result;
use rusqlite::types::Value;
use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior, params};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long making an index may hold the write lock at first and at most,
/// before its commit. Other writers give up after 5 seconds.
const FIRST_LIMIT: Duration = Duration::from_secs(1);
const LAST_LIMIT: Duration = Duration::from_secs(4);
/// How long an account is left alone after its indexes could not be made.
const RETRY: Duration = Duration::from_secs(60);
/// How long one reading before the lock should take: it keeps a writer from
/// committing.
const READING: Duration = Duration::from_millis(100);
const READING_GAP: Duration = Duration::from_millis(10);
/// Holds the tables of an account with several 100,000 messages, so that they
/// are read once, and what is sorted.
pub(crate) const CACHE_KIB: i64 = 64_000;

struct Step {
    index: &'static str,
    table: &'static str,
    /// What the index is on: its columns and condition.
    on: String,
    /// Done in the same transaction.
    then: &'static str,
}

/// SQLite takes the newest of the indexes it thinks equally good, and only this
/// one answers "are there any recent messages" without reading the whole
/// folder. So it is made again after every other index on the folder.
const RECENT_LAST: &str = "DROP INDEX IF EXISTS idx_messages_recent;
     CREATE INDEX idx_messages_recent ON messages(folder_id, uid) WHERE recent != 0;";
/// The index on emails that [`EMAIL_INDEX`] took the place of.
const OLD_EMAIL_INDEX: &str = "idx_messages_email_id";
const EMAIL_INDEX: &str = "idx_messages_email";

/// The indexes hold every column that decides about an order or a count, so
/// that only the rows of the answer are looked up.
fn steps() -> [Step; 7] {
    [
        // The pages of a folder.
        Step {
            index: "idx_messages_folder_date",
            table: "messages",
            on: "(folder_id, internaldate, uid)".to_string(),
            then: RECENT_LAST,
        },
        // The mailboxes of an email.
        Step {
            index: EMAIL_INDEX,
            table: "messages",
            on: "(email_id, folder_id)".to_string(),
            then: "DROP INDEX IF EXISTS idx_messages_email_id;",
        },
        // The unread emails of a mailbox.
        Step {
            index: "idx_messages_unseen",
            table: "messages",
            on: format!(
                "(folder_id, email_id) WHERE {}",
                crate::folder_view::unseen("")
            ),
            then: RECENT_LAST,
        },
        // The emails of the account, and their threads, in JMAP's order.
        Step {
            index: "idx_jmap_emails_received",
            table: "jmap_emails",
            on: "(received_at DESC, email_id, thread_id)".to_string(),
            then: "",
        },
        // What JMAP may forget, which is looked for after every change.
        Step {
            index: "idx_jmap_changes_destroyed",
            table: "jmap_changes",
            on: "(changed_at, seq) WHERE destroyed = 1".to_string(),
            then: "",
        },
        // The pages of a folder by conversation (see `conversations`).
        Step {
            index: "idx_messages_leading",
            table: "messages",
            on: "(folder_id, internaldate, uid) WHERE leads = 1".to_string(),
            then: "",
        },
        // The messages without a conversation, which are looked for before.
        Step {
            index: "idx_messages_unsorted",
            table: "messages",
            on: "(folder_id, internaldate, uid) WHERE conversation_id IS NULL".to_string(),
            then: "",
        },
    ]
}

impl Step {
    fn make(&self, conn: &Connection) -> Result<()> {
        let Self {
            index,
            table,
            on,
            then,
        } = self;
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS {index} ON {table}{on}; {then}"
        ))?;
        Ok(())
    }
}

fn exists(conn: &Connection, name: &str) -> Result<bool> {
    check_current(conn)?;
    Ok(conn
        .prepare_cached("SELECT 1 FROM sqlite_master WHERE name = ?1")?
        .exists([name])?)
}

/// Whether the account has all indexes. Cheap: asked whenever it is opened.
pub(crate) fn complete(conn: &Connection) -> Result<bool> {
    static ANY_MISSING: LazyLock<String> = LazyLock::new(|| {
        let names = steps().map(|step| format!("('{}')", step.index)).join(", ");
        format!(
            "SELECT 1 FROM (VALUES {names})
             WHERE column1 NOT IN (SELECT name FROM sqlite_master WHERE type = 'index')"
        )
    });
    Ok(!conn.prepare_cached(&ANY_MISSING)?.exists([])?)
}

/// The database was moved or deleted while it was being worked on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Replaced;

impl std::fmt::Display for Replaced {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the account was replaced or removed")
    }
}

impl std::error::Error for Replaced {}

/// Fails with [`Replaced`] when `conn` must not be used any more: to be called
/// right before anything that takes a lock on the database.
fn check_current(conn: &Connection) -> Result<()> {
    match file_replaced(conn) {
        true => Err(Replaced.into()),
        false => Ok(()),
    }
}

/// Take the write lock, unless the database was replaced.
pub(crate) fn begin(conn: &Connection) -> Result<Transaction<'_>> {
    check_current(conn)?;
    // Waits for less time than a replaced database stays locked.
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    // Whoever replaces it takes this lock first: from here on nobody can.
    check_current(conn)?;
    Ok(tx)
}

/// All indexes for a new account, in the transaction that creates it.
pub(crate) fn make_all(tx: &Connection) -> Result<()> {
    for step in steps() {
        step.make(tx)?;
    }
    Ok(())
}

/// The indexes an upgraded account cannot wait for, in the transaction that
/// upgrades it. JMAP looks up each email's messages, and without any index on
/// them reads all messages for every email. Versions with JMAP had one.
pub(crate) fn make_needed(tx: &Connection) -> Result<()> {
    if !exists(tx, "idx_messages_recent")? {
        tx.execute_batch(RECENT_LAST)?;
    }
    if !exists(tx, OLD_EMAIL_INDEX)? {
        for step in steps().iter().filter(|step| step.index == EMAIL_INDEX) {
            step.make(tx)?;
        }
    }
    Ok(())
}

/// Read `table` a little at a time, so that a transaction that goes through it
/// finds it in memory. The reading connection keeps it too, until somebody else
/// writes to the database; the system's cache may keep it for longer.
pub(crate) fn read_ahead(conn: &Connection, table: &str) -> Result<()> {
    // `NOT INDEXED` leaves the table itself, in the order of its row ids.
    read_slowly(
        conn,
        &format!("SELECT rowid AS key FROM {table} NOT INDEXED WHERE rowid > ?1 ORDER BY rowid"),
        Value::Integer(i64::MIN),
    )
}

/// Run a query for the keys after `?1` until there are no more, in portions
/// that take about [`READING`].
fn read_slowly(conn: &Connection, keys: &str, mut after: Value) -> Result<()> {
    check_current(conn)?;
    let mut statement =
        conn.prepare(&format!("SELECT COUNT(*), MAX(key) FROM ({keys} LIMIT ?2)"))?;
    let mut portion = 500_i64;
    loop {
        check_current(conn)?;
        let started = Instant::now();
        let (read, last): (i64, Value) = statement.query_row(params![after, portion], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        if read < portion {
            return Ok(());
        }
        after = last;
        let took = started.elapsed();
        if took > READING {
            portion = (portion / 2).max(20);
        } else if took < READING / 2 {
            portion = (portion * 2).min(50_000);
        }
        hooks::at("schema:read");
        std::thread::sleep(READING_GAP);
    }
}

/// Run `work`, and interrupt it after `limit`: then there is no answer, and its
/// transaction has to be rolled back.
pub(crate) fn within<T>(
    conn: &Connection,
    limit: Duration,
    work: impl FnOnce() -> Result<T>,
) -> Result<Option<T>> {
    let statements = conn.get_interrupt_handle();
    let (finished, waiting) = mpsc::channel::<()>();
    let result = std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut wait = limit;
            // Again until it ends: an interrupt between two statements is lost.
            while waiting.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                statements.interrupt();
                wait = Duration::from_millis(10);
            }
        });
        // Moved in, so that a panic ends the wait as well.
        let _finished = finished;
        work()
    });
    match result {
        Err(error) if is_interrupted(&error) => Ok(None),
        result => result.map(Some),
    }
}

fn is_interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code)
        == Some(ErrorCode::OperationInterrupted)
}

/// Make the missing indexes. Returns whether all are there now.
pub(crate) fn finish(conn: &Connection) -> Result<bool> {
    finish_within(conn, FIRST_LIMIT, LAST_LIMIT)
}

fn finish_within(conn: &Connection, first: Duration, last: Duration) -> Result<bool> {
    let _cache = LargeCache::new(conn, CACHE_KIB)?;
    for step in steps() {
        let mut limit = first;
        while !exists(conn, step.index)? {
            read_ahead(conn, step.table)?;
            if step.index == EMAIL_INDEX && exists(conn, OLD_EMAIL_INDEX)? {
                hooks::at("schema:old-index");
                // Dropping an index reads it.
                let read = read_slowly(
                    conn,
                    "SELECT email_id AS key FROM messages INDEXED BY idx_messages_email_id
                     WHERE email_id > ?1 ORDER BY email_id",
                    Value::Text(String::new()),
                );
                match read {
                    // Another process took this step meanwhile.
                    Err(_) if !exists(conn, OLD_EMAIL_INDEX)? => continue,
                    read => read?,
                }
            }
            let tx = begin(conn)?;
            if within(conn, limit, || step.make(&tx))?.is_some() {
                tx.commit()?;
                hooks::at("schema:index");
            } else {
                drop(tx);
                if limit >= last {
                    return Ok(false);
                }
                limit = (limit * 2).min(last);
            }
            std::thread::sleep(SLICE_GAP);
        }
    }
    Ok(true)
}

/// What this process does about accounts without all indexes.
#[derive(Default)]
struct Work {
    waiting: VecDeque<PathBuf>,
    /// The databases waiting or being worked on (`None`), and those left alone
    /// until some time.
    known: HashMap<PathBuf, Option<Instant>>,
    running: bool,
}

static WORK: LazyLock<Mutex<Work>> = LazyLock::new(Default::default);

fn work() -> std::sync::MutexGuard<'static, Work> {
    WORK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Make the account's missing indexes in the background, one account after the
/// other. Another process may be at it too; each then finds some of them made.
pub(crate) fn finish_later(maildir_root: &Path, domain: &str, localpart: &str) {
    let database = state_db_path(maildir_root, domain, localpart);
    let mut work = work();
    match work.known.get(&database) {
        Some(Some(retry)) if *retry > Instant::now() => return,
        Some(None) => {}
        _ => {
            work.known.insert(database.clone(), None);
            work.waiting.push_back(database);
        }
    }
    // Also when an earlier call could not start the thread.
    if !work.running {
        work.running = std::thread::Builder::new()
            .name("account-indexes".to_string())
            .spawn(finish_waiting)
            .is_ok();
    }
}

fn finish_waiting() {
    loop {
        let next = {
            let mut work = work();
            let next = work.waiting.pop_front();
            work.running = next.is_some();
            next
        };
        let Some(database) = next else {
            return;
        };
        let result = std::panic::catch_unwind(|| finish_database(&database))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("panicked")));
        let retry = match result {
            Ok(true) => None,
            Ok(false) => Some("they take too long for the moment".to_string()),
            // What is at the path now is another account.
            Err(error) if error.is::<Replaced>() => None,
            Err(error) => Some(format!("{error:#}")),
        };
        let mut work = work();
        if let Some(reason) = retry {
            crate::structured_log!(
                "warn", "storage", "account_indexes_postponed",
                { "path": database.display().to_string(), "error": reason }
            );
            work.known.insert(database, Some(Instant::now() + RETRY));
        } else {
            work.known.remove(&database);
        }
    }
}

fn finish_database(database: &Path) -> Result<bool> {
    // Not through `open_account`, which would create a deleted account again.
    if !database.is_file() {
        return Ok(true);
    }
    let conn = crate::sqlite_pool::connection(database)?;
    if !exists(&conn, "messages")? || complete(&conn)? {
        return Ok(true);
    }
    finish(&conn)
}

#[cfg(test)]
#[path = "state_indexes_tests.rs"]
pub(crate) mod tests;
