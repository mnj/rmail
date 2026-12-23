use super::*;
use crate::folder_sync::tests::{account, db, make_version_5, schema, seeded};
use crate::folder_view;
use crate::imap_state;
use crate::jmap::store::{self, ReceivedOrder, Scan};
use crate::sqlite_pool::SqliteConnection;
use std::cell::Cell;

const D: &str = "example.test";
const L: &str = "user";

thread_local! {
    static LATER: Cell<bool> = const { Cell::new(false) };
}

/// Tests see an upgraded account with all indexes, unless they are about the
/// time before.
pub(crate) fn after_upgrade(
    conn: &Connection,
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
) -> Result<()> {
    match LATER.with(Cell::get) {
        true => finish_later(maildir_root, domain, localpart),
        false => assert!(finish(conn)?),
    }
    Ok(())
}

fn open(root: &Path) -> SqliteConnection {
    imap_state::open_account(root, D, L).unwrap()
}

/// Put `count` more messages in the INBOX, without files.
fn fill(root: &Path, count: i64) {
    db(root)
        .execute_batch(&format!(
            "BEGIN;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
             INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate)
                 SELECT (SELECT id FROM folders WHERE name = 'INBOX'), 'm' || i, 'cur',
                        1000 + i, CASE i % 3 WHEN 0 THEN '[]' ELSE '[\"\\\\Seen\"]' END,
                        i, i * 7919 % 100003
                 FROM n;
             COMMIT;"
        ))
        .unwrap();
}

/// Everything lists are made of.
fn lists(root: &Path) -> String {
    let conn = open(root);
    let inbox = folder_view::folder(root, D, L, "INBOX").unwrap();
    let mut emails = Vec::new();
    for unseen in [false, true] {
        let scan = Scan {
            mailbox: unseen.then_some(inbox.mailbox_id.as_str()),
            unseen,
            reads: &|_| true,
            order: ReceivedOrder::NewestFirst,
            fields: true,
            copies: true,
        };
        store::scan(&conn, &scan, |candidate| {
            emails.push(format!("{candidate:?}"));
            Ok(true)
        })
        .unwrap();
    }
    format!(
        "{:?} {:?} {:?} {emails:?}",
        imap_state::list_folder_summaries(root, D, L).unwrap(),
        folder_view::newest_uids(root, D, L, "INBOX").unwrap(),
        folder_view::newest_messages(root, D, L, "INBOX", 1, 2).unwrap(),
    )
}

/// The first start after an upgrade does not wait for the indexes: lists are
/// the same before they are there, and they come by themselves.
#[test]
fn an_upgraded_account_is_used_while_its_indexes_are_made() {
    LATER.with(|later| later.set(true));
    let td = seeded();
    store::sync_account(td.path(), D, L).unwrap();
    let expected = lists(td.path());
    make_version_5(td.path());
    // While the account counts as being worked on, nothing happens to it.
    let database = state_db_path(td.path(), D, L);
    work().known.insert(database.clone(), None);
    assert_eq!(lists(td.path()), expected);
    assert!(!complete(&open(td.path())).unwrap());
    work().known.remove(&database);

    let deadline = Instant::now() + Duration::from_secs(60);
    while !complete(&open(td.path())).unwrap() {
        assert!(Instant::now() < deadline, "no indexes after a minute");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(lists(td.path()), expected);
}

/// Making an index that takes too long is given up without a trace, and
/// others can write between the steps.
#[test]
fn an_index_that_takes_too_long_is_left_for_another_time() {
    LATER.with(|later| later.set(true));
    let td = seeded();
    make_version_5(td.path());
    // Never made in the background here: this account counts as being worked on.
    let database = state_db_path(td.path(), D, L);
    work().known.insert(database.clone(), None);
    fill(td.path(), 100_000);
    let conn = open(td.path());
    let before = schema(td.path());

    let other = db(td.path());
    other.busy_timeout(Duration::ZERO).unwrap();
    let writes = std::rc::Rc::new(Cell::new(0));
    let counted = writes.clone();
    hooks::set(move |at| {
        if at == "schema:read" {
            other.execute_batch("BEGIN IMMEDIATE; COMMIT").unwrap();
            counted.set(counted.get() + 1);
        }
    });
    let instant = Duration::from_micros(1);
    assert!(!finish_within(&conn, instant, instant).unwrap());
    hooks::clear();
    assert!(writes.get() > 2, "read in {} portions", writes.get());
    assert!(conn.is_autocommit());
    assert!(!complete(&conn).unwrap());
    assert_eq!(schema(td.path()), before);

    let minute = Duration::from_secs(60);
    assert!(finish_within(&conn, minute, minute).unwrap());
    assert_eq!(schema(td.path()), schema(account().path()));
    work().known.remove(&database);
}

/// Work of many short statements is stopped as well, and undone.
#[test]
fn work_over_its_limit_is_rolled_back() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE t(a)").unwrap();
    let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).unwrap();
    let endless = || loop {
        tx.execute("INSERT INTO t VALUES (randomblob(1000))", [])?;
        tx.execute("DELETE FROM t", [])?;
    };
    let result: Option<()> = within(&conn, Duration::from_millis(20), endless).unwrap();
    assert!(result.is_none());
    drop(tx);
    assert!(conn.is_autocommit());
    let done = within(&conn, Duration::from_secs(60), || {
        Ok(conn.query_row("SELECT COUNT(*) FROM t", [], |row| row.get::<_, i64>(0))?)
    });
    assert_eq!(done.unwrap(), Some(0));
    // Other errors stay errors.
    let failed = within(&conn, Duration::from_secs(60), || {
        Ok(conn.execute_batch("SELECT nonsense")?)
    });
    assert!(failed.is_err());
}

/// An account that is deleted before its turn is not made again.
#[test]
fn a_deleted_account_gets_no_indexes() {
    let td = tempfile::tempdir().unwrap();
    let database = td.path().join("gone.sqlite");
    assert!(finish_database(&database).unwrap());
    assert!(!database.exists());
}
