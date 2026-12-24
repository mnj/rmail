use super::*;
use crate::folder_sync::tests::{account, db, make_version_5, schema, seeded};
use crate::folder_view;
use crate::imap_state;
use crate::jmap::store::{self, ReceivedOrder, Scan};
use crate::sqlite_pool::SqliteConnection;
use std::cell::Cell;

const D: &str = "example.test";
const L: &str = "user";

/// What happens to an account without all indexes when it is opened.
#[derive(Clone, Copy)]
pub(crate) enum Missing {
    Made,
    MadeLater,
    Left,
}

thread_local! {
    static MISSING: Cell<Missing> = const { Cell::new(Missing::Made) };
}

/// Tests see an upgraded account with all indexes, unless they are about the
/// time before. Until the result is dropped, this thread sees something else.
pub(crate) fn missing_are(missing: Missing) -> impl Drop {
    struct Before(Missing);
    impl Drop for Before {
        fn drop(&mut self) {
            MISSING.set(self.0);
        }
    }
    Before(MISSING.replace(missing))
}

pub(crate) fn after_upgrade(
    conn: &Connection,
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
) -> Result<()> {
    match MISSING.get() {
        Missing::Made => assert!(finish(conn)?),
        Missing::MadeLater => finish_later(maildir_root, domain, localpart),
        Missing::Left => {}
    }
    Ok(())
}

/// How many steps there are from an account that was just upgraded, with the
/// index that version 5 had, to one with all indexes.
pub(crate) const STEPS: usize = 5;

/// Put the account's indexes as they are after `count` of those steps.
pub(crate) fn make_steps(conn: &Connection, count: usize) {
    let steps = steps();
    assert_eq!(steps.len(), STEPS);
    for step in &steps {
        conn.execute_batch(&format!("DROP INDEX IF EXISTS {}", step.index))
            .unwrap();
    }
    conn.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS {OLD_EMAIL_INDEX} ON messages(email_id); {RECENT_LAST}"
    ))
    .unwrap();
    for step in &steps[..count] {
        step.make(conn).unwrap();
    }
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

/// Work on the indexes of one account, and have another process finish them
/// when it gets to `point`.
fn overtaken_at(point: &'static str) -> Result<bool> {
    let td = tempfile::tempdir().unwrap();
    imap_state::init_account(td.path(), D, L).unwrap();
    make_version_5(td.path());
    fill(td.path(), 5_000);
    let conn = crate::sqlite_pool::connection(&state_db_path(td.path(), D, L)).unwrap();
    imap_state::prepare_account(&conn, td.path(), D, L).unwrap();
    let other = db(td.path());
    assert!(exists(&other, OLD_EMAIL_INDEX).unwrap());
    let overtaken = std::rc::Rc::new(std::cell::Cell::new(false));
    let (done, mut reached) = (overtaken.clone(), false);
    hooks::set(move |at| {
        // Not when the table is read, which comes before.
        reached |= at == "schema:old-index";
        if reached && at == point && !done.replace(true) {
            assert!(!exists(&other, EMAIL_INDEX).unwrap());
            assert!(finish(&other).unwrap());
        }
    });
    let result = finish(&conn);
    hooks::clear();
    assert!(overtaken.get(), "never got there");
    assert!(complete(&conn).unwrap());
    result
}

/// Several processes open an account after an upgrade, and the first one to
/// finish drops an index that the others are about to read, or read.
#[test]
fn an_old_index_that_another_process_drops_is_not_missed() {
    for point in ["schema:old-index", "schema:read"] {
        assert!(overtaken_at(point).unwrap(), "{point}");
    }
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
    let _later = missing_are(Missing::MadeLater);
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
    let _later = missing_are(Missing::MadeLater);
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

/// Replace an account from version 5 when the work on it gets to `point`, let go of the old
/// database, and leave a large change to the new one half done: its journal is
/// at the path where SQLite looks for the old one's. Then the old database must
/// be left as it is. The work is the upgrade, or making
/// the indexes after that; returns how it ended.
fn replaced_at(point: &'static str, restore: bool, upgrade: bool) -> Result<bool> {
    let td = tempfile::tempdir().unwrap();
    let mail = td.path().join("mail");
    imap_state::init_account(&mail, D, L).unwrap();
    let backup = td.path().join("account.tar.zst");
    crate::backup::create_account(&mail, "user@example.test", &backup).unwrap();
    make_version_5(&mail);
    fill(&mail, 5_000);
    let conn = match upgrade {
        true => crate::sqlite_pool::connection(&state_db_path(&mail, D, L)).unwrap(),
        false => open(&mail),
    };

    let writer = std::rc::Rc::new(std::cell::RefCell::new(None));
    let (left, root) = (writer.clone(), mail.clone());
    hooks::set(move |at| {
        if at != point || left.borrow().is_some() {
            return;
        }
        let maildir = imap_state::account_maildir(&root, D, L);
        let old = if restore {
            let restored = crate::backup::restore_account(&backup, &root, None, true);
            restored.unwrap();
            let account = std::fs::read_dir(maildir.parent().unwrap()).unwrap();
            account
                .map(|entry| entry.unwrap().path())
                .find(|path| *path != maildir)
                .expect("the old Maildir is kept")
        } else {
            let mut held = Vec::new();
            crate::replace_dir::hold_writers(&maildir, &mut held).unwrap();
            let removed = root.join("removed");
            std::fs::rename(&maildir, &removed).unwrap();
            imap_state::init_account(&root, D, L).unwrap();
            removed
        };
        let old = old.join(imap_state::STATE_DB_FILENAME);
        let before = std::fs::read(&old).unwrap();
        let conn = db(&root);
        conn.execute_batch(
            "PRAGMA cache_size = 2;
             BEGIN IMMEDIATE;
             CREATE TABLE big(a);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
             INSERT INTO big SELECT randomblob(2000) FROM n;
             UPDATE folders SET recheck_at = 7;",
        )
        .unwrap();
        let journal = format!("{}-journal", state_db_path(&root, D, L).display());
        assert_ne!(std::fs::read(journal).unwrap()[0], 0, "no journal to find");
        *left.borrow_mut() = Some((conn, old, before));
    });
    let result = match upgrade {
        true => imap_state::prepare_account(&conn, &mail, D, L).map(|()| true),
        false => finish(&conn),
    };
    hooks::clear();

    let (conn, old, before) = writer.take().expect("never got there");
    assert!(
        std::fs::read(&old).unwrap() == before,
        "the old database changed"
    );
    conn.execute_batch("COMMIT").unwrap();
    for conn in [conn, Connection::open(old).unwrap()] {
        let check: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(check, "ok");
    }
    result
}

/// The old one is a backup that somebody may need, and is never touched again.
#[test]
fn an_account_that_is_replaced_meanwhile_is_let_go() {
    let _left = missing_are(Missing::Left);
    for restore in [true, false] {
        for (point, upgrade) in [
            ("schema:read", true),
            ("schema:read", false),
            ("schema:index", false),
        ] {
            let result = replaced_at(point, restore, upgrade);
            assert!(result.unwrap_err().is::<Replaced>(), "{point} {restore}");
        }
    }
}

/// Whoever opens an account while a backup of it is restored gets that.
#[test]
fn an_account_that_is_restored_while_it_is_upgraded_is_opened_again() {
    let td = tempfile::tempdir().unwrap();
    let mail = td.path().join("mail");
    imap_state::init_account(&mail, D, L).unwrap();
    imap_state::create_folder(&mail, D, L, "Restored").unwrap();
    let backup = td.path().join("account.tar.zst");
    crate::backup::create_account(&mail, "user@example.test", &backup).unwrap();
    imap_state::delete_folder(&mail, D, L, "Restored").unwrap();
    make_version_5(&mail);
    fill(&mail, 5_000);
    let (root, mut done) = (mail.clone(), false);
    hooks::set(move |at| {
        if at == "schema:read" && !std::mem::replace(&mut done, true) {
            crate::backup::restore_account(&backup, &root, None, true).unwrap();
        }
    });
    let folders = imap_state::list_folders(&mail, D, L);
    hooks::clear();
    let folders = folders.unwrap();
    assert!(folders.iter().any(|folder| folder.name == "Restored"));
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
