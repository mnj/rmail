//! What an account that comes out of a backup must not say a second time.
//!
//! Mail programs, phones and calendars remember what they were told: a message
//! by the UID in a folder and its UIDVALIDITY, all changes up to a number. A
//! backup has the numbers of its day. Put back as they are, the server gives
//! them out again, for other messages: a program shows the one it knows by
//! that number, and deletes the one that has it now.
//!
//! So before an account takes its place, every number in it is moved beyond
//! those of the backup and those of what is in place. Programs then see that
//! they know nothing, and load the account again. What the server itself keeps
//! by these numbers (the search index, what was chosen for a draft, how far
//! mail was sorted) is changed along with them, so that it goes on being true.
//!
//! ETags of calendars and contacts are made of their contents, and the numbers
//! of invitations of the time, so neither has to change.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, params};

use crate::classifier_store::STORE_FILENAME as CLASSIFIER;
use crate::imap_state::STATE_DB_FILENAME as STATE;
use crate::search_index::INDEX_FILENAME as INDEX;

/// The state of phones (the crate `webmail` has the rest of it).
const PHONES: &str = "rmail-eas.sqlite";
/// How far beyond the last number the next one is, so that what happens in the
/// account while it is being restored does not catch up.
const STEP: i64 = 1 << 20;

/// The highest numbers an account has given out.
#[derive(Debug, Default, Clone)]
struct Given {
    /// UIDVALIDITY by folder.
    validities: BTreeMap<String, i64>,
    /// Of JMAP.
    state: i64,
    /// Of changes in calendars and address books.
    changes: i64,
    /// Of calendars and address books themselves.
    collection: i64,
    /// Of folders, as phones know them.
    phone_folder: i64,
    /// Of folder lists, as phones know them.
    phone_key: i64,
}

/// The numbers an account in `copy` goes on with.
pub(crate) struct Renewed {
    copy: PathBuf,
    given: Given,
    next: Given,
}

/// The database `name` of an account, or `None` when there is none to read.
///
/// SQLite is asked whether it is one. Were the file only opened to look, and
/// closed again, the system would let go of all locks that this process has on
/// it: also of those that keep others from writing to an account while it is
/// exchanged, and of those of whoever writes to it in another thread.
fn open(account: &Path, name: &str) -> Result<Option<Connection>> {
    let path = account.join(name);
    if !path.is_file() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(crate::sqlite_pool::BUSY_TIMEOUT)?;
    match conn.query_row("PRAGMA schema_version", [], |_| Ok(())) {
        Err(error) if error.sqlite_error_code() == Some(ErrorCode::NotADatabase) => Ok(None),
        looked => {
            looked.with_context(|| format!("reading {}", path.display()))?;
            Ok(Some(conn))
        }
    }
}

/// What was found out about an account in place, or `None` for one that is
/// damaged: that may be the reason for the restore. Only what SQLite calls
/// damage counts. One that cannot be read now, because it is busy or too many
/// files are open, can be on legal hold, so that ends the restore.
fn unless_damaged<T>(found: Result<T>) -> Result<Option<T>> {
    use ErrorCode::{DatabaseCorrupt, NotADatabase};
    let is_damaged = |error: &anyhow::Error| {
        let code = |cause: &(dyn std::error::Error + 'static)| {
            cause.downcast_ref::<rusqlite::Error>()?.sqlite_error_code()
        };
        let mut codes = error.chain().filter_map(code);
        codes.any(|code| matches!(code, DatabaseCorrupt | NotADatabase))
    };
    match found {
        Err(error) if is_damaged(&error) => Ok(None),
        found => found
            .map(Some)
            .context("the account that is there now cannot be read; nothing was changed"),
    }
}

/// Whether there is such a column: a backup can be of an earlier version.
fn has(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        [table, column],
        |row| row.get(0),
    )
}

/// The highest `column` of `table`, 0 without any.
fn highest(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<i64> {
    if !has(conn, table, column)? {
        return Ok(0);
    }
    let sql = format!("SELECT COALESCE(MAX({column}), 0) FROM {table}");
    conn.query_row(&sql, [], |row| row.get(0))
}

/// The highest id that `table` ever had.
fn highest_id(conn: &Connection, table: &str) -> rusqlite::Result<i64> {
    let there = highest(conn, table, "id")?;
    if !has(conn, "sqlite_sequence", "seq")? {
        return Ok(there);
    }
    let ever: Option<i64> = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |row| row.get(0),
        )
        .optional()?;
    Ok(there.max(ever.unwrap_or(0)))
}

/// Have the next id of `table` come after `last`.
fn go_on_after(conn: &Connection, table: &str, last: i64) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table])?;
    conn.execute(
        "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
        params![table, last],
    )?;
    Ok(())
}

impl Given {
    fn of(account: &Path) -> Result<Self> {
        let mut given = Self::default();
        if let Some(conn) = open(account, STATE)? {
            if has(&conn, "folders", "uidvalidity")? {
                given.validities = conn
                    .prepare("SELECT name, uidvalidity FROM folders WHERE name IS NOT NULL")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
            }
            given.state = highest(&conn, "jmap_state", "seq")?;
            given.changes = highest(&conn, "dav_collections", "sync_seq")?;
            given.collection = highest_id(&conn, "dav_collections")?;
        }
        if let Some(conn) = open(account, PHONES)? {
            given.phone_folder = highest_id(&conn, "folder_ids")?;
            given.phone_key = highest(&conn, "devices", "folder_key")?;
        }
        Ok(given)
    }

    /// The numbers that come after `self`, those of a backup, and `present`.
    fn next(&self, present: &Self, now: i64) -> Self {
        let mut taken: BTreeSet<i64> = self.validities.values().copied().collect();
        taken.extend(present.validities.values());
        let validities = self
            .validities
            .iter()
            .map(|(name, old)| {
                let there = present.validities.get(name).copied().unwrap_or(0);
                let next = next_validity(*old.max(&there), &taken);
                taken.insert(next);
                (name.clone(), next)
            })
            .collect();
        // With the time as well: an account that was deleted and made again
        // has forgotten what it gave out.
        let count = |old: i64, there: i64| old.max(there).max(now).saturating_add(STEP);
        // These are part of addresses, and stay short.
        let id = |old: i64, there: i64| {
            let step = 1000 + i64::from(rand::random::<u32>() % 1_000_000);
            old.max(there).saturating_add(step)
        };
        Self {
            validities,
            state: count(self.state, present.state),
            changes: count(self.changes, present.changes),
            collection: id(self.collection, present.collection),
            phone_folder: id(self.phone_folder, present.phone_folder),
            phone_key: id(self.phone_key, present.phone_key),
        }
    }
}

/// A UIDVALIDITY after `last`, as RFC 3501 asks for, and none of `taken`. The
/// step is not always the same, in case the same backup is restored again when
/// nothing is left of the first time.
fn next_validity(last: i64, taken: &BTreeSet<i64>) -> i64 {
    const MAX: i64 = u32::MAX as i64;
    let last = last.max(0);
    let room = (MAX - last).min(STEP);
    let random = || i64::from(rand::random::<u32>());
    (0..100)
        .filter(|_| room > 0)
        .map(|_| last + 1 + random() % room)
        .find(|next| !taken.contains(next))
        // They begin anywhere, so one can be the last there is. That it is
        // another one is all that programs look for.
        .unwrap_or_else(|| {
            std::iter::repeat_with(|| random().max(1))
                .find(|next| !taken.contains(next))
                .unwrap_or(1)
        })
}

impl Renewed {
    /// Renew all numbers of the account in `copy`, which nobody uses yet, so
    /// that none was given out by it or by the one in `present`.
    pub(crate) fn new(copy: &Path, present: Option<&Path>) -> Result<Self> {
        let given = match present {
            Some(present) => unless_damaged(Given::of(present))?.unwrap_or_default(),
            None => Given::default(),
        };
        let old = Given::of(copy)?;
        let next = old.next(&given, chrono::Utc::now().timestamp());
        renew(copy, &old, &next)
            .with_context(|| format!("giving {} new numbers", copy.display()))?;
        Ok(Self {
            copy: copy.to_path_buf(),
            given,
            next,
        })
    }

    /// Look again, now that nobody can change `present`, and renew once more
    /// if it has caught up.
    pub(crate) fn check(&mut self, present: &Path) -> Result<()> {
        let Some(now) = unless_damaged(Given::of(present))? else {
            return Ok(());
        };
        let next = &self.next;
        let behind = now.validities.iter().all(|(name, there)| {
            self.given.validities.get(name) == Some(there)
                || next.validities.get(name).is_none_or(|next| next > there)
        });
        let behind = behind
            && now.state < next.state
            && now.changes < next.changes
            && now.collection < next.collection
            && now.phone_folder < next.phone_folder
            && now.phone_key < next.phone_key;
        if !behind {
            *self = Self::new(&self.copy, Some(present))?;
        }
        Ok(())
    }
}

fn renew(account: &Path, old: &Given, next: &Given) -> Result<()> {
    if let Some(mut conn) = open(account, STATE)? {
        let tx = conn.transaction()?;
        let folders = Folder::all(&tx, next)?;
        renew_state(&tx, &folders, next)?;
        tx.commit()?;
        if let Some(mut conn) = open(account, INDEX)? {
            let tx = conn.transaction()?;
            renew_index(&tx, &folders)?;
            tx.commit()?;
        }
        if let Some(mut conn) = open(account, CLASSIFIER)? {
            let tx = conn.transaction()?;
            renew_classifier(&tx, &folders)?;
            tx.commit()?;
        }
    }
    if let Some(mut conn) = open(account, PHONES)? {
        let tx = conn.transaction()?;
        renew_phones(&tx, old, next)?;
        tx.commit()?;
    }
    Ok(())
}

struct Folder {
    name: String,
    old: i64,
    new: i64,
    /// The first UID that no message has had. The other databases are copied a
    /// little later than the one with the messages, and can know more.
    uidnext: i64,
}

impl Folder {
    /// The one with drafts first: should another have had the same
    /// UIDVALIDITY, what was kept about drafts is about this one.
    fn all(conn: &Connection, next: &Given) -> rusqlite::Result<Vec<Self>> {
        if !has(conn, "folders", "uidvalidity")? {
            return Ok(Vec::new());
        }
        let mut statement = conn.prepare(
            "SELECT name, uidvalidity, uidnext FROM folders WHERE name IS NOT NULL
             ORDER BY COALESCE(special_use, '') != '\\Drafts', name",
        )?;
        let folders = statement.query_map([], |row| {
            let name: String = row.get(0)?;
            let old = row.get(1)?;
            Ok(Self {
                old,
                new: next.validities.get(&name).copied().unwrap_or(old),
                uidnext: row.get(2)?,
                name,
            })
        })?;
        folders.collect()
    }
}

fn renew_state(tx: &Connection, folders: &[Folder], next: &Given) -> rusqlite::Result<()> {
    for folder in folders {
        tx.execute(
            "UPDATE folders SET uidvalidity = ?2 WHERE name = ?1",
            params![folder.name, folder.new],
        )?;
    }
    for column in ["uidvalidity", "closed_uidvalidity"] {
        if has(tx, "draft_choices", column)? {
            for folder in folders {
                tx.execute(
                    &format!("UPDATE draft_choices SET {column} = ?2 WHERE {column} = ?1"),
                    [folder.old, folder.new],
                )?;
            }
        }
    }
    // A state from before the restore is one that nothing is known about any
    // more. `indexed_seq` stays, so that mail not indexed yet still will be.
    if has(tx, "jmap_state", "min_seq")? {
        tx.execute("UPDATE jmap_state SET seq = ?1, min_seq = ?1", [next.state])?;
    }
    if has(tx, "dav_collections", "min_seq")? {
        tx.execute(
            "UPDATE dav_collections SET sync_seq = ?1, min_seq = ?1",
            [next.changes],
        )?;
        // They keep their ids, by which they are shared with others. One made
        // later must not get the id of one that the backup did not have yet.
        go_on_after(tx, "dav_collections", next.collection)?;
    }
    // An address made with one names a message by its UID, not always with the
    // UIDVALIDITY.
    if has(tx, "urlauth_keys", "access_key")? {
        tx.execute("DELETE FROM urlauth_keys", [])?;
    }
    Ok(())
}

/// What stays with the old UIDVALIDITY is dropped when a folder is next read.
fn renew_index(tx: &Connection, folders: &[Folder]) -> rusqlite::Result<()> {
    if !has(tx, "docs", "uidvalidity")? {
        return Ok(());
    }
    for folder in folders {
        tx.execute(
            "UPDATE docs SET uidvalidity = ?3
             WHERE folder = ?1 AND uidvalidity = ?2 AND uid < ?4",
            params![folder.name, folder.old, folder.new, folder.uidnext],
        )?;
    }
    Ok(())
}

/// Otherwise all mail would be sorted and labelled again, perhaps by a service
/// that is paid for it.
fn renew_classifier(tx: &Connection, folders: &[Folder]) -> rusqlite::Result<()> {
    let marks = has(tx, "watermarks", "last_uid")?;
    let vectors = has(tx, "vectors", "uid")?;
    let search = has(tx, "search_vectors", "uidvalidity")?;
    for folder in folders {
        let (old, new, uidnext) = (folder.old, folder.new, folder.uidnext);
        if marks {
            tx.execute(
                "UPDATE watermarks SET uidvalidity = ?3, last_uid = MIN(last_uid, ?4 - 1)
                 WHERE folder = ?1 AND uidvalidity = ?2",
                params![folder.name, old, new, uidnext],
            )?;
        }
        if vectors {
            // These say nothing of the UIDVALIDITY.
            tx.execute(
                "DELETE FROM vectors WHERE folder = ?1 AND uid >= ?2",
                params![folder.name, uidnext],
            )?;
        }
        if search {
            tx.execute(
                "UPDATE search_vectors SET uidvalidity = ?3
                 WHERE folder = ?1 AND uidvalidity = ?2 AND uid < ?4",
                params![folder.name, old, new, uidnext],
            )?;
        }
    }
    let Some(inbox) = folders.iter().find(|folder| folder.name == "INBOX") else {
        return Ok(());
    };
    if has(tx, "label_marks", "last_uid")? {
        tx.execute(
            "UPDATE label_marks SET uidvalidity = ?2, last_uid = MIN(last_uid, ?3 - 1)
             WHERE uidvalidity = ?1",
            [inbox.old, inbox.new, inbox.uidnext],
        )?;
    }
    for table in ["suggestions", "labeled", "label_requests"] {
        if has(tx, table, "uidvalidity")? {
            tx.execute(
                &format!("UPDATE {table} SET uidvalidity = ?2 WHERE uidvalidity = ?1 AND uid < ?3"),
                [inbox.old, inbox.new, inbox.uidnext],
            )?;
        }
    }
    Ok(())
}

/// Phones name a message by a number for the folder and the UID, without a
/// UIDVALIDITY, so it is the folders that get new numbers. What was sent stays
/// known, and so does the policy a phone agreed to.
fn renew_phones(tx: &Connection, old: &Given, next: &Given) -> rusqlite::Result<()> {
    if has(tx, "folder_ids", "id")? {
        // All of them beyond all there were, also halfway.
        let step = next.phone_folder;
        tx.execute("UPDATE folder_ids SET id = id + ?1", [step])?;
        go_on_after(tx, "folder_ids", old.phone_folder.saturating_add(step))?;
    }
    if has(tx, "sync_state", "collection")? {
        tx.execute("DELETE FROM sync_state", [])?;
    }
    if has(tx, "devices", "ping_folders")? {
        tx.execute(
            "UPDATE devices
             SET folder_key = ?1, folders = '{}', last_sync = NULL, ping_folders = '[]'",
            [next.phone_key],
        )?;
    }
    Ok(())
}

/// Whether the account is on legal hold. One that is damaged is not.
pub(crate) fn is_held(account: &Path) -> Result<bool> {
    let look = || -> Result<bool> {
        let Some(conn) = open(account, STATE)? else {
            return Ok(false);
        };
        if !has(&conn, "account_settings", "legal_hold")? {
            return Ok(false);
        }
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM account_settings WHERE legal_hold != 0)",
            [],
            |row| row.get(0),
        )?)
    };
    Ok(unless_damaged(look())?.unwrap_or(false))
}

/// Put the account in `copy` on legal hold, as the one was that it replaces.
pub(crate) fn hold(copy: &Path) -> Result<()> {
    if let Some(conn) = open(copy, STATE)?
        && has(&conn, "account_settings", "legal_hold")?
    {
        conn.execute("UPDATE account_settings SET legal_hold = 1", [])?;
    }
    Ok(())
}

/// `<mail_root>/<domain>/<user>`, of all that are there, and what could not be
/// read. Links are not followed.
pub(crate) fn user_dirs(mail_root: &Path) -> Vec<io::Result<PathBuf>> {
    let dirs = |dir: &Path| -> Vec<io::Result<PathBuf>> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => return vec![Err(error)],
        };
        let path = |entry: io::Result<std::fs::DirEntry>| -> io::Result<Option<PathBuf>> {
            let entry = entry?;
            Ok(entry.file_type()?.is_dir().then(|| entry.path()))
        };
        entries
            .filter_map(|entry| path(entry).transpose())
            .collect()
    };
    let mut users = Vec::new();
    for domain in dirs(mail_root) {
        match domain {
            Ok(domain) => users.extend(dirs(&domain)),
            Err(error) => users.push(Err(error)),
        }
    }
    users
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap_state;

    fn account(root: &Path) -> PathBuf {
        imap_state::init_account(root, "example.test", "user").unwrap();
        crate::maildir::account_maildir(root, "example.test", "user")
    }

    /// Otherwise a session that has the old database open plays the journal
    /// of the new one back into it, and what was moved aside is damaged.
    #[cfg(target_os = "linux")]
    #[test]
    fn looking_at_an_account_does_not_let_go_of_its_locks() {
        use std::os::fd::AsRawFd;
        let td = tempfile::tempdir().unwrap();
        let account = account(&td.path().join("mail"));
        let copy = self::account(&td.path().join("copy"));
        let mut held = Vec::new();
        crate::replace_dir::hold_writers(&account, &mut held).unwrap();
        assert!(!is_held(&account).unwrap());
        Renewed::new(&copy, Some(&account))
            .unwrap()
            .check(&account)
            .unwrap();

        let file = std::fs::File::open(account.join(STATE)).unwrap();
        // SAFETY: all of it are numbers, and zero is one.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as libc::c_short;
        // The byte that SQLite locks to write.
        lock.l_start = 0x4000_0001;
        lock.l_len = 1;
        // As somebody else would see it.
        // SAFETY: the descriptor and the lock are ours and outlive the call.
        let asked = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &mut lock) };
        assert_eq!(asked, 0);
        assert_ne!(lock.l_type, libc::F_UNLCK as libc::c_short);
        drop(held);
    }

    /// A damaged account can be the reason for a restore; one that cannot be
    /// read for another reason can have a hold that counts.
    #[test]
    fn only_what_is_damaged_is_passed_over() {
        let td = tempfile::tempdir().unwrap();
        let account = account(td.path());
        assert!(!is_held(&td.path().join("none")).unwrap());
        let failed = |code: i32| -> Result<()> {
            let error = rusqlite::ffi::Error::new(code);
            Err(rusqlite::Error::SqliteFailure(error, None)).context("reading")
        };
        use rusqlite::ffi;
        for damage in [ffi::SQLITE_CORRUPT, ffi::SQLITE_NOTADB] {
            assert!(unless_damaged(failed(damage)).unwrap().is_none());
        }
        for other in [
            ffi::SQLITE_BUSY,
            ffi::SQLITE_CANTOPEN,
            ffi::SQLITE_IOERR,
            ffi::SQLITE_NOMEM,
            ffi::SQLITE_PERM,
            ffi::SQLITE_ERROR,
        ] {
            assert!(unless_damaged(failed(other)).is_err(), "{other}");
        }
        assert!(unless_damaged(Err::<(), _>(anyhow::anyhow!("x"))).is_err());
        imap_state::set_legal_hold(td.path(), "example.test", "user", true).unwrap();
        assert!(is_held(&account).unwrap());
        std::fs::write(
            account.join(STATE),
            "no database, but long enough to be one".repeat(40),
        )
        .unwrap();
        assert!(!is_held(&account).unwrap());
        assert!(Given::of(&account).unwrap().validities.is_empty());
    }

    #[test]
    fn an_account_that_cannot_be_read_now_is_not_replaced() {
        let td = tempfile::tempdir().unwrap();
        let mail = td.path().join("mail");
        let account = account(&mail);
        let backup = td.path().join("account.tar.zst");
        crate::backup::create_account(&mail, "user@example.test", &backup).unwrap();
        imap_state::set_legal_hold(&mail, "example.test", "user", true).unwrap();
        // SQLite cannot open the files it needs, as with too many open ones.
        Connection::open(account.join(STATE))
            .unwrap()
            .pragma_update(None, "journal_mode", "WAL")
            .unwrap();
        let wal = account.join(format!("{STATE}-wal"));
        std::fs::create_dir(&wal).unwrap();
        assert!(is_held(&account).is_err());
        let refused = crate::backup::restore_account(&backup, &mail, None, true).unwrap_err();
        assert!(
            format!("{refused:#}").contains("cannot be read"),
            "{refused:#}"
        );
        std::fs::remove_dir(&wal).unwrap();
        assert!(is_held(&account).unwrap());
        let refused = crate::backup::restore_account(&backup, &mail, None, true).unwrap_err();
        assert!(refused.is::<crate::backup::OnHold>(), "{refused:#}");
    }

    #[test]
    fn a_new_validity_is_later_and_no_other_folders() {
        const MAX: i64 = u32::MAX as i64;
        let taken: BTreeSet<i64> = [5, 6, 7, MAX].into();
        for last in [-1, 0, 5, 1 << 31, MAX - 2] {
            let next = next_validity(last, &taken);
            assert!(
                next > last && next < MAX && !taken.contains(&next),
                "{last}: {next}"
            );
        }
        // There is none later than the last one, so any other will do.
        let next = next_validity(MAX, &taken);
        assert!((1..MAX).contains(&next) && !taken.contains(&next));
    }

    /// A backup can be of a version that had less.
    #[test]
    fn what_an_earlier_version_did_not_have_is_no_error() {
        let td = tempfile::tempdir().unwrap();
        let old = Connection::open(td.path().join(STATE)).unwrap();
        old.execute_batch(
            "CREATE TABLE folders (name TEXT, uidvalidity INTEGER, uidnext INTEGER,
                 special_use TEXT);
             INSERT INTO folders VALUES ('INBOX', 7, 3, NULL)",
        )
        .unwrap();
        drop(old);
        for name in [INDEX, CLASSIFIER, PHONES] {
            Connection::open(td.path().join(name))
                .unwrap()
                .execute_batch("CREATE TABLE other (id INTEGER)")
                .unwrap();
        }
        Renewed::new(td.path(), None).unwrap();
        let given = Given::of(td.path()).unwrap();
        assert!(given.validities["INBOX"] > 7);
        assert!(!is_held(td.path()).unwrap());
    }
}
