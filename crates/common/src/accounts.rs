//! Removing accounts and domains, and cutting off access to an account.
//!
//! An address can be given to someone else later, so removing an account
//! must leave nothing behind that the next holder would inherit or the old
//! one could still use: app passwords, two-factor secrets, filters that
//! forward mail, sharing in both directions, links to files, messages
//! scheduled for sending.
//!
//! Nothing stored is destroyed. The account's directory (mail, calendars,
//! contacts, files, keys, and the legal hold flag with them) moves to
//! `<mail root>/removed-accounts/<domain>/<local part>-<time>/`, where no
//! daemon looks, retention does not reach it and a new account of the same
//! name does not see it. What the accounts database knew (without secrets)
//! goes next to it as `account.json`, and scheduled messages as `.eml`.
//! Deleting the directory for good is up to the administrator.
//!
//! The order matters when it is interrupted. Scheduled mail is cancelled
//! first, so none goes out for an account that is gone. Then one transaction
//! takes the account out of the database and notes the removal in
//! `account_removals`, and only then the directory moves: a live account
//! always has its mail and its legal hold. Until the note is gone the
//! address cannot be used again; removing it once more, or starting the
//! admin console, finishes the job.
//!
//! Sessions may still have the account's databases open when the directory
//! moves, and would damage those of the next account at that path. So the
//! databases are locked before the move and for a while after it (see
//! `replace_dir::hold_writers`). The address does not have to wait for that:
//! a new account has files of its own.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, types::ValueRef};
use serde_json::{Map, Value, json};

use crate::activity;

/// Where removed accounts' directories go, below the mail root.
pub const REMOVED_DIR: &str = "removed-accounts";

/// A table with rows that belong to an account, and the columns naming it.
struct Owned {
    table: &'static str,
    columns: &'static [&'static str],
    /// Kept in `account.json`, except these columns; `None` for rows that
    /// are secrets, counters or derived from the mail itself.
    record: Option<&'static [&'static str]>,
}

const fn owned(
    table: &'static str,
    columns: &'static [&'static str],
    record: Option<&'static [&'static str]>,
) -> Owned {
    Owned {
        table,
        columns,
        record,
    }
}

/// Removals that have begun: the account is gone from the other tables, and
/// its directory moves to `kept_as` next.
const REMOVALS: &str = "CREATE TABLE IF NOT EXISTS account_removals (
    address TEXT PRIMARY KEY,
    kept_as TEXT NOT NULL,
    record TEXT NOT NULL
)";

/// Every table of the accounts database keyed by account. Some are created
/// on first use, so a table may be missing. A test finds tables that are
/// neither here nor in its list of tables that stay.
const OWNED: &[Owned] = &[
    owned("messages", &["address"], None),
    owned("uid_sequences", &["address"], None),
    owned("sieve_scripts", &["account"], Some(&[])),
    owned("sieve_vacation", &["account"], None),
    owned("sieve_duplicate", &["account"], None),
    owned("part_delivered", &["account"], None),
    owned("vacation_responses", &["account"], Some(&[])),
    owned("mailbox_acl", &["owner", "grantee"], Some(&[])),
    owned("dav_shares", &["owner", "grantee"], Some(&[])),
    owned("resources", &["address"], Some(&[])),
    owned("shared_files", &["address"], Some(&["token"])),
    owned("two_factor", &["account"], None),
    owned("recovery_codes", &["account"], None),
    owned("app_passwords", &["account"], None),
    owned("sign_in_failures", &["account"], None),
    owned("mailboxes", &["address"], Some(&["password_hash", "scram"])),
];

/// Tables with one row per domain, removed with it.
const DOMAIN_TABLES: &[&str] = &[
    "catchalls",
    "retention_policies",
    "journal_policies",
    "two_factor_required",
    "directory_domains",
    "freebusy_shared_domains",
];

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get(0),
    )?)
}

/// Delete everything the accounts database has for `address`, and return
/// what is worth keeping of it. Run inside a transaction.
pub(crate) fn delete_rows(conn: &Connection, address: &str) -> Result<Value> {
    let mut record = Map::new();
    // Rows from before may be in lower case for an address that is not. But
    // they are another account's if one differs in case only.
    let shared: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailboxes
             WHERE address = ?1 COLLATE NOCASE AND address <> ?1)",
        params![address],
        |row| row.get(0),
    )?;
    let same = |column: &str| match shared {
        true => format!("{column} = ?1"),
        false => format!("lower({column}) = lower(?1)"),
    };
    for owned in OWNED {
        if !table_exists(conn, owned.table)? {
            continue;
        }
        let filter = owned
            .columns
            .iter()
            .map(|column| same(column))
            .collect::<Vec<_>>()
            .join(" OR ");
        if let Some(secret) = owned.record {
            let rows = rows_json(conn, owned.table, &filter, address, secret)?;
            if !rows.is_empty() {
                record.insert(owned.table.to_string(), rows.into());
            }
        }
        conn.execute(
            &format!("DELETE FROM {} WHERE {filter}", owned.table),
            params![address],
        )?;
    }
    crate::two_factor::note_revocation(conn, address)?;
    // Rooms it approved bookings for accept them on their own again.
    crate::resources::ensure_schema(conn)?;
    conn.execute(
        &format!(
            "UPDATE resources SET approver = NULL WHERE {}",
            same("approver")
        ),
        params![address],
    )?;
    Ok(Value::Object(record))
}

fn rows_json(
    conn: &Connection,
    table: &str,
    filter: &str,
    address: &str,
    secret: &[&str],
) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(&format!("SELECT * FROM {table} WHERE {filter}"))?;
    let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
    let mut rows = stmt.query(params![address])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut object = Map::new();
        for (index, column) in columns.iter().enumerate() {
            if secret.contains(&column.as_str()) {
                continue;
            }
            let value = match row.get_ref(index)? {
                ValueRef::Null | ValueRef::Blob(_) => Value::Null,
                ValueRef::Integer(number) => number.into(),
                ValueRef::Real(number) => number.into(),
                ValueRef::Text(text) => String::from_utf8_lossy(text).into(),
            };
            object.insert(column.clone(), value);
        }
        out.push(Value::Object(object));
    }
    Ok(out)
}

/// What removing an account did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub address: String,
    /// Where its mail and other data are now; `None` when it had none.
    pub kept_at: Option<PathBuf>,
    /// Scheduled messages that will not be sent.
    pub unscheduled: usize,
}

/// Remove the account `address` (see the module documentation), or finish
/// removing it.
pub fn remove(db: &Path, mail_root: &Path, address: &str) -> Result<Removed> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let mut conn = crate::sqlite_pool::connection(db)?;
    // Before a mailbox is looked for: one that differs in case only is not
    // the one that was removed.
    if table_exists(&conn, "account_removals")? && note(&conn, &address)?.is_some() {
        return finish_removal(&mut conn, mail_root, &address, 0);
    }
    // As it was created: its directory is named after that.
    let Some(stored) = crate::db::mailbox_spelling(&conn, &address)? else {
        let Some(begun) = unfinished(&conn, &address)? else {
            bail!("there is no mailbox {address}");
        };
        return finish_removal(&mut conn, mail_root, &begun, 0);
    };
    refuse_archive(&conn, &stored)?;
    let unscheduled = unschedule(
        mail_root,
        &stored,
        account_dir(mail_root, &stored)?.as_deref(),
    )?;
    begin(&mut conn, mail_root, &stored)?;
    finish_removal(&mut conn, mail_root, &stored, unscheduled)
}

/// [`finish`] for someone who asked for the removal: it is no error when
/// another process, such as a starting `rmail_web`, got there first.
fn finish_removal(
    conn: &mut Connection,
    mail_root: &Path,
    address: &str,
    unscheduled: usize,
) -> Result<Removed> {
    let finished = finish(conn, mail_root, address, unscheduled)?;
    Ok(finished.unwrap_or_else(|| Removed {
        address: address.to_string(),
        kept_at: None,
        unscheduled,
    }))
}

/// The address of a removal that has begun and is not finished.
fn unfinished(conn: &Connection, address: &str) -> Result<Option<String>> {
    if !table_exists(conn, "account_removals")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT address FROM account_removals WHERE lower(address) = lower(?1)",
            params![address],
            |row| row.get(0),
        )
        .optional()?)
}

/// Whether [`remove`] still has work to do for `address`, although there is
/// no mailbox any more.
pub fn removal_unfinished(db: &Path, address: &str) -> Result<bool> {
    Ok(unfinished(&*crate::sqlite_pool::connection(db)?, address)?.is_some())
}

/// Refuse to make a mailbox while an earlier one's data is still where the
/// new one's would be. Run in the transaction that makes it.
pub(crate) fn refuse_unfinished(conn: &Connection, address: &str) -> Result<()> {
    if unfinished(conn, address)?.is_some() {
        let finish =
            crate::shell::command("; finish it with `rmail_ctl delete-mailbox {}`", &[address]);
        bail!(
            "removing the earlier mailbox {address} is not finished{}",
            finish.unwrap_or_default()
        );
    }
    Ok(())
}

/// Finish the removals that were interrupted. One that fails is left for the
/// next time, and does not keep the others from finishing; one that someone
/// else finishes meanwhile is left out.
pub fn finish_removals(db: &Path, mail_root: &Path) -> Result<Vec<(String, Result<Removed>)>> {
    let mut conn = crate::sqlite_pool::connection(db)?;
    Ok(unfinished_removals(&conn)?
        .into_iter()
        .filter_map(|address| {
            let finished = finish(&mut conn, mail_root, &address, 0).transpose()?;
            Some((address, finished))
        })
        .collect())
}

fn unfinished_removals(conn: &Connection) -> Result<Vec<String>> {
    if !table_exists(conn, "account_removals")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare("SELECT address FROM account_removals ORDER BY address")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Take the account out of the database and note what is left to do.
fn begin(conn: &mut Connection, mail_root: &Path, address: &str) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if crate::db::mailbox_spelling(&tx, address)?.as_deref() != Some(address) {
        bail!("there is no mailbox {address}");
    }
    refuse_archive(&tx, address)?;
    let record = delete_rows(&tx, address)?;
    let (local, _) = address.rsplit_once('@').context("no domain")?;
    // As the directory is called, which need not be the local part.
    let name = account_dir(mail_root, address)?
        .and_then(|dir| Some(dir.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_else(|| local.replace('/', "_"));
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let kept_as = free_name(
        &removed_dir(mail_root, address)?,
        &format!("{name}-{stamp}"),
    );
    let record = json!({ "address": address, "removed_at": stamp, "rows": record });
    tx.execute_batch(REMOVALS)?;
    tx.execute(
        "INSERT OR REPLACE INTO account_removals (address, kept_as, record) VALUES (?1, ?2, ?3)",
        params![address, kept_as, serde_json::to_string_pretty(&record)?],
    )?;
    activity::note_object(address);
    activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Where the directory is to go, and what is to be known about the account.
#[derive(PartialEq)]
struct Note {
    kept_as: String,
    record: String,
}

fn note(conn: &Connection, address: &str) -> Result<Option<Note>> {
    let note = conn.query_row(
        "SELECT kept_as, record FROM account_removals WHERE address = ?1",
        params![address],
        |row| {
            Ok(Note {
                kept_as: row.get(0)?,
                record: row.get(1)?,
            })
        },
    );
    Ok(note.optional()?)
}

/// Everything after the account is gone from the database. Each step may
/// have been done already; `None` when all of it was.
///
/// The write lock is held from reading the note to deleting it: the note is
/// what keeps the address from being used again, so nobody may delete it, and
/// let a new account be made, while someone else is about to move the
/// directory of that name.
fn finish(
    conn: &mut Connection,
    mail_root: &Path,
    address: &str,
    unscheduled: usize,
) -> Result<Option<Removed>> {
    let unfinished =
        || format!("{address} is removed, but its data is not set aside yet; remove it again");
    loop {
        let Some(begun) = note(conn, address)? else {
            return Ok(None);
        };
        // Before the accounts database is locked: this waits for a change to
        // the account that is under way, and only that account should wait.
        let held = hold_account(mail_root, address, &begun.kept_as);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if note(&tx, address)?.as_ref() != Some(&begun) {
            // Someone else finished it meanwhile, and the address may be in
            // use again.
            continue;
        }
        let held = held.with_context(unfinished)?;
        let kept_at = set_aside(mail_root, address, &begun.kept_as, &begun.record)
            .with_context(unfinished)?;
        // Any that a request already under way scheduled in the meantime.
        let unscheduled = unscheduled + unschedule(mail_root, address, kept_at.as_deref())?;
        tx.execute(
            "DELETE FROM account_removals WHERE address = ?1",
            params![address],
        )?;
        tx.commit()?;
        crate::replace_dir::linger(held);
        return Ok(Some(Removed {
            address: address.to_string(),
            kept_at,
            unscheduled,
        }));
    }
}

/// Lock the databases of an account whose directory is moving, wherever it
/// is: whoever moved it may have been killed, and its locks went with it.
fn hold_account(mail_root: &Path, address: &str, kept_as: &str) -> Result<Vec<Connection>> {
    // Looked for before any is locked. While this waits, someone else may move
    // the first to where the second is, and it cannot be locked twice.
    let kept = removed_dir(mail_root, address)?.join(kept_as);
    let mut maildirs: Vec<_> = account_dir(mail_root, address)?
        .into_iter()
        .chain([kept])
        .map(|dir| dir.join("Maildir"))
        .collect();
    maildirs.retain(|maildir| maildir.is_dir());
    let mut held = Vec::new();
    for maildir in maildirs {
        crate::replace_dir::hold_writers(&maildir, &mut held)?;
    }
    Ok(held)
}

/// Wait until sessions have let go of the databases of accounts this process
/// removed. For programs that exit after removing one, whether or not that
/// succeeded; `waiting` is called first if there is anything to wait for.
pub fn settle(waiting: impl FnOnce()) {
    if crate::replace_dir::is_lingering() {
        waiting();
        crate::replace_dir::wait_for_lingering();
    }
}

fn refuse_archive(conn: &Connection, address: &str) -> Result<()> {
    if let Some(domain) = journaled_by(conn, address)? {
        bail!(
            "{address} keeps the journal of {domain}; stop journaling or choose another archive first"
        );
    }
    Ok(())
}

/// A domain whose journal goes to `address`.
fn journaled_by(conn: &Connection, address: &str) -> Result<Option<String>> {
    if !table_exists(conn, "journal_policies")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT domain FROM journal_policies WHERE lower(archive) = lower(?1)",
            params![address],
            |row| row.get(0),
        )
        .optional()?)
}

/// The account's directory, if it has one.
fn account_dir(mail_root: &Path, address: &str) -> Result<Option<PathBuf>> {
    let (local, domain) = address.rsplit_once('@').context("no domain")?;
    let maildir = crate::maildir::account_maildir(mail_root, domain, local);
    let dir = maildir.parent().context("no account directory")?;
    Ok(dir.is_dir().then(|| dir.to_path_buf()))
}

fn removed_dir(mail_root: &Path, address: &str) -> Result<PathBuf> {
    let (_, domain) = address.rsplit_once('@').context("no domain")?;
    Ok(mail_root.join(REMOVED_DIR).join(domain))
}

/// `name`, or with a number when `dir` has that already.
fn free_name(dir: &Path, name: &str) -> String {
    (0..)
        .map(|n| match n {
            0 => name.to_string(),
            n => format!("{name}-{n}"),
        })
        .find(|name| !dir.join(name).exists())
        .expect("a free name")
}

/// Move the account's directory out of the way, unless that is done; where
/// it is now.
fn set_aside(
    mail_root: &Path,
    address: &str,
    kept_as: &str,
    record: &str,
) -> Result<Option<PathBuf>> {
    let parent = removed_dir(mail_root, address)?;
    let done = Some(parent.join(kept_as)).filter(|path| path.is_dir());
    let Some(from) = account_dir(mail_root, address)? else {
        return Ok(done);
    };
    std::fs::create_dir_all(&parent)?;
    let note = from.join("account.json");
    std::fs::write(&note, record)?;
    crate::db::restrict_permissions_or_warn(&note);
    let to = parent.join(free_name(&parent, kept_as));
    std::fs::rename(&from, &to)
        .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
    Ok(done.or(Some(to)))
}

/// Cancel the account's scheduled messages, keeping copies.
fn unschedule(mail_root: &Path, address: &str, keep_in: Option<&Path>) -> Result<usize> {
    let mut cancelled = 0;
    for held in crate::hold::waiting_for(mail_root, address)? {
        if let Some(keep_in) = keep_in
            && let Some(message) = crate::hold::message(mail_root, &held.id)?
        {
            let dir = keep_in.join("scheduled");
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join(format!("{}.eml", held.id)), message)?;
        }
        cancelled += usize::from(crate::hold::cancel(mail_root, &held.id)?);
    }
    Ok(cancelled)
}

/// Remove a hosted domain: its accounts as [`remove`] does, then its
/// aliases, catchall and policies. DKIM keys and delivery routes stay; they
/// have commands of their own, and mail already queued may need them.
pub fn remove_domain(db: &Path, mail_root: &Path, domain: &str) -> Result<Vec<Removed>> {
    let domain = crate::domain::canonicalize_domain(domain.trim())?;
    let in_domain = |address: &str| {
        address
            .rsplit_once('@')
            .is_some_and(|(_, of)| of.eq_ignore_ascii_case(&domain))
    };
    // Checked for all before any is removed. The domain's own journal goes
    // with it, so an archive inside the domain is no obstacle.
    for (journaled, archive) in crate::journal::list(db)? {
        if in_domain(&archive) && !journaled.eq_ignore_ascii_case(&domain) {
            bail!(
                "{archive} keeps the journal of {journaled}; stop journaling or choose another archive first"
            );
        }
    }
    let clear = || -> Result<()> {
        let mut conn = crate::sqlite_pool::connection(db)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for table in DOMAIN_TABLES {
            if table_exists(&tx, table)? {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE lower(domain) = lower(?1)"),
                    params![domain],
                )?;
            }
        }
        tx.execute(
            "DELETE FROM aliases WHERE lower(substr(address, instr(address, '@') + 1)) = lower(?1)",
            params![domain],
        )?;
        activity::write_in(&tx)?;
        tx.commit()?;
        Ok(())
    };
    clear()?;
    let mut removed = Vec::new();
    let begun = unfinished_removals(&*crate::sqlite_pool::connection(db)?)?;
    let accounts = crate::db::list_mailboxes(db)?;
    let accounts = accounts.into_iter().map(|mailbox| mailbox.address);
    for address in begun.into_iter().chain(accounts) {
        if in_domain(&address) {
            let entry = activity::entries::mailbox_delete_with_domain(&address);
            let gone = match activity::is_acting() {
                true => activity::change(db, entry, || remove(db, mail_root, &address))?,
                false => remove(db, mail_root, &address)?,
            };
            removed.push(gone);
        }
    }
    Ok(removed)
}

/// Cut off whoever may have got into `address` once its password has been
/// changed: app passwords and signed IMAP URLs stop working. Webmail
/// sessions end with the password itself. Returns how many app passwords
/// were removed.
pub fn revoke_access(db: &Path, mail_root: &Path, address: &str) -> Result<usize> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let revoked = crate::two_factor::revoke_app_passwords(db, &address)?;
    let (local, domain) = address.rsplit_once('@').context("no domain")?;
    if crate::maildir::account_maildir(mail_root, domain, local).is_dir() {
        crate::urlauth::reset_keys(mail_root, &address, None)?;
    }
    Ok(revoked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, hold, imap_state, two_factor};

    const WHO: &str = "sales@example.test";

    struct Server {
        _dir: tempfile::TempDir,
        db: PathBuf,
        root: PathBuf,
    }

    fn server() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let (db, root) = (dir.path().join("rmail.db"), dir.path().join("mail"));
        std::fs::create_dir_all(&root).unwrap();
        db::init_db(&db).unwrap();
        for address in [WHO, "ann@example.test", "bo@other.test"] {
            add(&db, &root, address);
        }
        Server {
            _dir: dir,
            db,
            root,
        }
    }

    fn add(db: &Path, root: &Path, address: &str) {
        db::add_mailbox(db, address, Some("plain:first"), None, None).unwrap();
        let (local, domain) = address.split_once('@').unwrap();
        imap_state::init_account(root, domain, local).unwrap();
    }

    fn scheduled(root: &Path, user: &str) -> hold::Held {
        let held = hold::Held {
            id: String::new(),
            user: user.into(),
            mail_from: user.into(),
            recipients: vec!["x@elsewhere.test".into()],
            release_at: 4_000_000_000,
            ..Default::default()
        };
        hold::hold(root, held, b"Subject: later\r\n\r\nhi").unwrap()
    }

    #[test]
    fn an_account_that_differs_in_case_only_is_another() {
        let Server { _dir, db, root } = server();
        const OLD: &str = "Sales@example.test";
        let conn = Connection::open(&db).unwrap();
        conn.execute("INSERT INTO mailboxes (address) VALUES (?1)", [OLD])
            .unwrap();
        imap_state::init_account(&root, "example.test", "Sales").unwrap();
        for owner in [WHO, OLD] {
            db::put_sieve_script(&db, owner, "main", "keep;").unwrap();
            scheduled(&root, owner);
        }
        let (_, password) = two_factor::create_app_password(&db, WHO, "Phone").unwrap();
        assert!(two_factor::check_app_password(&db, WHO, &password).unwrap());
        assert!(!two_factor::check_app_password(&db, OLD, &password).unwrap());

        let removed = remove(&db, &root, OLD).unwrap();
        assert_eq!((removed.address.as_str(), removed.unscheduled), (OLD, 1));
        assert!(removed.kept_at.unwrap().is_dir());
        assert!(crate::maildir::account_maildir(&root, "example.test", "sales").is_dir());
        assert_eq!(db::list_sieve_scripts(&db, WHO).unwrap().len(), 1);
        assert_eq!(hold::waiting_for(&root, WHO).unwrap().len(), 1);
        assert!(two_factor::check_app_password(&db, WHO, &password).unwrap());
    }

    #[test]
    fn finishing_a_removal_leaves_an_account_in_other_case_alone() {
        let Server { _dir, db, root } = server();
        let mut conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO mailboxes (address) VALUES ('Sales@example.test')",
            [],
        )
        .unwrap();
        begin(&mut conn, &root, WHO).unwrap();
        assert_eq!(remove(&db, &root, WHO).unwrap().address, WHO);
        assert!(db::mailbox_exists(&db, "Sales@example.test").unwrap());
    }

    #[test]
    fn a_recreated_account_inherits_nothing_and_the_old_data_is_kept() {
        let Server { _dir, db, root } = server();
        let (_, app_password) = two_factor::create_app_password(&db, WHO, "Phone").unwrap();
        two_factor::begin(&db, WHO).unwrap();
        db::put_sieve_script(&db, WHO, "fwd", "redirect \"old@elsewhere.test\";").unwrap();
        db::set_active_sieve_script(&db, WHO, Some("fwd")).unwrap();
        let conn = Connection::open(&db).unwrap();
        for (owner, grantee) in [(WHO, "ann@example.test"), ("ann@example.test", WHO)] {
            conn.execute(
                "INSERT INTO mailbox_acl (owner, mailbox_id, grantee, rights) VALUES (?1, 'm', ?2, 3)",
                params![owner, grantee],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO dav_shares (owner, collection_id, grantee, access) VALUES (?1, 1, ?2, 'read')",
                params![owner, grantee],
            )
            .unwrap();
        }
        // Webmail creates this one when the first file is shared.
        conn.execute_batch(
            "CREATE TABLE shared_files (id TEXT PRIMARY KEY, address TEXT, name TEXT, token TEXT);
             INSERT INTO shared_files VALUES ('f', 'sales@example.test', 'plan.pdf', 'open-sesame');",
        )
        .unwrap();
        imap_state::set_legal_hold(&root, "example.test", "sales", true).unwrap();
        let mail = crate::maildir::account_maildir(&root, "example.test", "sales").join("cur/1");
        std::fs::write(&mail, "evidence").unwrap();
        scheduled(&root, WHO);
        scheduled(&root, "ann@example.test");

        let removed = remove(&db, &root, "Sales@Example.test").unwrap();
        assert_eq!(removed.unscheduled, 1);
        assert_eq!(hold::count_for(&root, "ann@example.test").unwrap(), 1);

        // Held mail is kept, with what the account was set up to do.
        let kept = removed.kept_at.unwrap();
        assert_eq!(
            std::fs::read_to_string(kept.join("Maildir/cur/1")).unwrap(),
            "evidence"
        );
        let record = std::fs::read_to_string(kept.join("account.json")).unwrap();
        assert!(record.contains("old@elsewhere.test"), "{record}");
        assert!(record.contains("plan.pdf"), "{record}");
        for secret in ["open-sesame", "plain:first", &app_password] {
            assert!(!record.contains(secret), "{record}");
        }
        assert_eq!(kept.join("scheduled").read_dir().unwrap().count(), 1);

        // No table knows the address any more, whatever it is called.
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for table in tables {
            // Only that sign-ins to the old account ended.
            if table == "access_revocations" {
                continue;
            }
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                for column in 0..columns {
                    if let ValueRef::Text(text) = row.get_ref(column).unwrap() {
                        let text = String::from_utf8_lossy(text).to_ascii_lowercase();
                        assert!(!text.contains(WHO), "{table}: {text}");
                    }
                }
            }
        }

        add(&db, &root, WHO);
        assert!(!two_factor::check_app_password(&db, WHO, &app_password).unwrap());
        assert_eq!(db::get_active_sieve_script(&db, WHO).unwrap(), None);
        assert!(!mail.exists());
        // Its own state, not the removed account's through a pooled handle.
        assert!(!imap_state::legal_hold(&root, "example.test", "sales").unwrap());
        // Removing it again keeps both.
        let again = remove(&db, &root, WHO).unwrap().kept_at.unwrap();
        assert_ne!(again, kept);
        assert!(remove(&db, &root, WHO).is_err(), "gone");
    }

    #[test]
    fn an_interrupted_removal_is_finished_before_the_address_is_used_again() {
        let Server { _dir, db, root } = server();
        imap_state::set_legal_hold(&root, "example.test", "sales", true).unwrap();
        let mail = crate::maildir::account_maildir(&root, "example.test", "sales").join("cur/1");
        std::fs::write(&mail, "evidence").unwrap();
        scheduled(&root, WHO);
        // The data cannot be moved away.
        let in_the_way = root.join(REMOVED_DIR);
        std::fs::write(&in_the_way, "").unwrap();
        let error = remove(&db, &root, WHO).unwrap_err().to_string();
        assert!(error.contains("remove it again"), "{error}");
        // Nothing goes out any more, nobody can sign in, and no new account
        // gets the data.
        assert_eq!(hold::count_for(&root, WHO).unwrap(), 0);
        assert!(!db::mailbox_exists(&db, WHO).unwrap());
        assert!(removal_unfinished(&db, "Sales@example.test").unwrap());
        assert!(db::add_mailbox(&db, WHO, None, None, None).is_err());
        let password = db::StoredPassword::default();
        assert!(db::create_mailbox(&db, WHO, &password, "", None).is_err());
        assert!(finish_removals(&db, &root).unwrap()[0].1.is_err());
        assert!(mail.exists());

        std::fs::remove_file(&in_the_way).unwrap();
        let removed = remove(&db, &root, WHO).unwrap();
        let kept = removed.kept_at.unwrap();
        assert!(kept.join("Maildir/cur/1").exists());
        assert_eq!(kept.join("scheduled").read_dir().unwrap().count(), 1);
        assert!(!removal_unfinished(&db, WHO).unwrap());
        assert!(finish_removals(&db, &root).unwrap().is_empty());
        add(&db, &root, WHO);
        assert!(!imap_state::legal_hold(&root, "example.test", "sales").unwrap());
    }

    #[test]
    fn a_removal_can_stop_at_any_step() {
        let Server { _dir, db, root } = server();
        let mail = |user: &str| {
            let path = crate::maildir::account_maildir(&root, "example.test", user).join("cur/1");
            std::fs::write(&path, user).unwrap();
        };
        mail("sales");
        mail("ann");
        let mut conn = Connection::open(&db).unwrap();
        // Before the move, and between the move and forgetting about it.
        begin(&mut conn, &root, WHO).unwrap();
        begin(&mut conn, &root, "ann@example.test").unwrap();
        let (kept_as, record): (String, String) = conn
            .query_row(
                "SELECT kept_as, record FROM account_removals WHERE address = 'ann@example.test'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let moved = set_aside(&root, "ann@example.test", &kept_as, &record).unwrap();
        let finished = finish_removals(&db, &root).unwrap();
        assert_eq!(finished.len(), 2);
        for (address, removed) in finished {
            let kept = removed.unwrap().kept_at.unwrap();
            let user = address.split('@').next().unwrap();
            let mail = std::fs::read_to_string(kept.join("Maildir/cur/1")).unwrap();
            assert_eq!(mail, user);
            if user == "ann" {
                assert_eq!(Some(kept), moved);
            }
        }
    }

    fn state_db(account_dir: &Path) -> PathBuf {
        account_dir
            .join("Maildir")
            .join(imap_state::STATE_DB_FILENAME)
    }

    fn try_to_write(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
    }

    #[test]
    fn nobody_writes_to_a_removed_accounts_databases_for_a_while() {
        let Server { _dir, db, root } = server();
        let dir = root.join("example.test/sales");
        let mut conn = Connection::open(&db).unwrap();
        for moved_before in [false, true] {
            // A session that has the account open.
            imap_state::init_account(&root, "example.test", "sales").unwrap();
            let session = Connection::open(state_db(&dir)).unwrap();
            session.busy_timeout(std::time::Duration::ZERO).unwrap();
            try_to_write(&session).unwrap();
            if moved_before {
                // By a process that was killed right after that.
                begin(&mut conn, &root, WHO).unwrap();
                let begun = note(&conn, WHO).unwrap().unwrap();
                set_aside(&root, WHO, &begun.kept_as, &begun.record).unwrap();
            }
            let (locked, until) = std::sync::mpsc::channel();
            crate::replace_dir::tests::RELEASE.set(Some(until));
            remove(&db, &root, WHO).unwrap();
            assert!(try_to_write(&session).is_err(), "{moved_before}");
            // The address can be used at once.
            add(&db, &root, WHO);
            imap_state::deliver_message(&root, "example.test", "sales", b"Subject: new\r\n\r\n")
                .unwrap();
            assert!(try_to_write(&session).is_err(), "{moved_before}");
            let mut waited = false;
            settle(|| {
                drop(locked);
                waited = true;
            });
            assert!(waited);
            try_to_write(&session).unwrap();
        }
    }

    #[test]
    fn a_removal_waits_for_the_account_without_holding_up_others() {
        let Server { _dir, db, root } = server();
        let dir = root.join("example.test/sales");
        imap_state::init_account(&root, "example.test", "sales").unwrap();
        let writer = Connection::open(state_db(&dir)).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        std::thread::scope(|scope| {
            let removal = scope.spawn(|| remove(&db, &root, WHO));
            while !removal_unfinished(&db, WHO).unwrap() && !removal.is_finished() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            // Others use the accounts database meanwhile.
            let conn = Connection::open(&db).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let others = try_to_write(&conn);
            let moved = !dir.exists();
            writer.execute_batch("COMMIT").unwrap();
            removal.join().unwrap().unwrap();
            others.unwrap();
            assert!(!moved, "in the middle of a change");
            assert!(!dir.exists());
        });
    }

    #[test]
    fn finishing_a_removal_again_leaves_a_new_account_alone() {
        let Server { _dir, db, root } = server();
        let mut conn = Connection::open(&db).unwrap();
        begin(&mut conn, &root, WHO).unwrap();
        assert!(finish(&mut conn, &root, WHO, 0).unwrap().is_some());
        add(&db, &root, WHO);
        // Someone who saw the note before it was done with.
        assert!(finish(&mut conn, &root, WHO, 0).unwrap().is_none());
        let removed = finish_removal(&mut conn, &root, WHO, 0).unwrap();
        assert_eq!(removed.kept_at, None);
        assert!(crate::maildir::account_maildir(&root, "example.test", "sales").is_dir());
    }

    #[test]
    fn a_removal_is_finished_by_one_of_many() {
        let Server { _dir, db, root } = server();
        let mut conn = Connection::open(&db).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        for _ in 0..10 {
            begin(&mut conn, &root, WHO).unwrap();
            let start = std::sync::Barrier::new(4);
            let finished: usize = std::thread::scope(|scope| {
                let finishers: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            let finished = finish_removals(&db, &root).unwrap();
                            finished
                                .into_iter()
                                .map(|(_, removed)| assert!(removed.unwrap().kept_at.is_some()))
                                .count()
                        })
                    })
                    .collect();
                finishers.into_iter().map(|one| one.join().unwrap()).sum()
            });
            assert_eq!(finished, 1);
            add(&db, &root, WHO);
        }
    }

    #[test]
    fn databases_from_before_removals_were_noted_work() {
        let Server { _dir, db, root } = server();
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE IF EXISTS access_revocations; DROP TABLE IF EXISTS account_removals;",
        )
        .unwrap();
        let stamp = two_factor::access_stamp(&db, WHO).unwrap();
        assert!(stamp.is_some());
        assert!(!removal_unfinished(&db, WHO).unwrap());
        assert!(finish_removals(&db, &root).unwrap().is_empty());
        revoke_access(&db, &root, WHO).unwrap();
        assert_ne!(two_factor::access_stamp(&db, WHO).unwrap(), stamp);
        remove(&db, &root, WHO).unwrap();
    }

    /// Tables of the accounts database that removing an account leaves.
    const STAYS: &[(&str, &str)] = &[
        (
            "aliases",
            "routing, which the administrator changes; a domain's go with it",
        ),
        (
            "dkim_keys",
            "per domain; queued mail may still need signing",
        ),
        ("transport_routes", "per domain, with commands of its own"),
        ("relay_auth_failures", "per delivery route, and go with it"),
        ("dmarc_events", "per sending domain, sent on in reports"),
        ("dmarc_received_reports", "reports about a domain"),
        ("tlsrpt_counts", "per receiving domain"),
        (
            "feedback_reports",
            "the administrator's record of complaints",
        ),
        ("feedback_unrecorded", "counts for that record"),
        ("greylist", "hashed sender and recipient pairs that expire"),
        ("outbound_queue", "mail already accepted for sending"),
        (
            "access_revocations",
            "a count that open connections compare, so that none goes on in a new account of that name",
        ),
        (
            "account_removals",
            "what is left to do of a removal, deleted when it is done",
        ),
        (
            "dismissed_checks",
            "the administrator's choices and what they were about; a domain's too",
        ),
        ("backup_state", "when the server's data was last copied"),
        (
            "activity",
            "what administrators did, for as long as the settings say",
        ),
        ("alerts", "what is wrong with the server"),
        ("alert_looks", "when that was looked at last"),
        (
            "alert_messages",
            "the last fifty to the administrator, at addresses of the settings",
        ),
        ("settings", "the server's"),
        ("setup_guide", "the server's"),
        ("settings_changes", "the server's"),
        ("settings_meta", "the server's"),
        ("service_state", "the server's"),
        ("acme_accounts", "the server's certificates"),
        ("acme_challenges", "the server's certificates"),
        ("acme_state", "the server's certificates"),
    ];

    /// Sources whose tables are not in the accounts database.
    const OTHER_DATABASES: &[(&str, &str)] = &[
        // In the account's directory, which moves as a whole.
        ("common/src/imap_state.rs", "account"),
        ("common/src/jmap/store.rs", "account"),
        ("common/src/dav/store.rs", "account"),
        ("common/src/dav/subscription.rs", "account"),
        ("common/src/dav/order.rs", "account"),
        ("common/src/urlauth.rs", "account"),
        ("common/src/compose_store.rs", "account"),
        ("common/src/classifier_store.rs", "account"),
        ("common/src/search_index.rs", "account"),
        ("webmail/src/api/crypto.rs", "account"),
        ("webmail/src/api/draft_choices.rs", "account"),
        ("webmail/src/webdav.rs", "account"),
        ("webmail/src/eas/state.rs", "account"),
        // Message tracking has a retention time of its own.
        ("common/src/tracking.rs", "tracking"),
        ("common/src/tracking/retention.rs", "tracking"),
        ("common/src/message_trace.rs", "tracking"),
    ];

    /// The tables that code outside tests creates, with the file.
    fn tables_in_sources() -> Vec<(String, String)> {
        fn visit(dir: &Path, crates: &Path, found: &mut Vec<(String, String)>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, crates, found);
                } else if path.extension().is_some_and(|extension| extension == "rs")
                    && !path.ends_with("tests.rs")
                {
                    let source = std::fs::read_to_string(&path).unwrap();
                    let source = source.split("#[cfg(test)]\nmod ").next().unwrap();
                    let file = path.strip_prefix(crates).unwrap().to_string_lossy();
                    for rest in source.split("TABLE IF NOT EXISTS ").skip(1) {
                        let name = rest
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .next()
                            .unwrap();
                        found.push((file.to_string(), name.to_string()));
                    }
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut found = Vec::new();
        for entry in std::fs::read_dir(crates).unwrap().flatten() {
            let sources = entry.path().join("src");
            if sources.is_dir() {
                visit(&sources, crates, &mut found);
            }
        }
        found
    }

    #[test]
    fn every_table_is_removed_with_its_account_or_listed_as_staying() {
        let known = |table: &str| {
            OWNED.iter().any(|owned| owned.table == table)
                || DOMAIN_TABLES.contains(&table)
                || STAYS.iter().any(|(stays, _)| *stays == table)
        };
        let created = tables_in_sources();
        assert!(created.iter().any(|(_, table)| table == "shared_files"));
        for (file, table) in &created {
            assert!(
                known(table) || OTHER_DATABASES.iter().any(|(other, _)| other == file),
                "{file} creates {table}: add it to OWNED (or DOMAIN_TABLES) if it names accounts, or to STAYS with the reason"
            );
        }
        // Nor may init_db make one some other way, or a column be renamed.
        let Server { _dir, db, .. } = server();
        two_factor::required_domains(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        let tables: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for table in tables {
            assert!(known(&table), "{table}");
            for owned in OWNED.iter().filter(|owned| owned.table == table) {
                for column in owned.columns {
                    conn.prepare(&format!("SELECT {column} FROM {table}"))
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn a_journal_archive_is_not_removed_by_mistake() {
        let Server { _dir, db, root } = server();
        crate::journal::set(&db, "other.test", Some(WHO)).unwrap();
        let error = remove(&db, &root, WHO).unwrap_err().to_string();
        assert!(error.contains("other.test"), "{error}");
        assert!(remove_domain(&db, &root, "example.test").is_err());
        assert!(db::get_mailbox(&db, WHO).unwrap().is_some());
        assert!(crate::maildir::account_maildir(&root, "example.test", "sales").is_dir());
    }

    #[test]
    fn removing_a_domain_takes_its_accounts_and_policies() {
        let Server { _dir, db, root } = server();
        db::add_alias(&db, "info@example.test", &[WHO]).unwrap();
        db::add_alias(&db, "info@other.test", &["bo@other.test"]).unwrap();
        db::set_catchall(&db, "example.test", WHO).unwrap();
        two_factor::set_required(&db, "example.test", true).unwrap();
        crate::journal::set(&db, "example.test", Some(WHO)).unwrap();
        let removed = remove_domain(&db, &root, "Example.TEST").unwrap();
        assert_eq!(removed.len(), 2);
        assert!(removed.iter().all(|account| account.kept_at.is_some()));
        let left: Vec<_> = db::list_mailboxes(&db)
            .unwrap()
            .into_iter()
            .map(|mailbox| mailbox.address)
            .collect();
        assert_eq!(left, ["bo@other.test"]);
        assert_eq!(db::list_aliases(&db).unwrap().len(), 1);
        assert!(db::list_catchalls(&db).unwrap().is_empty());
        assert!(two_factor::required_domains(&db).unwrap().is_empty());
        assert!(crate::journal::list(&db).unwrap().is_empty());
    }

    #[test]
    fn revoking_access_ends_app_passwords_and_signed_urls() {
        let Server { _dir, db, root } = server();
        let (_, password) = two_factor::create_app_password(&db, WHO, "Phone").unwrap();
        let (_, other) = two_factor::create_app_password(&db, "ann@example.test", "x").unwrap();
        let conn = imap_state::open_account(&root, "example.test", "sales").unwrap();
        conn.execute(
            "INSERT INTO urlauth_keys (mailbox_id, access_key) VALUES ('m', x'00')",
            [],
        )
        .unwrap();
        let before = two_factor::access_stamp(&db, WHO).unwrap();
        assert_eq!(revoke_access(&db, &root, WHO).unwrap(), 1);
        assert_ne!(two_factor::access_stamp(&db, WHO).unwrap(), before);
        assert!(!two_factor::check_app_password(&db, WHO, &password).unwrap());
        assert!(two_factor::check_app_password(&db, "ann@example.test", &other).unwrap());
        let keys: i64 = conn
            .query_row("SELECT COUNT(*) FROM urlauth_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(keys, 0);
        remove(&db, &root, WHO).unwrap();
        assert_eq!(two_factor::access_stamp(&db, WHO).unwrap(), None);
    }
}
