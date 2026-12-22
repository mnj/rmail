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

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, types::ValueRef};
use serde_json::{Map, Value, json};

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

/// Every table of the accounts database keyed by account. Some are created
/// on first use, so a table may be missing. A test finds tables that are
/// neither here nor in its list of tables that stay.
const OWNED: &[Owned] = &[
    owned("messages", &["address"], None),
    owned("uid_sequences", &["address"], None),
    owned("sieve_scripts", &["account"], Some(&[])),
    owned("sieve_vacation", &["account"], None),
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
    for owned in OWNED {
        if !table_exists(conn, owned.table)? {
            continue;
        }
        let filter = owned
            .columns
            .iter()
            .map(|column| format!("lower({column}) = lower(?1)"))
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
    // Rooms it approved bookings for accept them on their own again.
    crate::resources::ensure_schema(conn)?;
    conn.execute(
        "UPDATE resources SET approver = NULL WHERE lower(approver) = lower(?1)",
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
    let columns: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(str::to_string)
        .collect();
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

/// Remove the account `address` (see the module documentation).
pub fn remove(db: &Path, mail_root: &Path, address: &str) -> Result<Removed> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let mut conn = crate::sqlite_pool::connection(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // As it was created: its directory is named after that.
    let address: String = tx
        .query_row(
            "SELECT address FROM mailboxes WHERE lower(address) = lower(?1)",
            params![address],
            |row| row.get(0),
        )
        .optional()?
        .with_context(|| format!("there is no mailbox {address}"))?;
    if let Some(domain) = journaled_by(&tx, &address)? {
        bail!(
            "{address} keeps the journal of {domain}; stop journaling or choose another archive first"
        );
    }
    let record = delete_rows(&tx, &address)?;
    let moved = set_aside(mail_root, &address, &record)?;
    if let Err(error) = tx.commit() {
        if let Some((from, to)) = &moved {
            std::fs::rename(to, from).with_context(|| format!("moving {} back", to.display()))?;
        }
        return Err(error.into());
    }
    let kept_at = moved.map(|(_, to)| to);
    let unscheduled = unschedule(mail_root, &address, kept_at.as_deref())?;
    Ok(Removed {
        address,
        kept_at,
        unscheduled,
    })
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

/// Move the account's directory out of the way, as `(from, to)`.
fn set_aside(
    mail_root: &Path,
    address: &str,
    record: &Value,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let (local, domain) = address.rsplit_once('@').context("no domain")?;
    let maildir = crate::maildir::account_maildir(mail_root, domain, local);
    let from = maildir.parent().context("no account directory")?;
    if !from.is_dir() {
        return Ok(None);
    }
    let parent = mail_root.join(REMOVED_DIR).join(domain);
    std::fs::create_dir_all(&parent)?;
    let name = from
        .file_name()
        .context("no account directory")?
        .to_string_lossy()
        .into_owned();
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let to = (0..)
        .map(|n| match n {
            0 => parent.join(format!("{name}-{stamp}")),
            n => parent.join(format!("{name}-{stamp}-{n}")),
        })
        .find(|path| !path.exists())
        .expect("a free name");
    // Written before the move: an error then leaves everything in place.
    let note = from.join("account.json");
    let removed = json!({ "address": address, "removed_at": stamp.to_string(), "rows": record });
    std::fs::write(&note, serde_json::to_vec_pretty(&removed)?)?;
    crate::db::restrict_permissions_or_warn(&note);
    std::fs::rename(from, &to)
        .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
    Ok(Some((from.to_path_buf(), to)))
}

/// Cancel the account's scheduled messages, keeping copies.
fn unschedule(mail_root: &Path, address: &str, kept_at: Option<&Path>) -> Result<usize> {
    let mut cancelled = 0;
    for held in crate::hold::waiting_for(mail_root, address)? {
        if let Some(kept_at) = kept_at
            && let Some(message) = crate::hold::message(mail_root, &held.id)?
        {
            let dir = kept_at.join("scheduled");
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
        tx.commit()?;
        Ok(())
    };
    clear()?;
    let mut removed = Vec::new();
    for mailbox in crate::db::list_mailboxes(db)? {
        if in_domain(&mailbox.address) {
            removed.push(remove(db, mail_root, &mailbox.address)?);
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
            submission_id: None,
            last_error: None,
            scheduled_for: None,
            refused_since: None,
            partly_sent: false,
        };
        hold::hold(root, held, b"Subject: later\r\n\r\nhi").unwrap()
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
        ("settings", "the server's"),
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
        ("common/src/urlauth.rs", "account"),
        ("common/src/compose_store.rs", "account"),
        ("common/src/classifier_store.rs", "account"),
        ("common/src/search_index.rs", "account"),
        ("webmail/src/api/crypto.rs", "account"),
        ("webmail/src/webdav.rs", "account"),
        ("webmail/src/eas/state.rs", "account"),
        // Message tracking has a retention time of its own.
        ("common/src/tracking.rs", "tracking"),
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
