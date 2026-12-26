use crate::sqlite_pool::SqliteConnection;
use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use std::path::Path;

struct Connection;

impl Connection {
    fn open(path: impl AsRef<Path>) -> Result<SqliteConnection> {
        crate::sqlite_pool::connection(path.as_ref())
    }
}
// Mailbox representation used by DB APIs
#[derive(Debug, Clone)]
pub struct Mailbox {
    pub address: String,
    pub password_hash: Option<String>,
    pub maildir: Option<String>,
    /// The SCRAM verifier; `None` while two-factor sign-in is on, since it
    /// comes from the main password, which mail apps may then not use.
    pub scram: Option<String>,
    /// Maximum stored message bytes for this account. `None` means unlimited.
    pub quota_bytes: Option<u64>,
    /// The TOTP secret while two-factor sign-in is on (`two_factor`).
    pub two_factor: Option<String>,
    /// How often access to the address was taken away (`two_factor`).
    pub(crate) revocations: i64,
}

impl Mailbox {
    /// What a web session is bound to: the password and the 2FA state, so
    /// changing either signs out other sessions.
    pub fn session_credential(&self) -> Option<String> {
        let hash = self.password_hash.as_ref()?;
        Some(match &self.two_factor {
            Some(secret) => format!("{hash}\0{secret}"),
            None => hash.clone(),
        })
    }

    /// A digest of what a signed-in connection depends on. It changes when
    /// the password or two-factor sign-in changes, an app password is
    /// removed, or the account is removed and made again; not when an app
    /// password is added.
    pub fn access_stamp(&self) -> String {
        crate::two_factor::digest(&format!(
            "{}|{}",
            self.revocations,
            self.session_credential().unwrap_or_default()
        ))
    }
}

/// The account's TOTP secret while 2FA is on. A database from before the
/// table existed has none; any other error fails the lookup, so a database
/// problem never reads as "2FA off".
fn two_factor_secret(conn: &rusqlite::Connection, address: &str) -> Result<Option<String>> {
    match crate::two_factor::enabled_secret(conn, address) {
        Ok(secret) => Ok(secret),
        Err(error) if error.to_string().contains("no such table") => Ok(None),
        Err(error) => Err(error),
    }
}

use serde_json;
use std::time::{SystemTime, UNIX_EPOCH};

// How our addresses are looked up.
//
// Whether case matters in a local part is for the server that has the address
// to say (RFC 5321 section 2.4). Here it does not: people and address books
// write names with capitals. That holds for ASCII letters, as in SQLite; any
// other letter has to be written as it is stored. Rows are made in lower case,
// but some may have capitals, and may even differ in nothing else. So the
// address as written comes first, then its lower-case form, then the one row
// that differs in case only. When several do, none is meant.
//
// What is found is the row's own spelling. That is the account's name from
// there on: its directory and everything filed under it are called so.

const MAILBOXES: &str = "mailboxes";
const ALIASES: &str = "aliases";

fn has_row(conn: &rusqlite::Connection, table: &str, address: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached(&format!("SELECT 1 FROM {table} WHERE address = ?1"))?
        .exists([address])?)
}

/// The addresses in `table` that have capitals. There are normally none, but
/// telling takes a scan of its index.
fn with_capitals(conn: &rusqlite::Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT address FROM {table} WHERE address <> lower(address)"
    ))?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// How `address`, in canonical form, is spelled in `table`. `capitals` keeps
/// [`with_capitals`] for the next address.
fn spelling_in(
    conn: &rusqlite::Connection,
    table: &str,
    address: &str,
    capitals: &mut Option<Vec<String>>,
) -> Result<Option<String>> {
    // A mailbox and an alias may differ in case only as well. The one written
    // out is meant.
    let other = if table == ALIASES { MAILBOXES } else { ALIASES };
    let lower = address.to_ascii_lowercase();
    if has_row(conn, table, address)? {
        return Ok(Some(address.to_string()));
    }
    if lower != address {
        if has_row(conn, other, address)? {
            return Ok(None);
        }
        if has_row(conn, table, &lower)? {
            return Ok(Some(lower));
        }
    }
    if has_row(conn, other, &lower)? {
        return Ok(None);
    }
    if capitals.is_none() {
        *capitals = Some(with_capitals(conn, table)?);
    }
    let mut alike = capitals
        .iter()
        .flatten()
        .filter(|stored| stored.eq_ignore_ascii_case(address));
    Ok(match (alike.next(), alike.next()) {
        (Some(one), None) => Some(one.clone()),
        _ => None,
    })
}

/// How the mailbox `address` names is stored; `address` is in canonical form.
pub(crate) fn mailbox_spelling(
    conn: &rusqlite::Connection,
    address: &str,
) -> Result<Option<String>> {
    spelling_in(conn, MAILBOXES, address, &mut None)
}

/// The address of the mailbox `address` names, as it is stored. Whatever is
/// done for the account is done under this one.
pub fn mailbox_address<P: AsRef<Path>>(path: P, address: &str) -> Result<Option<String>> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    mailbox_spelling(&*Connection::open(path)?, &address)
}

/// `addresses` with those that name a mailbox here as they are stored. The
/// others stay as they are: their case may matter where they go.
pub fn as_stored<P: AsRef<Path>>(path: P, addresses: Vec<String>) -> Result<Vec<String>> {
    let conn = Connection::open(path)?;
    let mut capitals = None;
    addresses
        .into_iter()
        .map(|given| {
            let Ok(address) = crate::domain::canonicalize_mailbox_address(&given) else {
                return Ok(given);
            };
            Ok(spelling_in(&conn, MAILBOXES, &address, &mut capitals)?.unwrap_or(given))
        })
        .collect()
}

/// What rows about `account` are filed under: the address of its mailbox, or
/// in lower case what has none.
pub(crate) fn account_key(conn: &rusqlite::Connection, account: &str) -> Result<String> {
    let lower = account.to_ascii_lowercase();
    let Ok(address) = crate::domain::canonicalize_mailbox_address(account) else {
        return Ok(lower);
    };
    match mailbox_spelling(conn, &address) {
        Ok(stored) => Ok(stored.unwrap_or_else(|| address.to_ascii_lowercase())),
        Err(error) if error.to_string().contains("no such table") => Ok(lower),
        Err(error) => Err(error),
    }
}

/// [`account_key`] of the accounts database at `path`.
pub(crate) fn account_key_at(path: &Path, account: &str) -> Result<String> {
    account_key(&*Connection::open(path)?, account)
}

/// Whether `target`, which an alias delivers to, is the account `user`.
fn is_account(conn: &rusqlite::Connection, target: &str, user: &str) -> Result<bool> {
    if target == user || !target.eq_ignore_ascii_case(user) {
        return Ok(target == user);
    }
    Ok(mailbox_spelling(conn, target)?.is_some_and(|stored| stored == user))
}

/// The row of `table` that a change to `address` is for: the one there is, or
/// a new one in lower case, so that no two differ in case only.
fn row_to_change(conn: &rusqlite::Connection, table: &str, address: &str) -> Result<String> {
    if has_row(conn, table, address)? {
        return Ok(address.to_string());
    }
    let lower = address.to_ascii_lowercase();
    if has_row(conn, table, &lower)? {
        return Ok(lower);
    }
    let mut alike = with_capitals(conn, table)?;
    alike.retain(|stored| stored.eq_ignore_ascii_case(address));
    match alike.len() {
        0 => Ok(lower),
        1 => Ok(alike.remove(0)),
        _ => anyhow::bail!(
            "{} differ in upper and lower case only; name the one that is meant",
            alike.join(" and ")
        ),
    }
}

/// Make a database readable by its owner only: they hold password hashes,
/// DKIM private keys, relay passwords, message text and connection
/// metadata. Pooled connections and the tracking database apply it when
/// they open a file; settings::open does too. SQLite gives the `-wal` and `-shm`
/// files it creates the database's mode, and existing ones are fixed here.
pub fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use anyhow::Context;
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            let file = std::path::PathBuf::from(file);
            let mode = match std::fs::metadata(&file) {
                Ok(metadata) => metadata.permissions().mode(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", file.display()));
                }
            };
            if mode & 0o077 != 0 {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode & 0o7700))
                    .with_context(|| format!("restricting permissions of {}", file.display()))?;
            }
        }
    }
    Ok(())
}

/// [`restrict_permissions`], logging instead of failing: a database the
/// process may use but does not own (an operator's tool, say) stays usable.
pub fn restrict_permissions_or_warn(path: &Path) {
    if let Err(error) = restrict_permissions(path) {
        crate::structured_log!("warn", "sqlite", "permissions_not_restricted", {
            "path": path.display().to_string(),
            "error": format!("{error:#}"),
        });
    }
}

/// Initialize SQLite DB schema if not present
pub fn init_db<P: AsRef<Path>>(path: P) -> Result<()> {
    let path = path.as_ref();
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS mailboxes (
            address TEXT PRIMARY KEY,
            password_hash TEXT,
            maildir TEXT,
            created_at INTEGER,
            uidvalidity INTEGER,
            scram TEXT,
            quota_bytes INTEGER
        );
        CREATE TABLE IF NOT EXISTS catchalls (
            domain TEXT PRIMARY KEY,
            target TEXT
        );
        CREATE TABLE IF NOT EXISTS aliases (
            address TEXT PRIMARY KEY,
            targets TEXT NOT NULL,
            created_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS uid_sequences (
            address TEXT PRIMARY KEY,
            last_uid INTEGER
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            address TEXT NOT NULL,
            domain TEXT NOT NULL,
            localpart TEXT NOT NULL,
            filename TEXT NOT NULL,
            uid INTEGER NOT NULL,
            flags TEXT,
            created_at INTEGER,
            size INTEGER,
            dkim TEXT,
            spf TEXT,
            dmarc TEXT,
            FOREIGN KEY(address) REFERENCES mailboxes(address)
        );
        CREATE UNIQUE INDEX IF NOT EXISTS messages_address_uid ON messages(address, uid);

        -- outbound_queue stores messages that need to be delivered to remote MX hosts. The
        -- queue is authoritative in SQLite so multiple worker processes can coordinate work
        -- by claiming rows in a transaction. Data is stored as a BLOB; in production this
        -- may be replaced with a file reference for very large messages.
        CREATE TABLE IF NOT EXISTS outbound_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            envelope_from TEXT,
            data BLOB NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0,
            priority INTEGER DEFAULT 0,
            max_attempts INTEGER DEFAULT 5,
            last_error TEXT,
            next_try INTEGER DEFAULT 0,
            created_at INTEGER
        );

        -- dmarc_events stores individual DMARC evaluation events which are later aggregated
        -- into periodic DMARC aggregate reports (rua). Events are marked reported after being
        -- included in an aggregate report.
        CREATE TABLE IF NOT EXISTS dmarc_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            header_from TEXT,
            envelope_from TEXT,
            source_ip TEXT,
            dkim_result TEXT,
            spf_result TEXT,
            dmarc_result TEXT,
            headers TEXT,
            created_at INTEGER,
            reported INTEGER DEFAULT 0
        );

        -- Sieve scripts per account (full lowercase address); at most one is active.
        CREATE TABLE IF NOT EXISTS sieve_scripts (
            account TEXT NOT NULL,
            name TEXT NOT NULL,
            content TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (account, name)
        ) WITHOUT ROWID;

        -- Last vacation reply per (account, sender, reply key), to send one per period.
        CREATE TABLE IF NOT EXISTS sieve_vacation (
            account TEXT NOT NULL,
            sender TEXT NOT NULL,
            reply_key TEXT NOT NULL,
            sent_at INTEGER NOT NULL,
            PRIMARY KEY (account, sender, reply_key)
        ) WITHOUT ROWID;

        -- The JMAP VacationResponse (RFC 8621 section 8) per account; delivery
        -- answers with it next to the account's own Sieve script.
        CREATE TABLE IF NOT EXISTS vacation_responses (
            account TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL,
            from_date INTEGER,
            to_date INTEGER,
            subject TEXT,
            text_body TEXT,
            html_body TEXT
        );

        -- tlsrpt_counts aggregates outbound TLS outcomes per UTC day (see tlsrpt.rs).
        CREATE TABLE IF NOT EXISTS tlsrpt_counts (
            day TEXT NOT NULL,
            domain TEXT NOT NULL,
            policy_type TEXT NOT NULL,
            mx_host TEXT NOT NULL,
            result TEXT NOT NULL,
            count INTEGER NOT NULL,
            info TEXT NOT NULL DEFAULT '',
            policy TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (day, domain, policy_type, mx_host, result)
        ) WITHOUT ROWID;

        -- DKIM keys (see dkim.rs): every key for a domain signs its mail; the
        -- one with arc = 1 seals forwarded mail.
        CREATE TABLE IF NOT EXISTS dkim_keys (
            domain TEXT NOT NULL,
            selector TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            private_key TEXT NOT NULL,
            arc INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (domain, selector)
        ) WITHOUT ROWID;

        -- Delivery routes (see transport.rs); domain '*' is the default route.
        CREATE TABLE IF NOT EXISTS transport_routes (
            domain TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            host TEXT,
            port INTEGER,
            implicit_tls INTEGER NOT NULL DEFAULT 0,
            username TEXT,
            password TEXT,
            reply TEXT,
            updated_at INTEGER NOT NULL
        ) WITHOUT ROWID;

        -- Mailbox sharing (see acl.rs): rights is a bit set of RFC 4314 rights.
        CREATE TABLE IF NOT EXISTS mailbox_acl (
            owner TEXT NOT NULL,
            mailbox_id TEXT NOT NULL,
            grantee TEXT NOT NULL,
            rights INTEGER NOT NULL,
            PRIMARY KEY (owner, mailbox_id, grantee)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS mailbox_acl_grantee ON mailbox_acl (grantee);

        -- feedback_reports holds abuse feedback (ARF) reports received from
        -- mailbox providers' feedback loops, tied to the local sender (see
        -- feedback.rs). A report sent twice is stored once.
        CREATE TABLE IF NOT EXISTS feedback_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at INTEGER NOT NULL,
            recipient TEXT NOT NULL,
            reporter TEXT,
            feedback_type TEXT NOT NULL,
            user_agent TEXT,
            incidents INTEGER NOT NULL DEFAULT 1,
            source_ip TEXT,
            arrival_date TEXT,
            original_mail_from TEXT,
            original_rcpt_to TEXT,
            reported_domain TEXT,
            auth_failure TEXT,
            original_from TEXT,
            original_subject TEXT,
            original_message_id TEXT,
            account TEXT,
            domain TEXT,
            attributed_by TEXT,
            authenticated INTEGER NOT NULL DEFAULT 0,
            report_message_id TEXT
        );
        CREATE INDEX IF NOT EXISTS feedback_reports_received ON feedback_reports (received_at);
        CREATE INDEX IF NOT EXISTS feedback_reports_account ON feedback_reports (account, received_at);
        CREATE UNIQUE INDEX IF NOT EXISTS feedback_reports_message
            ON feedback_reports (report_message_id) WHERE report_message_id IS NOT NULL;

        -- Totals of the DMARC aggregate reports other mail systems sent about
        -- hosted domains (see dmarc_reports.rs). A report sent twice is stored once.
        CREATE TABLE IF NOT EXISTS dmarc_received_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at INTEGER NOT NULL,
            reporter TEXT NOT NULL,
            report_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            begin_at INTEGER NOT NULL,
            end_at INTEGER NOT NULL,
            policy TEXT,
            messages INTEGER NOT NULL,
            passed INTEGER NOT NULL,
            failing TEXT NOT NULL DEFAULT '[]',
            authenticated INTEGER NOT NULL DEFAULT 0,
            UNIQUE (reporter, report_id, domain, authenticated)
        );
        CREATE INDEX IF NOT EXISTS dmarc_received_reports_domain
            ON dmarc_received_reports (domain, end_at);

        -- Abuse reports (ARF) that arrived while no feedback-loop address was
        -- configured, counted per recipient so the console can suggest one.
        CREATE TABLE IF NOT EXISTS feedback_unrecorded (
            recipient TEXT PRIMARY KEY,
            reports INTEGER NOT NULL,
            last_received_at INTEGER NOT NULL
        );

        -- Calendar and address book sharing (see dav/share.rs).
        CREATE TABLE IF NOT EXISTS dav_shares (
            owner TEXT NOT NULL,
            collection_id INTEGER NOT NULL,
            grantee TEXT NOT NULL,
            access TEXT NOT NULL,
            displayname TEXT,
            color TEXT,
            sort_order TEXT,
            PRIMARY KEY (owner, collection_id, grantee)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS dav_shares_grantee ON dav_shares (grantee);

        -- greylist is a periodic snapshot of the in-memory greylist (see greylist.rs).
        CREATE TABLE IF NOT EXISTS greylist (
            key TEXT PRIMARY KEY,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL
        ) WITHOUT ROWID;
        "#,
    )?;
    ensure_outbound_columns(path)?;
    add_column_if_missing(path, "mailboxes", "quota_bytes", "INTEGER")?;
    add_column_if_missing(
        path,
        "vacation_responses",
        "contacts_only",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_tlsrpt_policy_column(path)?;
    conn.execute_batch(crate::two_factor::SCHEMA)?;
    crate::sieve_duplicates::ensure_schema(&conn)?;
    crate::part_delivered::ensure_schema(&conn)?;
    crate::journal::ensure_schema(&conn)?;
    Ok(())
}

/// Replace the persisted greylist with `records` in one transaction.
pub fn save_greylist<P: AsRef<Path>>(
    path: P,
    records: &[crate::greylist::GreylistRecord],
) -> Result<()> {
    let mut conn = Connection::open(path)?;
    // Wait out a concurrent save (e.g. the shutdown flush overlapping a
    // periodic one) instead of failing with SQLITE_BUSY.
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM greylist", [])?;
    {
        let mut stmt =
            tx.prepare("INSERT INTO greylist (key, first_seen, last_seen) VALUES (?1, ?2, ?3)")?;
        for record in records {
            stmt.execute(params![
                record.key,
                record.first_seen as i64,
                record.last_seen as i64
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn load_greylist<P: AsRef<Path>>(path: P) -> Result<Vec<crate::greylist::GreylistRecord>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT key, first_seen, last_seen FROM greylist")?;
    let rows = stmt.query_map([], |row| {
        Ok(crate::greylist::GreylistRecord {
            key: row.get(0)?,
            first_seen: row.get::<_, i64>(1)? as u64,
            last_seen: row.get::<_, i64>(2)? as u64,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// A password as it is stored. Both parts are replaced together, so a mail
/// app can never sign in with the previous password's SCRAM verifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredPassword {
    pub password_hash: Option<String>,
    pub scram: Option<String>,
}

/// Create a mailbox, unless the address already has one, in whatever case:
/// then nothing is changed and the result is `false`. One transaction, so two
/// admins creating the same address cannot both succeed. Refused while the
/// removal of an earlier mailbox of that address is not finished.
pub fn create_mailbox<P: AsRef<Path>>(
    path: P,
    address: &str,
    password: &StoredPassword,
    maildir: &str,
    quota_bytes: Option<u64>,
) -> Result<bool> {
    let address = crate::domain::canonicalize_mailbox_address(address)?.to_ascii_lowercase();
    let quota_bytes = quota_bytes.map(i64::try_from).transpose()?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    crate::accounts::refuse_unfinished(&tx, &address)?;
    if with_capitals(&tx, MAILBOXES)?
        .iter()
        .any(|stored| stored.eq_ignore_ascii_case(&address))
    {
        return Ok(false);
    }
    let created = tx.execute(
        "INSERT INTO mailboxes (address, password_hash, maildir, created_at, scram, quota_bytes)
         VALUES (?1, ?2, ?3, strftime('%s','now'), ?4, ?5)
         ON CONFLICT(address) DO NOTHING",
        params![
            address,
            password.password_hash,
            maildir,
            password.scram,
            quota_bytes
        ],
    )?;
    crate::activity::note_object(&address);
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(created == 1)
}

/// What to change about an existing mailbox; `None` leaves that part alone.
#[derive(Debug, Clone, Default)]
pub struct MailboxChange {
    pub password: Option<StoredPassword>,
    /// `Some(None)` removes the quota.
    pub quota_bytes: Option<Option<u64>>,
}

/// Change an existing mailbox. `false` when there is none, which is never
/// created here.
pub fn update_mailbox<P: AsRef<Path>>(
    path: P,
    address: &str,
    change: &MailboxChange,
) -> Result<bool> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let password = change.password.clone().unwrap_or_default();
    let quota_bytes = change
        .quota_bytes
        .flatten()
        .map(i64::try_from)
        .transpose()?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let Some(address) = mailbox_spelling(&tx, &address)? else {
        return Ok(false);
    };
    if change.quota_bytes.is_some() && crate::activity::is_pending() {
        note_quota(&tx, &address, quota_bytes)?;
    }
    let updated = tx.execute(
        "UPDATE mailboxes SET
             password_hash = CASE WHEN ?2 THEN ?3 ELSE password_hash END,
             scram = CASE WHEN ?2 THEN ?4 ELSE scram END,
             quota_bytes = CASE WHEN ?5 THEN ?6 ELSE quota_bytes END
         WHERE address = ?1",
        params![
            address,
            change.password.is_some(),
            password.password_hash,
            password.scram,
            change.quota_bytes.is_some(),
            quota_bytes
        ],
    )?;
    crate::activity::note_object(&address);
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(updated == 1)
}

/// Record what the quota was, if it is another one now.
fn note_quota(conn: &rusqlite::Connection, address: &str, now: Option<i64>) -> Result<()> {
    let before: Option<i64> = conn.query_row(
        "SELECT quota_bytes FROM mailboxes WHERE address = ?1",
        params![address],
        |row| row.get(0),
    )?;
    let shown = |quota: Option<i64>| {
        Some(quota.map_or("no limit".to_string(), |bytes| {
            format!("{} MiB", bytes / 1024 / 1024)
        }))
    };
    if before != now {
        crate::activity::note("Quota", shown(before), shown(now));
    }
    Ok(())
}

/// Add or replace mailbox. This replaces the password of an address that
/// exists already: anything acting for a person uses [`create_mailbox`] or
/// [`update_mailbox`].
pub fn add_mailbox<P: AsRef<Path>>(
    path: P,
    address: &str,
    password_hash: Option<&str>,
    maildir: Option<&str>,
    scram: Option<&str>,
) -> Result<()> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let address = row_to_change(&tx, MAILBOXES, &address)?;
    crate::accounts::refuse_unfinished(&tx, &address)?;
    tx.execute(
        "INSERT INTO mailboxes (address, password_hash, maildir, created_at, scram)
         VALUES (?1, ?2, ?3, strftime('%s','now'), ?4)
         ON CONFLICT(address) DO UPDATE SET
             password_hash = excluded.password_hash,
             maildir = excluded.maildir,
             scram = excluded.scram",
        params![address, password_hash, maildir, scram],
    )?;
    tx.commit()?;
    Ok(())
}

/// Remove a mailbox and all the accounts database has for it. Use
/// [`crate::accounts::remove`] to remove an account: it also puts away what
/// is stored for it.
pub fn remove_mailbox<P: AsRef<Path>>(path: P, address: &str) -> Result<()> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let address = mailbox_spelling(&tx, &address)?.unwrap_or(address);
    crate::accounts::delete_rows(&tx, &address)?;
    tx.commit()?;
    Ok(())
}

/// The mailbox `address` names, in whatever case. Its own `address` is the
/// one to go on with.
pub fn get_mailbox<P: AsRef<Path>>(path: P, address: &str) -> Result<Option<Mailbox>> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let conn = Connection::open(path)?;
    match mailbox_spelling(&conn, &address)? {
        Some(stored) => mailbox_at(&conn, &stored),
        None => Ok(None),
    }
}

/// The mailbox stored as `address`.
fn mailbox_at(conn: &rusqlite::Connection, address: &str) -> Result<Option<Mailbox>> {
    let mut stmt = conn.prepare(
        "SELECT address, password_hash, maildir, scram, quota_bytes FROM mailboxes WHERE address = ?1",
    )?;
    let mut rows = stmt.query(params![address])?;
    if let Some(row) = rows.next()? {
        let address: String = row.get(0)?;
        let password_hash: Option<String> = row.get(1)?;
        let maildir: Option<String> = row.get(2)?;
        let scram: Option<String> = row.get(3)?;
        let quota_bytes = row
            .get::<_, Option<i64>>(4)?
            .map(u64::try_from)
            .transpose()?;
        let two_factor = two_factor_secret(conn, &address)?;
        let revocations = crate::two_factor::revocations(conn, &address)?;
        Ok(Some(Mailbox {
            scram: scram.filter(|_| two_factor.is_none()),
            address,
            password_hash,
            maildir,
            quota_bytes,
            two_factor,
            revocations,
        }))
    } else {
        Ok(None)
    }
}

/// Find unique mailbox by localpart (address like local@*) — returns None if ambiguous
pub fn find_mailbox_by_localpart<P: AsRef<Path>>(path: P, local: &str) -> Result<Option<Mailbox>> {
    let conn = Connection::open(path)?;
    let mut stmt =
        conn.prepare("SELECT address FROM mailboxes WHERE address LIKE ?1 ESCAPE '!'")?;
    // The name is not a pattern: a `_` in it is only that.
    let name = local
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    let mut found = stmt
        .query_map([format!("{name}@%")], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if found.len() > 1 {
        found.retain(|address| address.starts_with(&format!("{local}@")));
    }
    match found.as_slice() {
        [one] => mailbox_at(&conn, one),
        _ => Ok(None),
    }
}

/// Check if mailbox exists
pub fn mailbox_exists<P: AsRef<Path>>(path: P, address: &str) -> Result<bool> {
    Ok(get_mailbox(path, address)?.is_some())
}

/// List all mailboxes
pub fn list_mailboxes<P: AsRef<Path>>(path: P) -> Result<Vec<Mailbox>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn
        .prepare("SELECT address, password_hash, maildir, scram, quota_bytes FROM mailboxes ORDER BY address")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let address: String = row.get(0)?;
        let password_hash: Option<String> = row.get(1)?;
        let maildir: Option<String> = row.get(2)?;
        let scram: Option<String> = row.get(3)?;
        let quota_bytes = row
            .get::<_, Option<i64>>(4)?
            .map(u64::try_from)
            .transpose()?;
        let two_factor = two_factor_secret(&conn, &address)?;
        let revocations = crate::two_factor::revocations(&conn, &address)?;
        out.push(Mailbox {
            scram: scram.filter(|_| two_factor.is_none()),
            address,
            password_hash,
            maildir,
            quota_bytes,
            two_factor,
            revocations,
        });
    }
    Ok(out)
}

/// Set the maximum stored message bytes for an account. `None` removes the limit.
pub fn set_mailbox_quota<P: AsRef<Path>>(
    path: P,
    address: &str,
    quota_bytes: Option<u64>,
) -> Result<()> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let quota_bytes = quota_bytes.map(i64::try_from).transpose()?;
    let conn = Connection::open(path)?;
    let address = mailbox_spelling(&conn, &address)?.unwrap_or(address);
    let changed = conn.execute(
        "UPDATE mailboxes SET quota_bytes = ?1 WHERE address = ?2",
        params![quota_bytes, address],
    )?;
    if changed == 0 {
        anyhow::bail!("mailbox does not exist");
    }
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// What filters and replies of `account` are filed under. Refused for an
/// address without a mailbox: a session that outlived its account must not
/// leave them for the next one. Run in the transaction that stores them.
fn require_mailbox(tx: &rusqlite::Transaction<'_>, account: &str) -> Result<String> {
    let address = crate::domain::canonicalize_mailbox_address(account)?;
    mailbox_spelling(tx, &address)?.with_context(|| format!("{account} has no mailbox"))
}

/// Store (create or replace) a script. Replacing keeps its active flag.
pub fn put_sieve_script<P: AsRef<Path>>(
    path: P,
    account: &str,
    name: &str,
    content: &str,
) -> Result<()> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account = require_mailbox(&tx, account)?;
    tx.execute(
        "INSERT INTO sieve_scripts (account, name, content, active, updated_at) VALUES (?1, ?2, ?3, 0, ?4)
         ON CONFLICT(account, name) DO UPDATE SET content = excluded.content, updated_at = excluded.updated_at",
        params![account, name, content, unix_now()],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn get_sieve_script<P: AsRef<Path>>(
    path: P,
    account: &str,
    name: &str,
) -> Result<Option<String>> {
    let conn = Connection::open(path)?;
    let mut stmt =
        conn.prepare("SELECT content FROM sieve_scripts WHERE account = ?1 AND name = ?2")?;
    let mut rows = stmt.query(params![account_key(&conn, account)?, name])?;
    Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
}

/// `(name, active)` for each script, by name.
pub fn list_sieve_scripts<P: AsRef<Path>>(path: P, account: &str) -> Result<Vec<(String, bool)>> {
    let conn = Connection::open(path)?;
    let mut stmt =
        conn.prepare("SELECT name, active FROM sieve_scripts WHERE account = ?1 ORDER BY name")?;
    let rows = stmt.query_map(params![account_key(&conn, account)?], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn get_active_sieve_script<P: AsRef<Path>>(path: P, account: &str) -> Result<Option<String>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn
        .prepare("SELECT content FROM sieve_scripts WHERE account = ?1 AND active = 1 LIMIT 1")?;
    let mut rows = stmt.query(params![account_key(&conn, account)?])?;
    Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
}

/// Make `name` the only active script, or deactivate all with `None`.
/// Returns false when `name` does not exist.
pub fn set_active_sieve_script<P: AsRef<Path>>(
    path: P,
    account: &str,
    name: Option<&str>,
) -> Result<bool> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account = require_mailbox(&tx, account)?;
    if let Some(name) = name {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sieve_scripts WHERE account = ?1 AND name = ?2)",
            params![account, name],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(false);
        }
    }
    tx.execute(
        "UPDATE sieve_scripts SET active = 0 WHERE account = ?1",
        params![account],
    )?;
    if let Some(name) = name {
        tx.execute(
            "UPDATE sieve_scripts SET active = 1 WHERE account = ?1 AND name = ?2",
            params![account, name],
        )?;
    }
    tx.commit()?;
    Ok(true)
}

/// Store `content` as `name` and make it the only active script, in one
/// transaction, so a failure never leaves the account without its filters.
/// With `keep_existing`, a script already called `name` is first renamed to
/// the first free `<name>-<n>` (returned) rather than overwritten.
pub fn save_active_sieve_script<P: AsRef<Path>>(
    path: P,
    account: &str,
    name: &str,
    content: &str,
    keep_existing: bool,
) -> Result<Option<String>> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account = require_mailbox(&tx, account)?;
    let exists = |tx: &rusqlite::Transaction, name: &str| -> rusqlite::Result<bool> {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sieve_scripts WHERE account = ?1 AND name = ?2)",
            params![account, name],
            |row| row.get(0),
        )
    };
    let mut kept = None;
    if keep_existing && exists(&tx, name)? {
        let free = (1..)
            .map(|n| format!("{name}-{n}"))
            .find(|candidate| !exists(&tx, candidate).unwrap_or(true))
            .expect("an unused name");
        tx.execute(
            "UPDATE sieve_scripts SET name = ?3, updated_at = ?4 WHERE account = ?1 AND name = ?2",
            params![account, name, free, unix_now()],
        )?;
        kept = Some(free);
    }
    tx.execute(
        "UPDATE sieve_scripts SET active = 0 WHERE account = ?1",
        params![account],
    )?;
    tx.execute(
        "INSERT INTO sieve_scripts (account, name, content, active, updated_at) VALUES (?1, ?2, ?3, 1, ?4)
         ON CONFLICT(account, name) DO UPDATE SET content = excluded.content, active = 1,
             updated_at = excluded.updated_at",
        params![account, name, content, unix_now()],
    )?;
    tx.commit()?;
    Ok(kept)
}

/// Rename a script, keeping its active flag. Returns false when `from` does
/// not exist; fails when `to` already does.
pub fn rename_sieve_script<P: AsRef<Path>>(
    path: P,
    account: &str,
    from: &str,
    to: &str,
) -> Result<bool> {
    let conn = Connection::open(path)?;
    let changed = conn.execute(
        "UPDATE sieve_scripts SET name = ?3, updated_at = ?4 WHERE account = ?1 AND name = ?2",
        params![account_key(&conn, account)?, from, to, unix_now()],
    )?;
    Ok(changed == 1)
}

/// Delete an inactive script. Returns false when it does not exist or is active.
pub fn delete_sieve_script<P: AsRef<Path>>(path: P, account: &str, name: &str) -> Result<bool> {
    let conn = Connection::open(path)?;
    let changed = conn.execute(
        "DELETE FROM sieve_scripts WHERE account = ?1 AND name = ?2 AND active = 0",
        params![account_key(&conn, account)?, name],
    )?;
    Ok(changed == 1)
}

/// An account's JMAP vacation response (RFC 8621 section 8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VacationResponse {
    pub enabled: bool,
    /// Unix times; replies are sent from `from_date` until before `to_date`.
    pub from_date: Option<i64>,
    pub to_date: Option<i64>,
    pub subject: Option<String>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    /// Reply only to senders in the account's address books (webmail's
    /// setting; JMAP has no such property and leaves it as it is).
    pub contacts_only: bool,
}

impl VacationResponse {
    /// Whether replies go out at `now`.
    pub fn active_at(&self, now: i64) -> bool {
        self.enabled
            && self.from_date.is_none_or(|from| now >= from)
            && self.to_date.is_none_or(|to| now < to)
    }
}

/// The account's vacation response (disabled when never set).
pub fn get_vacation_response<P: AsRef<Path>>(path: P, account: &str) -> Result<VacationResponse> {
    use rusqlite::OptionalExtension;
    let conn = Connection::open(path)?;
    let row = conn
        .query_row(
            "SELECT enabled, from_date, to_date, subject, text_body, html_body, contacts_only
             FROM vacation_responses WHERE account = ?1",
            params![account_key(&conn, account)?],
            |row| {
                Ok(VacationResponse {
                    enabled: row.get::<_, i64>(0)? != 0,
                    from_date: row.get(1)?,
                    to_date: row.get(2)?,
                    subject: row.get(3)?,
                    text_body: row.get(4)?,
                    html_body: row.get(5)?,
                    contacts_only: row.get::<_, i64>(6)? != 0,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

pub fn set_vacation_response<P: AsRef<Path>>(
    path: P,
    account: &str,
    response: &VacationResponse,
) -> Result<()> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account = require_mailbox(&tx, account)?;
    tx.execute(
        "INSERT INTO vacation_responses (account, enabled, from_date, to_date, subject, text_body, html_body, contacts_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(account) DO UPDATE SET enabled = excluded.enabled,
             from_date = excluded.from_date, to_date = excluded.to_date,
             subject = excluded.subject, text_body = excluded.text_body,
             html_body = excluded.html_body, contacts_only = excluded.contacts_only",
        params![
            account,
            i64::from(response.enabled),
            response.from_date,
            response.to_date,
            response.subject,
            response.text_body,
            response.html_body,
            i64::from(response.contacts_only),
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// True when a vacation reply may be sent now: records the send atomically,
/// so two concurrent deliveries cannot both reply within `days`.
pub fn vacation_claim_reply<P: AsRef<Path>>(
    path: P,
    account: &str,
    sender: &str,
    reply_key: &str,
    days: u32,
) -> Result<bool> {
    let conn = Connection::open(path)?;
    let now = unix_now();
    let changed = conn.execute(
        "INSERT INTO sieve_vacation (account, sender, reply_key, sent_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(account, sender, reply_key) DO UPDATE SET sent_at = excluded.sent_at
         WHERE sieve_vacation.sent_at <= ?5",
        params![
            account_key(&conn, account)?,
            sender.to_ascii_lowercase(),
            reply_key,
            now,
            now - i64::from(days) * 86_400
        ],
    )?;
    Ok(changed == 1)
}

/// Databases from before reports named the applied policy lack its column.
/// Checked where the table is used too: the outbound worker may start before
/// the service that migrates the database.
fn ensure_tlsrpt_policy_column(path: &Path) -> Result<()> {
    add_column_if_missing(path, "tlsrpt_counts", "policy", "TEXT NOT NULL DEFAULT ''")
}

/// Add `rows` to the persisted TLS-RPT counters in one transaction.
pub fn add_tlsrpt_counts<P: AsRef<Path>>(
    path: P,
    rows: &[crate::tlsrpt::CounterRow],
) -> Result<()> {
    ensure_tlsrpt_policy_column(path.as_ref())?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO tlsrpt_counts (day, domain, policy_type, mx_host, result, count, info, policy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(day, domain, policy_type, mx_host, result)
             DO UPDATE SET count = count + excluded.count,
                           info = CASE WHEN excluded.info = '' THEN info ELSE excluded.info END,
                           policy = CASE WHEN excluded.policy = '' THEN policy ELSE excluded.policy END",
        )?;
        for row in rows {
            stmt.execute(params![
                row.day,
                row.domain,
                row.policy_type,
                row.mx_host,
                row.result,
                row.count as i64,
                row.info,
                row.policy
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Counters for one day and policy domain.
pub fn tlsrpt_rows<P: AsRef<Path>>(
    path: P,
    day: &str,
    domain: &str,
) -> Result<Vec<crate::tlsrpt::CounterRow>> {
    ensure_tlsrpt_policy_column(path.as_ref())?;
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare(
        "SELECT day, domain, policy_type, mx_host, result, count, info, policy FROM tlsrpt_counts
         WHERE day = ?1 AND domain = ?2 ORDER BY policy_type, mx_host, result",
    )?;
    let rows = stmt.query_map(params![day, domain], |row| {
        Ok(crate::tlsrpt::CounterRow {
            day: row.get(0)?,
            domain: row.get(1)?,
            policy_type: row.get(2)?,
            mx_host: row.get(3)?,
            result: row.get(4)?,
            count: row.get::<_, i64>(5)? as u64,
            info: row.get(6)?,
            policy: row.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// (day, domain) pairs from days before `today` that still need a report.
pub fn tlsrpt_due<P: AsRef<Path>>(path: P, today: &str) -> Result<Vec<(String, String)>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare(
        "SELECT DISTINCT day, domain FROM tlsrpt_counts WHERE day < ?1 ORDER BY day, domain",
    )?;
    let rows = stmt.query_map(params![today], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn tlsrpt_delete<P: AsRef<Path>>(path: P, day: &str, domain: &str) -> Result<()> {
    let conn = Connection::open(path)?;
    conn.execute(
        "DELETE FROM tlsrpt_counts WHERE day = ?1 AND domain = ?2",
        params![day, domain],
    )?;
    Ok(())
}

/// True when `domain` has a mailbox, an alias with targets or a catchall on
/// this server.
pub fn is_local_domain<P: AsRef<Path>>(path: P, domain: &str) -> Result<bool> {
    let conn = Connection::open(path)?;
    let domain = domain.to_ascii_lowercase();
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailboxes WHERE lower(substr(address, instr(address, '@') + 1)) = ?1)
             OR EXISTS(SELECT 1 FROM aliases WHERE targets != '[]' AND lower(substr(address, instr(address, '@') + 1)) = ?1)
             OR EXISTS(SELECT 1 FROM catchalls WHERE lower(domain) = ?1)",
        params![domain],
        |row| row.get(0),
    )?;
    Ok(exists)
}

/// Every domain with a mailbox, an alias with targets or a catchall, sorted.
pub fn local_domains<P: AsRef<Path>>(path: P) -> Result<Vec<String>> {
    local_domains_in(&*Connection::open(path)?)
}

pub(crate) fn local_domains_in(conn: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT lower(substr(address, instr(address, '@') + 1)) AS d FROM mailboxes WHERE instr(address, '@') > 0
         UNION SELECT lower(substr(address, instr(address, '@') + 1)) FROM aliases WHERE instr(address, '@') > 0 AND targets != '[]'
         UNION SELECT lower(domain) FROM catchalls ORDER BY 1",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Get catchall target for a domain
pub fn get_catchall<P: AsRef<Path>>(path: P, domain: &str) -> Result<Option<String>> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT target FROM catchalls WHERE domain = ?1")?;
    let mut rows = stmt.query(params![domain])?;
    if let Some(row) = rows.next()? {
        let target: String = row.get(0)?;
        Ok(Some(target))
    } else {
        Ok(None)
    }
}

/// Set a catchall mapping
pub fn set_catchall<P: AsRef<Path>>(path: P, domain: &str, target: &str) -> Result<()> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let target = crate::domain::canonicalize_mailbox_address(target)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    note_catchall(&tx, &domain, Some(&target))?;
    tx.execute(
        "INSERT OR REPLACE INTO catchalls (domain, target) VALUES (?1, ?2)",
        params![domain, target],
    )?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Remove a catchall mapping.
pub fn remove_catchall<P: AsRef<Path>>(path: P, domain: &str) -> Result<()> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    note_catchall(&tx, &domain, None)?;
    tx.execute("DELETE FROM catchalls WHERE domain = ?1", params![domain])?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

fn note_catchall(conn: &rusqlite::Connection, domain: &str, now: Option<&str>) -> Result<()> {
    if !crate::activity::is_pending() {
        return Ok(());
    }
    let before: Option<String> = conn
        .query_row(
            "SELECT target FROM catchalls WHERE domain = ?1",
            params![domain],
            |row| row.get(0),
        )
        .optional()?;
    match (&before, now) {
        (None, None) => crate::activity::note_unchanged(),
        (None, Some(_)) => crate::activity::note_new(),
        _ => {}
    }
    crate::activity::note("Goes to", before, now.map(str::to_string));
    Ok(())
}

/// List catchall mappings.
pub fn list_catchalls<P: AsRef<Path>>(path: P) -> Result<Vec<(String, String)>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT domain, target FROM catchalls ORDER BY domain")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push((row.get(0)?, row.get(1)?));
    }
    Ok(out)
}

/// Add or update an alias mapping. Targets is a JSON array of address strings (may include remote addresses).
pub fn add_alias<P: AsRef<Path>>(path: P, address: &str, targets: &[&str]) -> Result<()> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let targets = targets
        .iter()
        .map(|target| crate::domain::canonicalize_mailbox_address(target))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let targets_json = serde_json::to_string(&targets)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let address = row_to_change(&tx, ALIASES, &address)?;
    note_alias(&tx, &address, &targets)?;
    tx.execute("INSERT OR REPLACE INTO aliases (address, targets, created_at) VALUES (?1, ?2, strftime('%s','now'))", params![address, targets_json])?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Record where mail to an alias went before, and that it goes to `now`.
fn note_alias(conn: &rusqlite::Connection, address: &str, now: &[String]) -> Result<()> {
    if !crate::activity::is_pending() {
        return Ok(());
    }
    let before: Option<String> = conn
        .query_row(
            "SELECT targets FROM aliases WHERE address = ?1",
            params![address],
            |row| row.get(0),
        )
        .optional()?;
    match (&before, now) {
        (None, []) => crate::activity::note_unchanged(),
        (None, _) => crate::activity::note_new(),
        _ => {}
    }
    let before = before.map(|targets| {
        serde_json::from_str::<Vec<String>>(&targets).map_or(targets, |targets| targets.join(", "))
    });
    let now = (!now.is_empty()).then(|| now.join(", "));
    crate::activity::note_object(address);
    crate::activity::note("Goes to", before, now);
    Ok(())
}

/// Where people expect to reach whoever runs a domain's mail (RFC 2142).
pub const ROLES: [&str; 2] = ["postmaster", "abuse"];

/// Have the [`ROLES`] of `domain` that nobody has yet delivered to `mailbox`,
/// and give their addresses. One that exists is left as it is, also when
/// somebody else makes it at the same time.
pub fn add_role_addresses<P: AsRef<Path>>(
    path: P,
    domain: &str,
    mailbox: &str,
) -> Result<Vec<String>> {
    let mailbox = crate::domain::canonicalize_mailbox_address(mailbox)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let taken = |address: &str| {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM mailboxes WHERE address = ?1 COLLATE NOCASE)
                 OR EXISTS(SELECT 1 FROM aliases WHERE address = ?1 COLLATE NOCASE)",
            [address],
            |row| row.get::<_, bool>(0),
        )
    };
    let mailbox = mailbox_spelling(&tx, &mailbox)?
        .with_context(|| format!("there is no mailbox {mailbox}"))?;
    let mut added = Vec::new();
    for role in ROLES {
        let address = crate::domain::canonicalize_mailbox_address(&format!("{role}@{domain}"))?;
        if !taken(&address)? {
            tx.execute(
                "INSERT INTO aliases (address, targets, created_at)
                 VALUES (?1, ?2, strftime('%s','now'))",
                params![address, serde_json::to_string(&[&mailbox])?],
            )?;
            added.push(address);
        }
    }
    if added.is_empty() {
        crate::activity::note_unchanged();
    }
    crate::activity::note("New addresses", None, Some(added.join(", ")));
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(added)
}

/// Where the alias `address` names, in whatever case, delivers to, or None if
/// no alias exists.
pub fn get_alias_targets<P: AsRef<Path>>(path: P, address: &str) -> Result<Option<Vec<String>>> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let conn = Connection::open(path)?;
    let Some(address) = spelling_in(&conn, ALIASES, &address, &mut None)? else {
        return Ok(None);
    };
    let mut stmt = conn.prepare("SELECT targets FROM aliases WHERE address = ?1")?;
    let mut rows = stmt.query(params![address])?;
    if let Some(row) = rows.next()? {
        let targets_json: String = row.get(0)?;
        let targets = serde_json::from_str(&targets_json)
            .with_context(|| format!("reading the targets of {address}"))?;
        Ok(Some(targets))
    } else {
        Ok(None)
    }
}

/// The addresses `user` may send as: their own, then every alias that
/// delivers to them (alone or with others), as webmail identities allow.
pub fn sender_addresses<P: AsRef<Path>>(path: P, user: &str) -> Result<Vec<String>> {
    addresses_of(path, user, |_| true)
}

/// The account's own address followed by the aliases that deliver only to
/// it: the addresses it can be invited at and answer from in calendars. An
/// alias with several targets is a group, not another name for one person.
pub fn calendar_addresses<P: AsRef<Path>>(path: P, account: &str) -> Result<Vec<String>> {
    addresses_of(path, account, |targets| targets.len() == 1)
}

/// The account's own address and its aliases, of those whose targets `count`.
fn addresses_of<P: AsRef<Path>>(
    path: P,
    account: &str,
    count: impl Fn(&[String]) -> bool,
) -> Result<Vec<String>> {
    let account = crate::domain::canonicalize_mailbox_address(account)?;
    let aliases = list_aliases(&path)?;
    let conn = Connection::open(path)?;
    let account = mailbox_spelling(&conn, &account)?.unwrap_or(account);
    let mut out = vec![account.clone()];
    for (address, targets) in aliases {
        if !count(&targets) || address.eq_ignore_ascii_case(&account) {
            continue;
        }
        for target in &targets {
            if is_account(&conn, target, &account)? {
                out.push(address);
                break;
            }
        }
    }
    Ok(out)
}

/// Whether `address` is one of `own`, an account's addresses as
/// [`sender_addresses`] gives them. Case does not matter, unless it is what
/// tells another account's address from it.
pub fn is_own_address<P: AsRef<Path>>(path: P, own: &[String], address: &str) -> Result<bool> {
    let Ok(address) = crate::domain::canonicalize_mailbox_address(address) else {
        return Ok(false);
    };
    if own.contains(&address) {
        return Ok(true);
    }
    if !own.iter().any(|own| own.eq_ignore_ascii_case(&address)) {
        return Ok(false);
    }
    let conn = Connection::open(path)?;
    let stored = match mailbox_spelling(&conn, &address)? {
        Some(mailbox) => Some(mailbox),
        None => spelling_in(&conn, ALIASES, &address, &mut None)?,
    };
    Ok(stored.is_some_and(|stored| own.contains(&stored)))
}

/// Remove an alias mapping
pub fn remove_alias<P: AsRef<Path>>(path: P, address: &str) -> Result<()> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let address = row_to_change(&tx, ALIASES, &address)?;
    note_alias(&tx, &address, &[])?;
    tx.execute("DELETE FROM aliases WHERE address = ?1", params![address])?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// List aliases
pub fn list_aliases<P: AsRef<Path>>(path: P) -> Result<Vec<(String, Vec<String>)>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT address, targets FROM aliases ORDER BY address")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let addr: String = row.get(0)?;
        let targets_json: String = row.get(1)?;
        let targets: Vec<String> = serde_json::from_str(&targets_json).unwrap_or_default();
        out.push((addr, targets));
    }
    Ok(out)
}

/// Allocate the next UID for a mailbox (atomic within a transaction)
fn allocate_uid<P: AsRef<Path>>(path: P, address: &str) -> Result<u64> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO uid_sequences (address, last_uid) VALUES (?1, 0)",
        params![address],
    )?;
    let last: i64 = tx.query_row(
        "SELECT last_uid FROM uid_sequences WHERE address = ?1",
        params![address],
        |r| r.get(0),
    )?;
    let next = last + 1;
    tx.execute(
        "UPDATE uid_sequences SET last_uid = ?1 WHERE address = ?2",
        params![next, address],
    )?;
    tx.commit()?;
    Ok(next as u64)
}

/// Add a message record after writing the file to Maildir. Returns assigned UID.
pub fn add_message<P: AsRef<Path>>(
    path: P,
    domain: &str,
    local: &str,
    filename: &str,
    size: i64,
    dkim: Option<&str>,
    spf: Option<&str>,
    dmarc: Option<&str>,
) -> Result<u64> {
    let conn = Connection::open(&path)?;
    let address = format!("{}@{}", local, domain);
    // Ensure mailbox exists in case it wasn't created via ctl
    conn.execute(
        "INSERT OR IGNORE INTO mailboxes (address, created_at) VALUES (?1, strftime('%s','now'))",
        params![&address],
    )?;
    // Allocate UID
    let uid = allocate_uid(&path, &address)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    conn.execute(
        "INSERT INTO messages (address, domain, localpart, filename, uid, flags, created_at, size, dkim, spf, dmarc) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![&address, domain, local, filename, uid as i64, Option::<String>::None, now, size, dkim, spf, dmarc],
    )?;
    Ok(uid)
}

/// List messages for a mailbox by ascending UID
pub fn list_messages<P: AsRef<Path>>(
    path: P,
    domain: &str,
    local: &str,
) -> Result<Vec<(u64, String, Vec<String>)>> {
    let conn = Connection::open(path)?;
    let address = format!("{}@{}", local, domain);
    let mut stmt =
        conn.prepare("SELECT uid, filename, flags FROM messages WHERE address = ?1 ORDER BY uid")?;
    let mut rows = stmt.query(params![address])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let uid: i64 = row.get(0)?;
        let filename: String = row.get(1)?;
        let flags_json: Option<String> = row.get(2)?;
        let flags: Vec<String> = if let Some(s) = flags_json {
            serde_json::from_str(&s).unwrap_or_default()
        } else {
            Vec::new()
        };
        out.push((uid as u64, filename, flags));
    }
    Ok(out)
}

/// Count messages for a mailbox
pub fn count_messages<P: AsRef<Path>>(path: P, address: &str) -> Result<i64> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT COUNT(*) FROM messages WHERE address = ?1")?;
    let v: i64 = stmt.query_row(params![address], |r| r.get(0))?;
    Ok(v)
}

/// Get or create UIDVALIDITY for a mailbox
pub fn get_mailbox_uidvalidity<P: AsRef<Path>>(path: P, address: &str) -> Result<u64> {
    let conn = Connection::open(path)?;
    let res: Result<Option<i64>, rusqlite::Error> = conn
        .query_row(
            "SELECT uidvalidity FROM mailboxes WHERE address = ?1",
            params![address],
            |r| r.get(0),
        )
        .map(|v: Option<i64>| v);
    match res {
        Ok(Some(v)) => Ok(v as u64),
        Ok(None) => {
            let v = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64)
                ^ (rand::random::<u64>());
            conn.execute(
                "UPDATE mailboxes SET uidvalidity = ?1 WHERE address = ?2",
                params![v as i64, address],
            )?;
            Ok(v)
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            let v = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64)
                ^ (rand::random::<u64>());
            conn.execute("INSERT INTO mailboxes (address, created_at, uidvalidity) VALUES (?1, strftime('%s','now'), ?2)", params![address, v as i64])?;
            Ok(v)
        }
        Err(e) => Err(e.into()),
    }
}

/// Set flags for a UID
pub fn set_message_flags<P: AsRef<Path>>(
    path: P,
    domain: &str,
    local: &str,
    uid: u64,
    flags: Vec<String>,
) -> Result<()> {
    let conn = Connection::open(path)?;
    let address = format!("{}@{}", local, domain);
    let flags_json = serde_json::to_string(&flags)?;
    conn.execute(
        "UPDATE messages SET flags = ?1 WHERE address = ?2 AND uid = ?3",
        params![flags_json, address, uid as i64],
    )?;
    Ok(())
}

/// Remove message record by UID (DB-only). Caller may also delete the file on disk.
pub fn delete_message_record<P: AsRef<Path>>(
    path: P,
    domain: &str,
    local: &str,
    uid: u64,
) -> Result<()> {
    let conn = Connection::open(path)?;
    let address = format!("{}@{}", local, domain);
    conn.execute(
        "DELETE FROM messages WHERE address = ?1 AND uid = ?2",
        params![address, uid as i64],
    )?;
    Ok(())
}

/// Enqueue an outbound delivery into the SQLite queue. Returns the inserted row id.
pub fn enqueue_outbound<P: AsRef<Path>>(
    path: P,
    recipient: &str,
    envelope_from: Option<&str>,
    data: &[u8],
) -> Result<i64> {
    let conn = Connection::open(path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    conn.execute(
        "INSERT INTO outbound_queue (recipient, envelope_from, data, status, attempts, next_try, created_at) VALUES (?1, ?2, ?3, 'queued', 0, 0, ?4)",
        params![recipient, envelope_from, data, now],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Claim the next outbound item for processing. This atomically marks the row as inflight
/// and increments the attempts counter. Returns (id, recipient, envelope_from, data, attempts).
pub fn claim_outbound<P: AsRef<Path>>(
    path: P,
) -> Result<Option<(i64, String, Option<String>, Vec<u8>, i64)>> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    // Select one queued row eligible for delivery ordered by priority then next_try then created_at
    let mut stmt = tx.prepare("SELECT id, recipient, envelope_from, data, attempts FROM outbound_queue WHERE status = 'queued' AND (next_try IS NULL OR next_try <= ?1) ORDER BY priority DESC, next_try ASC, created_at ASC LIMIT 1")?;
    let mut rows = stmt.query(params![now])?;
    if let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let recipient: String = row.get(1)?;
        let envelope_from: Option<String> = row.get(2)?;
        let data: Vec<u8> = row.get(3)?;
        let attempts: i64 = row.get(4)?;
        // Drop query handles before committing the transaction to avoid borrow issues
        drop(rows);
        drop(stmt);
        tx.execute(
            "UPDATE outbound_queue SET status = 'inflight', attempts = attempts + 1 WHERE id = ?1",
            params![id],
        )?;
        tx.commit()?;
        return Ok(Some((id, recipient, envelope_from, data, attempts + 1)));
    }
    Ok(None)
}

/// Mark an outbound item as successfully delivered.
pub fn mark_outbound_sent<P: AsRef<Path>>(path: P, id: i64) -> Result<()> {
    let conn = Connection::open(path)?;
    conn.execute(
        "UPDATE outbound_queue SET status = 'sent' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

/// Mark an outbound item as failed and schedule a retry after `retry_after_seconds` if provided.
pub fn mark_outbound_failed<P: AsRef<Path>>(
    path: P,
    id: i64,
    last_error: Option<&str>,
    retry_after_seconds: Option<i64>,
) -> Result<()> {
    let conn = Connection::open(path)?;
    // Fetch current attempts and configured max_attempts (default 5)
    let mut stmt =
        conn.prepare("SELECT attempts, max_attempts FROM outbound_queue WHERE id = ?1")?;
    let mut rows = stmt.query(params![id])?;
    let (attempts, max_attempts) = if let Some(row) = rows.next()? {
        let a: i64 = row.get(0)?;
        let m: Option<i64> = row.get(1)?;
        (a, m.unwrap_or(5))
    } else {
        (0, 5)
    };

    if attempts >= max_attempts {
        // Move to dead-letter state
        conn.execute(
            "UPDATE outbound_queue SET status = 'dead', last_error = ?1 WHERE id = ?2",
            params![last_error, id],
        )?;
    } else {
        let next_try = if let Some(s) = retry_after_seconds {
            (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64) + s
        } else {
            0
        };
        conn.execute("UPDATE outbound_queue SET status = 'queued', last_error = ?1, next_try = ?2 WHERE id = ?3", params![last_error, next_try, id])?;
    }
    Ok(())
}

/// Return the number of pending outbound items (not yet marked as 'sent'). This is a simple
/// helper for metrics and web UI to show queue depth.
pub fn count_outbound_pending<P: AsRef<Path>>(path: P) -> Result<i64> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT COUNT(*) FROM outbound_queue WHERE status != 'sent'")?;
    let v: i64 = stmt.query_row([], |r| r.get(0))?;
    Ok(v)
}

/// Record a DMARC evaluation event for later aggregation into rua reports. Returns inserted id.
pub fn add_dmarc_event<P: AsRef<Path>>(
    path: P,
    domain: &str,
    header_from: Option<&str>,
    envelope_from: Option<&str>,
    source_ip: Option<&str>,
    dkim: Option<&str>,
    spf: Option<&str>,
    dmarc: Option<&str>,
    headers: Option<&str>,
) -> Result<i64> {
    let conn = Connection::open(path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    conn.execute(
        "INSERT INTO dmarc_events (domain, header_from, envelope_from, source_ip, dkim_result, spf_result, dmarc_result, headers, created_at, reported) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0)",
        params![domain, header_from, envelope_from, source_ip, dkim, spf, dmarc, headers, now],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Return domains which have unreported DMARC events (reported = 0)
pub fn get_unreported_dmarc_domains<P: AsRef<Path>>(path: P) -> Result<Vec<String>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT DISTINCT domain FROM dmarc_events WHERE reported = 0")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let domain: String = row.get(0)?;
        out.push(domain);
    }
    Ok(out)
}

/// Fetch unreported DMARC events for a specific domain
pub fn fetch_unreported_dmarc_events_for_domain<P: AsRef<Path>>(
    path: P,
    domain: &str,
) -> Result<
    Vec<(
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    )>,
> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("SELECT id, header_from, envelope_from, source_ip, dkim_result, spf_result, dmarc_result, created_at FROM dmarc_events WHERE domain = ?1 AND reported = 0 ORDER BY created_at")?;
    let mut rows = stmt.query(params![domain])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let header_from: Option<String> = row.get(1)?;
        let envelope_from: Option<String> = row.get(2)?;
        let source_ip: Option<String> = row.get(3)?;
        let dkim: Option<String> = row.get(4)?;
        let spf: Option<String> = row.get(5)?;
        let dmarc: Option<String> = row.get(6)?;
        let created_at: i64 = row.get(7)?;
        out.push((
            id,
            header_from,
            envelope_from,
            source_ip,
            dkim,
            spf,
            dmarc,
            created_at,
        ));
    }
    Ok(out)
}

/// Mark a list of DMARC event ids as reported
pub fn mark_dmarc_events_reported<P: AsRef<Path>>(path: P, ids: &[i64]) -> Result<()> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    for id in ids {
        tx.execute(
            "UPDATE dmarc_events SET reported = 1 WHERE id = ?1",
            params![id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Ensure outbound_queue has the columns required by the queue manager (priority, max_attempts).
pub fn ensure_outbound_columns<P: AsRef<Path>>(path: P) -> Result<()> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare("PRAGMA table_info(outbound_queue)")?;
    let mut rows = stmt.query([])?;
    let mut has_priority = false;
    let mut has_max_attempts = false;
    while let Some(r) = rows.next()? {
        let col: String = r.get(1)?;
        if col == "priority" {
            has_priority = true;
        }
        if col == "max_attempts" {
            has_max_attempts = true;
        }
    }
    if !has_priority {
        let _ = conn.execute(
            "ALTER TABLE outbound_queue ADD COLUMN priority INTEGER DEFAULT 0",
            [],
        );
    }
    if !has_max_attempts {
        let _ = conn.execute(
            "ALTER TABLE outbound_queue ADD COLUMN max_attempts INTEGER DEFAULT 5",
            [],
        );
    }
    Ok(())
}

fn add_column_if_missing(path: &Path, table: &str, column: &str, definition: &str) -> Result<()> {
    let conn = Connection::open(path)?;
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !columns.iter().any(|name| name == column)
        && let Err(error) = conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
            [],
        )
    {
        // Another daemon starting at the same time may have been first.
        if !error.to_string().contains("duplicate column name") {
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::tempdir;

    #[cfg(unix)]
    #[test]
    fn role_addresses_are_added_where_there_are_none() {
        use super::{add_role_addresses, get_alias_targets};
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("rmail.db");
        init_db(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        for address in ["alice@example.com", "abuse@example.com"] {
            conn.execute("INSERT INTO mailboxes (address) VALUES (?1)", [address])
                .unwrap();
        }
        assert!(add_role_addresses(&path, "example.com", "bob@example.com").is_err());
        let add = || add_role_addresses(&path, "example.com", "alice@Example.com").unwrap();
        assert_eq!(add(), ["postmaster@example.com"]);
        assert!(add().is_empty());
        let target = |address| get_alias_targets(&path, address).unwrap();
        assert_eq!(
            target("postmaster@example.com"),
            Some(vec!["alice@example.com".to_string()])
        );
        assert_eq!(target("abuse@example.com"), None);
    }

    #[test]
    fn database_files_are_readable_by_their_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempdir().expect("tempdir");
        let db = td.path().join("rmail.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        init_db(&db).expect("init db");
        crate::settings::open(&db).unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let path = td.path().join(format!("rmail.db{suffix}"));
            if let Ok(metadata) = std::fs::metadata(&path) {
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "{suffix}");
            }
        }
    }

    #[test]
    fn creating_a_mailbox_never_replaces_one() {
        let td = tempdir().expect("tempdir");
        let db = td.path().join("rmail.db");
        init_db(&db).expect("init db");
        let password = |text: &str| StoredPassword {
            password_hash: Some(format!("hash-{text}")),
            scram: Some(format!("scram-{text}")),
        };
        assert!(create_mailbox(&db, "bob@Example.com", &password("one"), "/m", Some(5)).unwrap());
        assert!(!create_mailbox(&db, "bob@example.com", &password("two"), "/x", None).unwrap());
        let bob = get_mailbox(&db, "bob@example.com").unwrap().unwrap();
        assert_eq!(bob.password_hash.as_deref(), Some("hash-one"));
        assert_eq!(bob.scram.as_deref(), Some("scram-one"));
        assert_eq!(bob.maildir.as_deref(), Some("/m"));
        assert_eq!(bob.quota_bytes, Some(5));

        // Of several at once, exactly one creates the mailbox.
        let created: usize = (0..8)
            .map(|n| {
                let (db, password) = (db.clone(), password(&n.to_string()));
                std::thread::spawn(move || {
                    create_mailbox(&db, "eve@example.com", &password, "/e", None).unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum();
        assert_eq!(created, 1);
    }

    #[test]
    fn updating_a_mailbox_changes_only_what_is_given() {
        let td = tempdir().expect("tempdir");
        let db = td.path().join("rmail.db");
        init_db(&db).expect("init db");
        let password = StoredPassword {
            password_hash: Some("hash".into()),
            scram: Some("scram".into()),
        };
        create_mailbox(&db, "bob@example.com", &password, "/m", None).unwrap();
        let quota = MailboxChange {
            quota_bytes: Some(Some(7)),
            ..MailboxChange::default()
        };
        assert!(update_mailbox(&db, "bob@example.com", &quota).unwrap());
        let bob = get_mailbox(&db, "bob@example.com").unwrap().unwrap();
        assert_eq!(bob.password_hash.as_deref(), Some("hash"));
        assert_eq!(bob.scram.as_deref(), Some("scram"));
        assert_eq!(bob.quota_bytes, Some(7));

        // A new password without a SCRAM verifier drops the old verifier.
        let change = MailboxChange {
            password: Some(StoredPassword {
                password_hash: Some("new".into()),
                scram: None,
            }),
            quota_bytes: None,
        };
        assert!(update_mailbox(&db, "bob@example.com", &change).unwrap());
        let bob = get_mailbox(&db, "bob@example.com").unwrap().unwrap();
        assert_eq!(bob.password_hash.as_deref(), Some("new"));
        assert_eq!(bob.scram, None);
        assert_eq!(bob.quota_bytes, Some(7));

        assert!(!update_mailbox(&db, "nobody@example.com", &change).unwrap());
        assert!(get_mailbox(&db, "nobody@example.com").unwrap().is_none());
    }

    #[test]
    fn calendar_addresses_are_the_account_and_its_own_aliases() {
        let td = tempdir().expect("tempdir");
        let db = td.path().join("aliases.db");
        init_db(&db).expect("init db");
        add_mailbox(&db, "bob@example.com", None, None, None).unwrap();
        add_alias(&db, "Sales@Example.com", &["bob@example.com"]).unwrap();
        add_alias(
            &db,
            "team@example.com",
            &["bob@example.com", "eve@example.com"],
        )
        .unwrap();
        add_alias(&db, "other@example.com", &["eve@example.com"]).unwrap();
        assert_eq!(
            super::calendar_addresses(&db, "Bob@Example.com").unwrap(),
            ["bob@example.com", "sales@example.com"],
            "groups and other people's aliases are left out"
        );
        assert_eq!(
            super::calendar_addresses(&db, "nobody@example.com").unwrap(),
            ["nobody@example.com"]
        );
        assert_eq!(
            super::sender_addresses(&db, "bob@example.com").unwrap(),
            ["bob@example.com", "sales@example.com", "team@example.com"],
            "every alias reaching the user may be sent as"
        );
    }

    #[test]
    fn sieve_scripts_have_one_active_and_cannot_delete_it() {
        let td = tempdir().expect("tempdir");
        let db = td.path().join("sieve.db");
        init_db(&db).expect("init db");
        let acct = "Bob@Example.com";
        // Only for an account there is, so that no later one inherits it.
        assert!(super::put_sieve_script(&db, acct, "a", "keep;").is_err());
        assert!(super::set_active_sieve_script(&db, acct, None).is_err());
        assert!(super::save_active_sieve_script(&db, acct, "a", "keep;", true).is_err());
        super::add_mailbox(&db, "bob@example.com", None, None, None).unwrap();
        super::put_sieve_script(&db, acct, "a", "keep;").unwrap();
        super::put_sieve_script(&db, acct, "b", "discard;").unwrap();
        assert_eq!(super::get_active_sieve_script(&db, acct).unwrap(), None);
        assert!(super::set_active_sieve_script(&db, acct, Some("a")).unwrap());
        assert!(super::set_active_sieve_script(&db, acct, Some("b")).unwrap());
        assert_eq!(
            super::get_active_sieve_script(&db, "bob@example.com")
                .unwrap()
                .as_deref(),
            Some("discard;")
        );
        assert_eq!(
            super::list_sieve_scripts(&db, acct).unwrap(),
            vec![("a".to_string(), false), ("b".to_string(), true)]
        );
        assert!(!super::set_active_sieve_script(&db, acct, Some("nope")).unwrap());
        assert!(
            !super::delete_sieve_script(&db, acct, "b").unwrap(),
            "active scripts stay"
        );
        assert!(super::delete_sieve_script(&db, acct, "a").unwrap());
        // Replacing content keeps the active flag.
        super::put_sieve_script(&db, acct, "b", "keep;").unwrap();
        assert_eq!(
            super::get_active_sieve_script(&db, acct)
                .unwrap()
                .as_deref(),
            Some("keep;")
        );
        assert!(super::set_active_sieve_script(&db, acct, None).unwrap());
        assert_eq!(super::get_active_sieve_script(&db, acct).unwrap(), None);
        assert_eq!(
            super::get_sieve_script(&db, acct, "b").unwrap().as_deref(),
            Some("keep;")
        );
    }

    #[test]
    fn vacation_reply_is_claimed_once_per_period() {
        let td = tempdir().expect("tempdir");
        let db = td.path().join("vac.db");
        init_db(&db).expect("init db");
        assert!(super::vacation_claim_reply(&db, "bob@x.test", "A@y.test", "k", 7).unwrap());
        assert!(!super::vacation_claim_reply(&db, "bob@x.test", "a@y.test", "k", 7).unwrap());
        // Another sender, key or account is independent.
        assert!(super::vacation_claim_reply(&db, "bob@x.test", "c@y.test", "k", 7).unwrap());
        assert!(super::vacation_claim_reply(&db, "bob@x.test", "a@y.test", "k2", 7).unwrap());
        assert!(super::vacation_claim_reply(&db, "eve@x.test", "a@y.test", "k", 7).unwrap());
        // Backdate the record: after the period it can be claimed again.
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE sieve_vacation SET sent_at = sent_at - 8 * 86400",
            [],
        )
        .unwrap();
        assert!(super::vacation_claim_reply(&db, "bob@x.test", "a@y.test", "k", 7).unwrap());
    }

    #[test]
    fn local_domains_come_from_mailboxes_aliases_and_catchalls() {
        let td = tempdir().expect("tempdir");
        let db_path = td.path().join("domains.db");
        init_db(&db_path).expect("init db");
        add_mailbox(&db_path, "Alice@Example.COM", None, None, None).expect("mailbox");
        set_catchall(&db_path, "other.test", "alice@example.com").expect("catchall");
        add_alias(&db_path, "info@Forward.test", &["alice@example.com"]).expect("alias");
        add_alias(&db_path, "empty@dead.test", &[]).expect("empty alias");

        assert!(super::is_local_domain(&db_path, "forward.test").unwrap());
        assert!(!super::is_local_domain(&db_path, "dead.test").unwrap());
        assert!(super::is_local_domain(&db_path, "example.com").unwrap());
        assert!(super::is_local_domain(&db_path, "EXAMPLE.com").unwrap());
        assert!(super::is_local_domain(&db_path, "other.test").unwrap());
        assert!(!super::is_local_domain(&db_path, "nope.test").unwrap());
        assert!(!super::is_local_domain(&db_path, "xample.com").unwrap());
        assert_eq!(
            super::local_domains(&db_path).unwrap(),
            vec![
                "example.com".to_string(),
                "forward.test".to_string(),
                "other.test".to_string()
            ]
        );
    }

    #[test]
    fn init_db_provisions_outbound_queue_columns() {
        let td = tempdir().expect("tempdir");
        let db_path = td.path().join("test.db");
        init_db(&db_path).expect("init db");

        let conn = Connection::open(&db_path).expect("open db");
        let mut stmt = conn
            .prepare("PRAGMA table_info(outbound_queue)")
            .expect("pragma");
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("query");
        let columns: Vec<String> = rows.map(|r| r.expect("column")).collect();

        assert!(columns.iter().any(|c| c == "priority"));
        assert!(columns.iter().any(|c| c == "max_attempts"));
    }

    #[test]
    fn tls_report_counters_from_older_versions_gain_the_policy() {
        let td = tempdir().expect("tempdir");
        let db_path = td.path().join("legacy.db");
        let legacy = Connection::open(&db_path).expect("open legacy db");
        legacy
            .execute_batch(
                "CREATE TABLE tlsrpt_counts (
                     day TEXT NOT NULL,
                     domain TEXT NOT NULL,
                     policy_type TEXT NOT NULL,
                     mx_host TEXT NOT NULL,
                     result TEXT NOT NULL,
                     count INTEGER NOT NULL,
                     info TEXT NOT NULL DEFAULT '',
                     PRIMARY KEY (day, domain, policy_type, mx_host, result)
                 ) WITHOUT ROWID;
                 INSERT INTO tlsrpt_counts VALUES
                     ('2026-10-03', 'example.com', 'sts', 'mx.example.com', '', 3, '');",
            )
            .expect("legacy schema");
        // The outbound worker may use the table before init_db has run.
        let mut rows = super::tlsrpt_rows(&db_path, "2026-10-03", "example.com").expect("rows");
        assert_eq!((rows[0].count, rows[0].policy.as_str()), (3, ""));
        rows[0].policy = "mode: enforce".into();
        super::add_tlsrpt_counts(&db_path, &rows).expect("add");
        init_db(&db_path).expect("migrate schema");
        init_db(&db_path).expect("migrating twice changes nothing");
        let rows = super::tlsrpt_rows(&db_path, "2026-10-03", "example.com").expect("rows");
        assert_eq!(
            (rows[0].count, rows[0].policy.as_str()),
            (6, "mode: enforce")
        );
    }

    #[test]
    fn mailbox_quota_migrates_and_survives_credential_updates() {
        let td = tempdir().expect("tempdir");
        let db_path = td.path().join("legacy.db");
        let conn = Connection::open(&db_path).expect("open legacy db");
        conn.execute_batch(
            "CREATE TABLE mailboxes(
                address TEXT PRIMARY KEY,
                password_hash TEXT,
                maildir TEXT,
                created_at INTEGER,
                uidvalidity INTEGER,
                scram TEXT
            );",
        )
        .expect("legacy schema");
        drop(conn);

        init_db(&db_path).expect("migrate schema");
        add_mailbox(
            &db_path,
            "user@example.test",
            Some("plain:first"),
            None,
            None,
        )
        .expect("add mailbox");
        set_mailbox_quota(&db_path, "user@example.test", Some(1_048_576)).expect("set quota");
        add_mailbox(
            &db_path,
            "user@example.test",
            Some("plain:second"),
            None,
            None,
        )
        .expect("update credentials");

        let mailbox = get_mailbox(&db_path, "user@example.test")
            .expect("lookup")
            .expect("mailbox");
        assert_eq!(mailbox.password_hash.as_deref(), Some("plain:second"));
        assert_eq!(mailbox.quota_bytes, Some(1_048_576));
        set_mailbox_quota(&db_path, "user@example.test", None).expect("clear quota");
        assert_eq!(
            get_mailbox(&db_path, "user@example.test")
                .unwrap()
                .unwrap()
                .quota_bytes,
            None
        );
    }

    /// A row as no program here makes one.
    fn old_row(db: &std::path::Path, table: &str, address: &str, value: &str) {
        let column = if table == "aliases" {
            "targets"
        } else {
            "maildir"
        };
        crate::sqlite_pool::connection(db)
            .unwrap()
            .execute(
                &format!("INSERT INTO {table} (address, {column}) VALUES (?1, ?2)"),
                [address, value],
            )
            .unwrap();
    }

    #[test]
    fn addresses_here_are_found_in_any_case() {
        let td = tempdir().unwrap();
        let db = td.path().join("test.db");
        init_db(&db).unwrap();
        // Made in lower case, whatever was typed.
        add_mailbox(&db, "Bob@Here.test", None, None, None).unwrap();
        add_mailbox(&db, "b_b@here.test", None, None, None).unwrap();
        add_alias(
            &db,
            "Sales@here.test",
            &["Bob@here.test", "Al.Far@Far.test"],
        )
        .unwrap();
        for given in [
            "bob@here.test",
            "Bob@here.test",
            "BOB@HERE.TEST",
            "bOb",
            "BOB",
        ] {
            let found = match given.contains('@') {
                true => get_mailbox(&db, given),
                false => find_mailbox_by_localpart(&db, given),
            };
            assert_eq!(found.unwrap().unwrap().address, "bob@here.test", "{given}");
        }
        // A name is no pattern.
        assert!(find_mailbox_by_localpart(&db, "b%").unwrap().is_none());
        assert!(find_mailbox_by_localpart(&db, "_ob").unwrap().is_none());
        assert_eq!(
            find_mailbox_by_localpart(&db, "B_B")
                .unwrap()
                .unwrap()
                .address,
            "b_b@here.test"
        );
        // Another server's part of an address is kept.
        assert_eq!(
            get_alias_targets(&db, "SALES@here.test").unwrap().unwrap(),
            ["Bob@here.test", "Al.Far@far.test"]
        );
        let given = vec!["BOB@here.test".into(), "Al.Far@far.test".into(), "x".into()];
        assert_eq!(
            as_stored(&db, given).unwrap(),
            ["bob@here.test", "Al.Far@far.test", "x"]
        );
        let own = sender_addresses(&db, "BOB@here.test").unwrap();
        assert_eq!(own, ["bob@here.test", "sales@here.test"]);
        assert!(is_own_address(&db, &own, "SALES@here.test").unwrap());
        assert!(!is_own_address(&db, &own, "b_b@here.test").unwrap());
        // Only ASCII letters have two forms here.
        add_mailbox(&db, "Jörg@here.test", None, None, None).unwrap();
        assert!(mailbox_exists(&db, "JöRG@here.test").unwrap());
        assert!(!mailbox_exists(&db, "JÖRG@here.test").unwrap());
    }

    #[test]
    fn a_second_address_in_other_case_is_not_made() {
        let td = tempdir().unwrap();
        let db = td.path().join("test.db");
        init_db(&db).unwrap();
        let create = |address: &str| {
            create_mailbox(&db, address, &StoredPassword::default(), "m", None).unwrap()
        };
        assert!(create("bob@here.test"));
        assert!(!create("BOB@here.test"));
        old_row(&db, "mailboxes", "Ann@here.test", "");
        assert!(!create("ann@here.test"));
        old_row(&db, "aliases", "Info@here.test", "[]");
        add_alias(&db, "info@here.test", &["bob@here.test"]).unwrap();
        old_row(&db, "aliases", "Abuse@here.test", "[]");
        assert_eq!(
            add_role_addresses(&db, "here.test", "Bob@here.test").unwrap(),
            ["postmaster@here.test"]
        );
        let bob = || vec!["bob@here.test".to_string()];
        assert_eq!(
            list_aliases(&db).unwrap(),
            [
                ("Abuse@here.test".to_string(), vec![]),
                ("Info@here.test".to_string(), bob()),
                ("postmaster@here.test".to_string(), bob()),
            ]
        );
        remove_alias(&db, "INFO@here.test").unwrap();
        assert_eq!(get_alias_targets(&db, "Info@here.test").unwrap(), None);
    }

    #[test]
    fn of_rows_that_differ_in_case_only_the_one_written_out_is_meant() {
        let td = tempdir().unwrap();
        let db = td.path().join("test.db");
        init_db(&db).unwrap();
        for address in [
            "bob@here.test",
            "Bob@here.test",
            "Eve@here.test",
            "EVE@here.test",
        ] {
            old_row(&db, "mailboxes", address, "");
        }
        let named = |address: &str| mailbox_address(&db, address).unwrap();
        for (given, stored) in [
            ("bob@here.test", Some("bob@here.test")),
            ("Bob@here.test", Some("Bob@here.test")),
            ("BOB@here.test", Some("bob@here.test")),
            ("EVE@here.test", Some("EVE@here.test")),
            // Either could be meant, so neither is.
            ("eve@here.test", None),
        ] {
            assert_eq!(named(given).as_deref(), stored, "{given}");
        }
        assert!(add_mailbox(&db, "eve@here.test", None, None, None).is_err());
        assert_eq!(
            find_mailbox_by_localpart(&db, "Bob")
                .unwrap()
                .unwrap()
                .address,
            "Bob@here.test"
        );
        // An alias written out comes before a mailbox in another case.
        old_row(&db, "aliases", "BOB@here.test", r#"["EVE@here.test"]"#);
        assert_eq!(named("BOB@here.test"), None);
        assert!(get_alias_targets(&db, "BOB@here.test").unwrap().is_some());
        assert_eq!(get_alias_targets(&db, "bob@here.test").unwrap(), None);
        // What delivers to one is no address of the other.
        add_alias(&db, "team@here.test", &["Bob@here.test"]).unwrap();
        assert_eq!(
            sender_addresses(&db, "bob@here.test").unwrap(),
            ["bob@here.test"]
        );
        let own = sender_addresses(&db, "Bob@here.test").unwrap();
        assert_eq!(own, ["Bob@here.test", "team@here.test"]);
        assert!(!is_own_address(&db, &own, "bob@here.test").unwrap());
        // Nor are filters, replies and changes.
        let reply = VacationResponse {
            enabled: true,
            ..Default::default()
        };
        set_vacation_response(&db, "Bob@here.test", &reply).unwrap();
        assert!(get_vacation_response(&db, "Bob@here.test").unwrap().enabled);
        assert!(!get_vacation_response(&db, "bob@here.test").unwrap().enabled);
        set_mailbox_quota(&db, "Bob@here.test", Some(7)).unwrap();
        assert_eq!(
            get_mailbox(&db, "bob@here.test")
                .unwrap()
                .unwrap()
                .quota_bytes,
            None
        );
        remove_mailbox(&db, "Bob@here.test").unwrap();
        let left: Vec<_> = list_mailboxes(&db)
            .unwrap()
            .into_iter()
            .map(|m| m.address)
            .collect();
        assert_eq!(left, ["EVE@here.test", "Eve@here.test", "bob@here.test"]);
    }

    #[test]
    fn identity_boundaries_canonicalize_idn_domains() {
        let td = tempdir().expect("tempdir");
        let db_path = td.path().join("test.db");
        init_db(&db_path).unwrap();
        add_mailbox(&db_path, "User@BÜCHER.example", None, None, None).unwrap();
        assert_eq!(
            get_mailbox(&db_path, "User@xn--bcher-kva.example")
                .unwrap()
                .unwrap()
                .address,
            "user@xn--bcher-kva.example"
        );
        add_alias(&db_path, "team@BÜCHER.example", &["User@BÜCHER.example"]).unwrap();
        assert_eq!(
            get_alias_targets(&db_path, "team@xn--bcher-kva.example")
                .unwrap()
                .unwrap(),
            ["User@xn--bcher-kva.example"]
        );
        set_catchall(&db_path, "BÜCHER.example", "User@BÜCHER.example").unwrap();
        assert_eq!(
            get_catchall(&db_path, "xn--bcher-kva.example")
                .unwrap()
                .as_deref(),
            Some("User@xn--bcher-kva.example")
        );
    }
}
