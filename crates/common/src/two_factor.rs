//! Two-factor sign-in and app passwords.
//!
//! - **TOTP** (RFC 6238: HMAC-SHA1, 30-second steps, 6 digits), the codes
//!   authenticator apps show. A code is accepted one step either side of
//!   now, and never twice (the last step used is stored).
//! - **Recovery codes**: ten one-time codes made when 2FA is turned on,
//!   stored as SHA-256 digests.
//! - **App passwords**: random per-device passwords for mail apps (IMAP,
//!   SMTP, POP3, ManageSieve, CalDAV/CardDAV, JMAP). They carry about 80
//!   bits of entropy, so a SHA-256 digest is stored and looked up directly;
//!   a slow password hash would have to be run once per app password on
//!   every login.
//!
//! With 2FA on, the account's main password is accepted only by webmail
//! (with a code); mail apps must use an app password, and SCRAM, whose
//! verifier comes from the main password, is not offered for the account
//! (see `db::get_mailbox`).
//!
//! The tables live in the accounts database next to `mailboxes`.

use std::path::Path;

use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::sqlite_pool::{Brief, is_locked};

pub const STEP_SECONDS: i64 = 30;
pub const RECOVERY_CODES: usize = 10;
const SECRET_BYTES: usize = 20;
/// At most this many app passwords per account.
pub const MAX_APP_PASSWORDS: usize = 50;

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS two_factor (
        account TEXT PRIMARY KEY,
        secret TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0,
        last_step INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS recovery_codes (
        account TEXT NOT NULL,
        digest TEXT NOT NULL,
        used_at INTEGER,
        PRIMARY KEY (account, digest)
    );
    CREATE TABLE IF NOT EXISTS app_passwords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account TEXT NOT NULL,
        name TEXT NOT NULL,
        digest TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS app_passwords_account ON app_passwords(account);
    CREATE TABLE IF NOT EXISTS sign_in_failures (
        account TEXT NOT NULL,
        kind TEXT NOT NULL,
        failures INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (account, kind)
    );
    CREATE TABLE IF NOT EXISTS two_factor_required (
        domain TEXT PRIMARY KEY
    );
    CREATE TABLE IF NOT EXISTS access_revocations (
        account TEXT PRIMARY KEY,
        count INTEGER NOT NULL
    );
";

/// Failed checks in a row before a check is locked for an account...
pub const MAX_FAILURES: i64 = 5;
/// ...and for how long. Per account, so spreading guesses over many
/// addresses or a stolen session does not help.
pub const LOCKOUT_SECONDS: i64 = 15 * 60;

/// What is being guessed: a 2FA code, or the password when webmail asks
/// for it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Code,
    Password,
}

impl Check {
    fn as_str(self) -> &'static str {
        match self {
            Check::Code => "code",
            Check::Password => "password",
        }
    }
}

/// Seconds until `check` may be tried again for `account`, if it is locked.
pub fn locked_for(
    db: &Path,
    account: &(impl Holder + ?Sized),
    check: Check,
) -> Result<Option<i64>> {
    let account = account.key(db)?;
    let conn = open(db)?;
    let until: Option<i64> = conn
        .query_row(
            "SELECT locked_until FROM sign_in_failures WHERE account = ?1 AND kind = ?2",
            params![account, check.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(until.map(|until| until - now()).filter(|left| *left > 0))
}

/// Take one of the account's tries before checking, so that tries made at
/// the same moment count too: the seconds left when `check` is locked, or
/// `None` to go ahead. After [`MAX_FAILURES`] without a pass it is locked.
pub fn reserve(db: &Path, account: &(impl Holder + ?Sized), check: Check) -> Result<Option<i64>> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let (failures, until): (i64, i64) = tx
        .query_row(
            "SELECT failures, locked_until FROM sign_in_failures WHERE account = ?1 AND kind = ?2",
            params![account, check.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or_default();
    let left = until - now();
    if left > 0 {
        return Ok(Some(left));
    }
    let (failures, until) = if failures + 1 >= MAX_FAILURES {
        (0, now() + LOCKOUT_SECONDS)
    } else {
        (failures + 1, 0)
    };
    tx.execute(
        "INSERT INTO sign_in_failures (account, kind, failures, locked_until) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(account, kind) DO UPDATE
             SET failures = excluded.failures, locked_until = excluded.locked_until",
        params![account, check.as_str(), failures, until],
    )?;
    tx.commit()?;
    Ok(None)
}

/// A passed check clears the count.
pub fn record_success(db: &Path, account: &(impl Holder + ?Sized), check: Check) -> Result<()> {
    let account = account.key(db)?;
    clear_failures(&*open(db)?, &account, check)
}

fn clear_failures(conn: &Connection, account: &str, check: Check) -> Result<()> {
    conn.execute(
        "DELETE FROM sign_in_failures WHERE account = ?1 AND kind = ?2",
        params![account, check.as_str()],
    )?;
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The accounts database (owner-only, pooled like every other opener).
fn open(path: &Path) -> Result<crate::sqlite_pool::SqliteConnection> {
    let conn = crate::sqlite_pool::connection(path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

/// Whose sign-in a function here is about: a mailbox, named by its address,
/// or the admin console's [`Admin`]. They are different types, so no text
/// someone sends as an address ever means the administrator.
pub trait Holder {
    /// What the rows in the database `db` are filed under.
    fn key(&self, db: &Path) -> Result<String>;
}

impl Holder for str {
    fn key(&self, db: &Path) -> Result<String> {
        crate::domain::canonicalize_mailbox_address(self)?;
        crate::db::account_key_at(db, self)
    }
}

impl Holder for String {
    fn key(&self, db: &Path) -> Result<String> {
        self.as_str().key(db)
    }
}

/// The administrator of the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admin;

/// Not an address, so no mailbox is filed under it.
pub(crate) const ADMIN_KEY: &str = "admin console";

impl Holder for Admin {
    fn key(&self, _: &Path) -> Result<String> {
        Ok(ADMIN_KEY.to_string())
    }
}

/// Forget the administrator's second factor, app passwords and counts. Run
/// inside the transaction that makes a new admin account.
pub(crate) fn forget_admin(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    for table in [
        "two_factor",
        "recovery_codes",
        "app_passwords",
        "sign_in_failures",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE account = ?1"),
            params![ADMIN_KEY],
        )?;
    }
    Ok(())
}

pub(crate) fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// TOTP

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding, as authenticator apps take secrets.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            out.push(BASE32[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let value = BASE32
            .iter()
            .position(|&b| b as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            out.push((buffer >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// The code for one time step (RFC 4226 dynamic truncation, 6 digits).
pub fn code_at(secret: &[u8], step: i64) -> u32 {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let value = (u32::from(hash[offset] & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    value % 1_000_000
}

/// The step a code matches, one step either side of `at` (clock drift).
fn matching_step(secret: &[u8], code: &str, at: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let wanted: u32 = code.parse().ok()?;
    let current = at.div_euclid(STEP_SECONDS);
    (current - 1..=current + 1).find(|&step| {
        // Compared in constant time, like every secret here.
        let expected = format!("{:06}", code_at(secret, step));
        constant_eq(expected.as_bytes(), format!("{wanted:06}").as_bytes())
    })
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The `otpauth://` URI authenticator apps scan.
pub fn provisioning_uri(account: &str, secret: &str, issuer: &str) -> String {
    let enc = |text: &str| {
        text.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30",
        enc(issuer),
        enc(account),
        enc(issuer)
    )
}

// ---------------------------------------------------------------------------
// Enrolment and checks

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub enabled: bool,
    pub since: Option<i64>,
    /// Recovery codes not used yet.
    pub recovery_left: usize,
}

pub fn status(db: &Path, account: &(impl Holder + ?Sized)) -> Result<Status> {
    let account = account.key(db)?;
    let conn = open(db)?;
    let row: Option<(bool, i64)> = conn
        .query_row(
            "SELECT enabled, created_at FROM two_factor WHERE account = ?1",
            params![account],
            |row| Ok((row.get::<_, i64>(0)? != 0, row.get(1)?)),
        )
        .optional()?;
    let left: i64 = conn.query_row(
        "SELECT COUNT(*) FROM recovery_codes WHERE account = ?1 AND used_at IS NULL",
        params![account],
        |row| row.get(0),
    )?;
    Ok(Status {
        enabled: row.is_some_and(|(enabled, _)| enabled),
        since: row.filter(|(enabled, _)| *enabled).map(|(_, at)| at),
        recovery_left: left as usize,
    })
}

/// The enabled TOTP secret (base32), if 2FA is on. `account` is as it is
/// stored, here and in the functions that take a connection.
pub fn enabled_secret(conn: &Connection, account: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT secret FROM two_factor WHERE account = ?1 AND enabled = 1",
            params![account],
            |row| row.get(0),
        )
        .optional()?)
}

/// [`enabled_secret`] for the database at `db`.
pub fn secret_of(db: &Path, account: &(impl Holder + ?Sized)) -> Result<Option<String>> {
    enabled_secret(&*open(db)?, &account.key(db)?)
}

/// Start turning 2FA on: a new secret (base32) that is not enabled until a
/// code from it is confirmed. Refused while 2FA is on.
pub fn begin(db: &Path, account: &(impl Holder + ?Sized)) -> Result<String> {
    let account = account.key(db)?;
    let conn = open(db)?;
    if enabled_secret(&conn, &account)?.is_some() {
        bail!("two-factor sign-in is already on");
    }
    let secret = base32_encode(&rand::random::<[u8; SECRET_BYTES]>());
    conn.execute(
        "INSERT INTO two_factor (account, secret, enabled, last_step, created_at) VALUES (?1, ?2, 0, 0, ?3)
         ON CONFLICT(account) DO UPDATE SET secret = excluded.secret, enabled = 0, last_step = 0,
             created_at = excluded.created_at",
        params![account, secret, now()],
    )?;
    Ok(secret)
}

/// Turn 2FA on with a code from the pending secret; the new recovery codes
/// (shown once), or `None` when the code is wrong.
pub fn confirm(
    db: &Path,
    account: &(impl Holder + ?Sized),
    code: &str,
) -> Result<Option<Vec<String>>> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction()?;
    let Some(secret): Option<String> = tx
        .query_row(
            "SELECT secret FROM two_factor WHERE account = ?1 AND enabled = 0",
            params![account],
            |row| row.get(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let Some(step) = base32_decode(&secret).and_then(|key| matching_step(&key, code, now())) else {
        return Ok(None);
    };
    tx.execute(
        "UPDATE two_factor SET enabled = 1, last_step = ?2, created_at = ?3 WHERE account = ?1",
        params![account, step, now()],
    )?;
    let codes = replace_recovery_codes(&tx, &account)?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(Some(codes))
}

fn new_recovery_code() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let pick = |_| ALPHABET[rand::random::<usize>() % ALPHABET.len()] as char;
    let first: String = (0..5).map(pick).collect();
    let second: String = (0..5).map(pick).collect();
    format!("{first}-{second}")
}

fn replace_recovery_codes(conn: &Connection, account: &str) -> Result<Vec<String>> {
    conn.execute(
        "DELETE FROM recovery_codes WHERE account = ?1",
        params![account],
    )?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
    for code in &codes {
        conn.execute(
            "INSERT INTO recovery_codes (account, digest) VALUES (?1, ?2)",
            params![account, digest(code)],
        )?;
    }
    Ok(codes)
}

/// Whether `code` (from the app, or an unused recovery code) passes for an
/// account with 2FA on; a passing code cannot be used again.
pub fn verify(db: &Path, account: &(impl Holder + ?Sized), code: &str) -> Result<bool> {
    // Locked after too many wrong codes, whatever is tried.
    if reserve(db, account, Check::Code)?.is_some() {
        return Ok(false);
    }
    verify_code(db, account, code)
}

/// Spend `code` and clear the count of failures, both or neither: a code used
/// up by a sign-in that failed after all could not be tried again.
fn verify_code(db: &Path, account: &(impl Holder + ?Sized), code: &str) -> Result<bool> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let row: Option<(String, i64)> = tx
        .query_row(
            "SELECT secret, last_step FROM two_factor WHERE account = ?1 AND enabled = 1",
            params![account],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((secret, last_step)) = row else {
        return Ok(false);
    };
    if let Some(step) = base32_decode(&secret).and_then(|key| matching_step(&key, code, now())) {
        if step <= last_step {
            return Ok(false);
        }
        tx.execute(
            "UPDATE two_factor SET last_step = ?2 WHERE account = ?1",
            params![account, step],
        )?;
        clear_failures(&tx, &account, Check::Code)?;
        tx.commit()?;
        return Ok(true);
    }
    let normalized = code.trim().to_ascii_lowercase();
    let used = tx.execute(
        "UPDATE recovery_codes SET used_at = ?3 WHERE account = ?1 AND digest = ?2 AND used_at IS NULL",
        params![account, digest(&normalized), now()],
    )?;
    if used == 1 {
        clear_failures(&tx, &account, Check::Code)?;
    }
    tx.commit()?;
    Ok(used == 1)
}

/// New recovery codes, the old ones no longer valid.
pub fn regenerate_recovery_codes(
    db: &Path,
    account: &(impl Holder + ?Sized),
) -> Result<Vec<String>> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction()?;
    let codes = replace_recovery_codes(&tx, &account)?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(codes)
}

/// Turn 2FA off (the user, after a code and their password, or an admin).
pub fn disable(db: &Path, account: &(impl Holder + ?Sized)) -> Result<bool> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let removed = tx.execute(
        "DELETE FROM two_factor WHERE account = ?1",
        params![account],
    )?;
    tx.execute(
        "DELETE FROM recovery_codes WHERE account = ?1",
        params![account],
    )?;
    if removed == 0 {
        crate::activity::note_unchanged();
    }
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(removed > 0)
}

// ---------------------------------------------------------------------------
// App passwords

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AppPassword {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// A new app password: four groups of four lowercase letters (about 75
/// bits), easy to type on a phone.
fn new_app_password() -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    (0..4)
        .map(|_| {
            (0..4)
                .map(|_| LETTERS[rand::random::<usize>() % LETTERS.len()] as char)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// What a typed app password is compared as: lowercase, without spaces or
/// dashes (clients and users add either).
fn normalize_app_password(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// Make an app password called `name`; the password, shown once.
pub fn create_app_password(
    db: &Path,
    account: &(impl Holder + ?Sized),
    name: &str,
) -> Result<(AppPassword, String)> {
    let account = account.key(db)?;
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.contains(['\r', '\n']) {
        bail!("give the app password a short name");
    }
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM app_passwords WHERE account = ?1",
        params![account],
        |row| row.get(0),
    )?;
    if count as usize >= MAX_APP_PASSWORDS {
        bail!("at most {MAX_APP_PASSWORDS} app passwords");
    }
    let password = new_app_password();
    let created = now();
    tx.execute(
        "INSERT INTO app_passwords (account, name, digest, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            account,
            name,
            digest(&normalize_app_password(&password)),
            created
        ],
    )?;
    let id = tx.last_insert_rowid();
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok((
        AppPassword {
            id,
            name: name.to_string(),
            created_at: created,
            last_used_at: None,
        },
        password,
    ))
}

pub fn app_passwords(db: &Path, account: &(impl Holder + ?Sized)) -> Result<Vec<AppPassword>> {
    let account = account.key(db)?;
    let conn = open(db)?;
    let mut stmt = conn.prepare(
        "SELECT id, name, created_at, last_used_at FROM app_passwords WHERE account = ?1 ORDER BY created_at, id",
    )?;
    let rows = stmt.query_map(params![account], |row| {
        Ok(AppPassword {
            id: row.get(0)?,
            name: row.get(1)?,
            created_at: row.get(2)?,
            last_used_at: row.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn revoke_app_password(db: &Path, account: &(impl Holder + ?Sized), id: i64) -> Result<bool> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let removed = tx.execute(
        "DELETE FROM app_passwords WHERE account = ?1 AND id = ?2",
        params![account, id],
    )?;
    if removed > 0 {
        note_revocation(&tx, &account)?;
        crate::activity::write_in(&tx)?;
    }
    tx.commit()?;
    Ok(removed == 1)
}

/// Remove all of the account's app passwords; how many there were.
pub fn revoke_app_passwords(db: &Path, account: &(impl Holder + ?Sized)) -> Result<usize> {
    let account = account.key(db)?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let removed = tx.execute(
        "DELETE FROM app_passwords WHERE account = ?1",
        params![account],
    )?;
    note_revocation(&tx, &account)?;
    tx.commit()?;
    Ok(removed)
}

/// Count that access to `account` was taken away, by removing an app
/// password or the account. The count outlives the account, so what was
/// signed in to it is not signed in to a later one with the same address.
pub(crate) fn note_revocation(conn: &Connection, account: &str) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT INTO access_revocations (account, count) VALUES (?1, 1)
         ON CONFLICT(account) DO UPDATE SET count = count + 1",
        params![account],
    )?;
    Ok(())
}

/// How often access to `account` has been taken away. A database from
/// before the table existed has no count.
pub(crate) fn revocations(conn: &Connection, account: &str) -> Result<i64> {
    let count = conn
        .query_row(
            "SELECT count FROM access_revocations WHERE account = ?1",
            params![account],
            |row| row.get(0),
        )
        .optional();
    match count {
        Ok(count) => Ok(count.unwrap_or(0)),
        Err(error) if error.to_string().contains("no such table") => Ok(0),
        Err(error) => Err(error.into()),
    }
}

/// [`crate::db::Mailbox::access_stamp`] of `account` now, or `None` without
/// such an account.
pub fn access_stamp(db: &Path, account: &str) -> Result<Option<String>> {
    Ok(crate::db::get_mailbox(db, account)?.map(|mailbox| mailbox.access_stamp()))
}

/// Whether `password` is one of the account's app passwords (and note its
/// use). The digest is looked up, so this costs one query however many
/// app passwords there are.
pub fn check_app_password(
    db: &Path,
    account: &(impl Holder + ?Sized),
    password: &str,
) -> Result<bool> {
    let normalized = normalize_app_password(password);
    // App passwords are 16 letters; anything else is not one.
    if normalized.len() != 16 || !normalized.bytes().all(|b| b.is_ascii_lowercase()) {
        return Ok(false);
    }
    let account = account.key(db)?;
    let digest = digest(&normalized);
    let conn = open(db)?;
    let known = conn
        .prepare_cached("SELECT 1 FROM app_passwords WHERE account = ?1 AND digest = ?2")?
        .exists(params![account, digest])?;
    if known {
        // A password is not wrong because its use cannot be noted right now.
        let noted = Brief::new(conn)?.execute(
            "UPDATE app_passwords SET last_used_at = ?3 WHERE account = ?1 AND digest = ?2",
            params![account, digest, now()],
        );
        if let Err(error) = noted
            && !is_locked(&error)
        {
            return Err(error.into());
        }
    }
    Ok(known)
}

/// How a mail app's password for `account` fares, before any main-password
/// check: an app password signs in; with 2FA on nothing else does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolPassword {
    AppPassword,
    /// 2FA is on and this is not an app password: refuse.
    Refused,
    /// No app password matched and 2FA is off: check the main password.
    CheckMain,
}

pub fn protocol_password(
    db: &Path,
    account: &(impl Holder + ?Sized),
    password: &str,
) -> Result<ProtocolPassword> {
    if check_app_password(db, account, password)? {
        return Ok(ProtocolPassword::AppPassword);
    }
    let conn = open(db)?;
    Ok(if enabled_secret(&conn, &account.key(db)?)?.is_some() {
        ProtocolPassword::Refused
    } else {
        ProtocolPassword::CheckMain
    })
}

// ---------------------------------------------------------------------------
// Domain policy

/// Require (or stop requiring) 2FA for every account in `domain`. Users
/// without it are asked to set it up in webmail before anything else; their
/// mail apps keep working until they do.
pub fn set_required(db: &Path, domain: &str, required: bool) -> Result<()> {
    let domain = crate::domain::canonicalize_domain(domain.trim())?;
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let changed = if required {
        tx.execute(
            "INSERT OR IGNORE INTO two_factor_required (domain) VALUES (?1)",
            params![domain],
        )?
    } else {
        tx.execute(
            "DELETE FROM two_factor_required WHERE domain = ?1",
            params![domain],
        )?
    };
    if changed == 0 {
        crate::activity::note_unchanged();
    }
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

pub fn required_domains(db: &Path) -> Result<Vec<String>> {
    let conn = open(db)?;
    let mut stmt = conn.prepare("SELECT domain FROM two_factor_required ORDER BY domain")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Whether `account` must set up 2FA before using webmail: its domain
/// requires it and it is not on yet.
pub fn setup_required(db: &Path, account: &(impl Holder + ?Sized)) -> Result<bool> {
    let account = account.key(db)?;
    let Some((_, domain)) = account.rsplit_once('@') else {
        return Ok(false);
    };
    let conn = open(db)?;
    let required: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM two_factor_required WHERE domain = ?1)",
        params![domain],
        |row| row.get(0),
    )?;
    Ok(required && enabled_secret(&conn, &account)?.is_none())
}

/// App passwords per account, for the admin console.
pub fn app_password_counts(db: &Path) -> Result<std::collections::HashMap<String, usize>> {
    let conn = open(db)?;
    let mut stmt = conn.prepare("SELECT account, COUNT(*) FROM app_passwords GROUP BY account")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as usize))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_rfc_6238() {
        // RFC 6238 appendix B, SHA-1 key; the 8-digit values end in these 6.
        let key = b"12345678901234567890";
        for (time, expected) in [
            (59, 287_082),
            (1_111_111_109, 81_804),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
        ] {
            assert_eq!(code_at(key, time / STEP_SECONDS), expected, "{time}");
        }
        assert_eq!(base32_decode(&base32_encode(key)).unwrap(), key);
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(matching_step(key, "287082", 59), Some(1));
        assert_eq!(
            matching_step(key, "287 082", 59 + 30),
            Some(1),
            "a step late"
        );
        assert_eq!(matching_step(key, "287082", 59 + 90), None, "too late");
        assert_eq!(matching_step(key, "28708", 59), None);
    }

    #[test]
    fn enrolment_codes_and_app_passwords() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("accounts.sqlite");
        let me = "User@Example.test";
        assert!(!status(&db, me).unwrap().enabled);
        assert_eq!(
            protocol_password(&db, me, "main").unwrap(),
            ProtocolPassword::CheckMain
        );

        let secret = begin(&db, me).unwrap();
        let key = base32_decode(&secret).unwrap();
        assert_eq!(confirm(&db, me, "000000").unwrap(), None, "wrong code");
        assert!(!status(&db, me).unwrap().enabled);
        let code = format!("{:06}", code_at(&key, now() / STEP_SECONDS));
        let recovery = confirm(&db, me, &code).unwrap().unwrap();
        assert_eq!(recovery.len(), RECOVERY_CODES);
        assert!(status(&db, me).unwrap().enabled);
        assert!(begin(&db, me).is_err(), "already on");

        // The confirming code is spent; a recovery code works once.
        assert!(!verify(&db, me, &code).unwrap());
        assert!(verify(&db, me, &recovery[0].to_uppercase()).unwrap());
        assert!(!verify(&db, me, &recovery[0]).unwrap());
        assert_eq!(status(&db, me).unwrap().recovery_left, RECOVERY_CODES - 1);
        let fresh = regenerate_recovery_codes(&db, me).unwrap();
        assert!(
            !verify(&db, me, &recovery[1]).unwrap(),
            "old codes are gone"
        );
        assert!(verify(&db, me, &fresh[0]).unwrap());

        // With 2FA on, only app passwords sign mail apps in.
        assert_eq!(
            protocol_password(&db, me, "main").unwrap(),
            ProtocolPassword::Refused
        );
        let (made, password) = create_app_password(&db, me, "Phone").unwrap();
        assert_eq!(password.len(), 19);
        let typed = password.to_uppercase().replace('-', " ");
        assert_eq!(
            protocol_password(&db, me, &typed).unwrap(),
            ProtocolPassword::AppPassword
        );
        assert!(app_passwords(&db, me).unwrap()[0].last_used_at.is_some());
        assert!(!check_app_password(&db, "other@example.test", &password).unwrap());
        assert!(revoke_app_password(&db, me, made.id).unwrap());
        assert_eq!(
            protocol_password(&db, me, &password).unwrap(),
            ProtocolPassword::Refused
        );
        assert!(create_app_password(&db, me, " ").is_err());

        // Wrong codes in a row lock the account's code checks for a while.
        let key = base32_decode(
            &enabled_secret(&open(&db).unwrap(), "user@example.test")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!verify(&db, me, "000000").unwrap());
        }
        assert!(locked_for(&db, me, Check::Code).unwrap().is_some());
        let good = format!("{:06}", code_at(&key, now() / STEP_SECONDS + 1));
        assert!(
            !verify(&db, me, &good).unwrap(),
            "even a right code while locked"
        );
        open(&db)
            .unwrap()
            .execute("UPDATE sign_in_failures SET locked_until = 0", [])
            .unwrap();
        assert!(verify(&db, me, &good).unwrap());
        // A domain policy asks the unenrolled to set it up.
        assert!(!setup_required(&db, me).unwrap(), "2FA is on");
        set_required(&db, "Example.TEST", true).unwrap();
        assert_eq!(required_domains(&db).unwrap(), ["example.test"]);
        assert!(!setup_required(&db, me).unwrap());
        assert!(setup_required(&db, "new@example.test").unwrap());
        assert!(!setup_required(&db, "new@other.test").unwrap());
        assert_eq!(
            app_password_counts(&db).unwrap().get("user@example.test"),
            None
        );
        set_required(&db, "example.test", false).unwrap();
        assert!(!setup_required(&db, "new@example.test").unwrap());

        assert!(disable(&db, me).unwrap());
        assert_eq!(
            protocol_password(&db, me, "main").unwrap(),
            ProtocolPassword::CheckMain
        );
        assert!(provisioning_uri("a b@x.test", "ABC", "rMail mail.x.test").starts_with(
            "otpauth://totp/rMail%20mail.x.test:a%20b@x.test?secret=ABC&issuer=rMail%20mail.x.test"
        ));
    }

    #[test]
    fn a_check_that_fails_uses_up_no_code() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("accounts.sqlite");
        crate::db::init_db(&db).unwrap();
        let account = "user@example.test";
        crate::db::add_mailbox(&db, account, Some("plain:x"), None, None).unwrap();
        let begun = begin(&db, account).unwrap();
        let key = base32_decode(&begun).unwrap();
        let app_code = |step: i64| format!("{:06}", code_at(&key, now() / STEP_SECONDS + step));
        let recovery = confirm(&db, account, &app_code(0)).unwrap().unwrap();
        // The count of failures cannot be cleared.
        let conn = open(&db).unwrap();
        let refuse = "CREATE TRIGGER refuse BEFORE DELETE ON sign_in_failures
                      BEGIN SELECT RAISE(ABORT, 'refused'); END";
        for code in [&recovery[0], &app_code(1)] {
            conn.execute_batch(refuse).unwrap();
            assert!(verify(&db, account, code).is_err());
            conn.execute_batch("DROP TRIGGER refuse").unwrap();
            assert!(verify(&db, account, code).unwrap(), "{code}");
            assert!(!verify(&db, account, code).unwrap(), "only once");
        }
    }
}
