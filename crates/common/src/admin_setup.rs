//! Creating the first admin account.
//!
//! While there is none, the admin console offers nothing but that, and only
//! to someone who can read the server's log or run `rmail_ctl`: a setup code
//! is made each time the console starts, and creating the account takes it.
//! Being able to connect is not enough, as any local user, container or web
//! page open in a browser on the machine may be.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::Value;

use crate::settings;

const USER_KEY: &str = "global.web_admin_user";
const HASH_KEY: &str = "global.web_admin_password_hash";
const CODE_KEY: &str = "internal.admin_setup_code";
const CODE_GROUPS: usize = 4;

/// Without letters and digits that look alike.
const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";

fn new_code() -> String {
    let groups: Vec<String> = (0..CODE_GROUPS)
        .map(|_| {
            let bytes: [u8; 4] = rand::random();
            bytes
                .iter()
                .map(|byte| ALPHABET[usize::from(byte % 32)] as char)
                .collect()
        })
        .collect();
    groups.join("-")
}

/// As typed or pasted: case, spaces and dashes do not matter.
fn normalized(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn has_admin(conn: &Connection) -> Result<bool> {
    Ok(settings::get_string(conn, USER_KEY)?.is_some()
        && settings::get_string(conn, HASH_KEY)?.is_some())
}

/// A new setup code when there is no admin account yet, for the console to
/// log when it starts. Earlier codes stop working.
pub fn start(conn: &mut Connection) -> Result<Option<String>> {
    // Nothing is written on most servers, so this waits for nobody there.
    if has_admin(conn)? && settings::get_string(conn, CODE_KEY)?.is_none() {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let code = (!has_admin(&tx)?).then(new_code);
    match &code {
        Some(code) => tx.execute(
            "INSERT INTO settings(key, value, updated_at) VALUES (?1, ?2, strftime('%s','now'))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![CODE_KEY, Value::from(code.as_str()).to_string()],
        )?,
        None => tx.execute("DELETE FROM settings WHERE key = ?1", params![CODE_KEY])?,
    };
    tx.commit()?;
    Ok(code)
}

/// The code in effect, for `rmail_ctl`: `None` once there is an admin
/// account, or before the console has been started.
pub fn code(conn: &Connection) -> Result<Option<String>> {
    if has_admin(conn)? {
        return Ok(None);
    }
    settings::get_string(conn, CODE_KEY)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Created,
    WrongCode,
    /// There is an admin account already.
    Done,
}

/// Create the first admin account with the setup `code`.
pub fn create(conn: &mut Connection, code: &str, user: &str, hash: &str) -> Result<Outcome> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if has_admin(&tx)? {
        return Ok(Outcome::Done);
    }
    let expected = settings::get_string(&tx, CODE_KEY)?.unwrap_or_default();
    let (expected, given) = (normalized(&expected), normalized(code));
    if expected.is_empty() || !crate::http::constant_time_eq(expected.as_bytes(), given.as_bytes())
    {
        return Ok(Outcome::WrongCode);
    }
    for (key, value) in credentials(user, hash) {
        match value {
            Some(value) => tx.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES (?1, ?2, strftime('%s','now'))
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![key, value.to_string()],
            )?,
            None => tx.execute("DELETE FROM settings WHERE key = ?1", params![key])?,
        };
    }
    // Nor does the new account take over an earlier one's second factor.
    crate::two_factor::forget_admin(&tx)?;
    tx.commit()?;
    Ok(Outcome::Created)
}

/// Give the admin account a new name and password. Its app passwords stop
/// working unless they are kept, as whoever knew the old password may have
/// made some; how many did.
pub fn change(db: &Path, user: &str, hash: &str, keep_app_passwords: bool) -> Result<usize> {
    let mut conn = settings::open(db)?;
    settings::write_raw(&mut conn, &credentials(user, hash))?;
    if keep_app_passwords {
        return Ok(0);
    }
    // After the change, so that the old password cannot make another.
    crate::two_factor::revoke_app_passwords(db, &crate::two_factor::Admin)
}

/// The settings that make up the admin account; storing them ends setup.
fn credentials(user: &str, hash: &str) -> BTreeMap<String, Option<Value>> {
    BTreeMap::from([
        (USER_KEY.to_string(), Some(Value::from(user))),
        (HASH_KEY.to_string(), Some(Value::from(hash))),
        (CODE_KEY.to_string(), None),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_admin_password_ends_app_passwords_unless_they_are_kept() {
        use crate::two_factor::{self, Admin};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let (_, script) = two_factor::create_app_password(&db, &Admin, "Script").unwrap();
        let works = || two_factor::check_app_password(&db, &Admin, &script).unwrap();
        assert_eq!(change(&db, "ann", "h1", true).unwrap(), 0);
        assert!(works());
        assert_eq!(change(&db, "ann", "h2", false).unwrap(), 1);
        assert!(!works());
        let conn = settings::open(&db).unwrap();
        let hash = settings::get_string(&conn, "global.web_admin_password_hash").unwrap();
        assert_eq!(hash.as_deref(), Some("h2"));
    }

    #[test]
    fn the_first_admin_needs_the_latest_code_and_there_is_only_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = settings::open(dir.path().join("rmail.db")).unwrap();
        // Nothing passes before a code exists, not even an empty one.
        assert_eq!(
            create(&mut conn, "", "eve", "h").unwrap(),
            Outcome::WrongCode
        );
        let old = start(&mut conn).unwrap().unwrap();
        let new = start(&mut conn).unwrap().unwrap();
        assert_ne!(old, new);
        assert_eq!(code(&conn).unwrap().as_deref(), Some(new.as_str()));
        for wrong in ["", "-", old.as_str()] {
            assert_eq!(
                create(&mut conn, wrong, "eve", "h").unwrap(),
                Outcome::WrongCode
            );
        }
        let typed = format!(" {} ", new.to_uppercase().replace('-', " "));
        assert_eq!(
            create(&mut conn, &typed, "ann", "h").unwrap(),
            Outcome::Created
        );
        assert_eq!(create(&mut conn, &new, "eve", "x").unwrap(), Outcome::Done);
        assert_eq!(
            settings::get_string(&conn, USER_KEY).unwrap().as_deref(),
            Some("ann")
        );
        assert_eq!(code(&conn).unwrap(), None);
        assert_eq!(start(&mut conn).unwrap(), None);
        assert_eq!(settings::get_string(&conn, CODE_KEY).unwrap(), None);
    }
}
