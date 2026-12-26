//! Sign-ins of administrators that failed. Whoever guesses passwords makes as
//! many of them as they like, so they are counted in few entries instead of
//! having one each.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::params;

use super::{
    Actor, CREATED, Entry, Kind, Outcome, SIGNED_IN, Verb, Via, ensure_schema, insert,
    new_operation, now,
};
use crate::sqlite_pool::Brief;

/// One entry counts for this long; what comes later gets a new one.
const TOGETHER: i64 = 24 * 60 * 60;
/// Addresses that get an entry of their own, for each [`Failure`] and as long
/// as that. All others share one.
const MAX_ADDRESSES: usize = 20;

/// What was wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Failure {
    /// The name or the password.
    Password,
    /// The password was right, and the code of the second factor was not.
    Code,
    /// Somebody signed in gave the wrong password for a change that asks for it.
    Confirmation,
    /// The code that makes the first administrator.
    SetupCode,
}

impl Failure {
    /// Never with the name that was typed: people type passwords there.
    fn entry(self) -> Entry {
        let (action, verb, what) = match self {
            Failure::Password => ("sign_in.failed", SIGNED_IN, "with a wrong name or password"),
            Failure::Code => (
                "sign_in.code_failed",
                SIGNED_IN,
                "with the right password, but a wrong code",
            ),
            Failure::Confirmation => (
                "sign_in.confirmation_failed",
                Verb("Confirmed", "confirm"),
                "a change with a wrong password",
            ),
            Failure::SetupCode => (
                "sign_in.setup_code_failed",
                CREATED,
                "the first administrator with a wrong setup code",
            ),
        };
        Entry::new(Kind::SignIn, action, verb, what)
    }
}

type Key = (Failure, Option<IpAddr>, bool);

/// The entries that are being counted in. Kept in memory: after a restart
/// there are new ones.
#[derive(Default)]
pub struct FailedSignIns(Mutex<HashMap<Key, (i64, i64)>>);

impl FailedSignIns {
    /// Count one from `address`. Waits only briefly for the database: a sign-in
    /// is not held up by a server that is busy.
    pub fn note(&self, db: &Path, failure: Failure, address: Option<IpAddr>) -> anyhow::Result<()> {
        self.note_at(db, failure, address, now())
    }

    pub(super) fn note_at(
        &self,
        db: &Path,
        failure: Failure,
        address: Option<IpAddr>,
        now: i64,
    ) -> anyhow::Result<()> {
        let address = address.map(|address| address.to_canonical());
        let mut counting = self.0.lock().unwrap_or_else(|broken| broken.into_inner());
        counting.retain(|_, (_, since)| (0..TOGETHER).contains(&(now - *since)));
        let own = (failure, address, true);
        let known = counting.keys().filter(|key| key.0 == failure && key.2);
        let key = if counting.contains_key(&own) || known.count() < MAX_ADDRESSES {
            own
        } else {
            (failure, None, false)
        };
        let conn = Brief::open(db)?;
        if let Some((row, _)) = counting.get(&key)
            && conn.execute(
                "UPDATE activity SET times = times + 1, last_at = ?2 WHERE id = ?1",
                params![row, now],
            )? > 0
        {
            return Ok(());
        }
        ensure_schema(&conn)?;
        let mut entry = failure.entry();
        if !key.2 {
            entry.what.push_str(", from many addresses");
        }
        let actor = Actor::new("", Via::Console, key.1);
        let operation = new_operation();
        let row = insert(
            &conn,
            &entry,
            &actor,
            Outcome::Failed,
            None,
            &operation,
            now,
        )?;
        counting.insert(key, (row, now));
        Ok(())
    }
}
