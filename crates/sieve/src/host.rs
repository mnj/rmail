//! What a script can ask about the account it runs for.

use chrono::{DateTime, FixedOffset, Local};

use crate::Error;

/// The account behind a run. The engine does no I/O of its own, so tests
/// that need the mail store go through this. An error ends the run, which
/// keeps the message.
pub trait Host {
    /// The time in the server's zone. Asked once per run, so a script sees
    /// one moment throughout (RFC 5260 section 5).
    fn now(&self) -> DateTime<FixedOffset> {
        Local::now().fixed_offset()
    }

    /// Whether the account has this mailbox and mail can be filed in it.
    fn mailbox_exists(&self, _name: &str) -> Result<bool, Error> {
        Ok(false)
    }

    /// The account's mailboxes with this special-use attribute, such as
    /// `\Junk` (RFC 8579), in an order that stays the same.
    fn mailboxes_for(&self, _special_use: &str) -> Result<Vec<String>, Error> {
        Ok(Vec::new())
    }

    /// Whether an earlier message had this ID (RFC 7352). The IDs of this one
    /// are in the outcome, to be remembered once it is delivered.
    fn seen_before(&self, _handle: &str, _id: &str) -> Result<bool, Error> {
        Ok(false)
    }
}

/// No account: nothing exists.
impl Host for () {}
