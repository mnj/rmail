//! What a script can ask about the account it runs for.

use crate::Error;

/// The account behind a run. The engine does no I/O of its own, so tests
/// that need the mail store go through this. An error ends the run, which
/// keeps the message.
pub trait Host {
    /// Whether the account has this mailbox and mail can be filed in it.
    fn mailbox_exists(&self, _name: &str) -> Result<bool, Error> {
        Ok(false)
    }
}

/// No account: nothing exists.
impl Host for () {}
