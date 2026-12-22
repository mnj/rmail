//! Running the recipient's Sieve script: the account it asks about.

use std::path::PathBuf;

use anyhow::Result;
use bytes::Bytes;
use rmail_common::imap_state;
use rmail_sieve::{Error, Host, Message, Outcome, Script};

/// What a run needs, owned, so it can leave the async threads: scripts read
/// the mail store and may compare a lot of text.
pub(super) struct Filter {
    pub mail_root: PathBuf,
    pub domain: String,
    pub local: String,
    pub source: String,
    pub mail_from: String,
    pub rcpt: String,
}

impl Filter {
    /// Parse and run the script. An error means the message is delivered as
    /// if there were none.
    pub(super) async fn run(self, data: Bytes) -> Result<Outcome, Error> {
        tokio::task::spawn_blocking(move || {
            let message = Message::new(&data, &self.mail_from, &self.rcpt);
            Script::parse(&self.source)?.run_for(&message, &self)
        })
        .await
        .unwrap_or_else(|error| Err(Error::Host(error.to_string())))
    }
}

fn host_error(error: anyhow::Error) -> Error {
    Error::Host(format!("{error:#}"))
}

impl Host for Filter {
    fn mailbox_exists(&self, name: &str) -> Result<bool, Error> {
        // A name no mailbox can have is one that does not exist.
        if rmail_common::maildir::normalize_mailbox_name(name).is_err() {
            return Ok(false);
        }
        imap_state::folder_exists(&self.mail_root, &self.domain, &self.local, name)
            .map_err(host_error)
    }
}
