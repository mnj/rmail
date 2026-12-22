//! Running the recipient's Sieve script: the account it asks about.

use std::path::{Path, PathBuf};

use anyhow::Result;
use bytes::Bytes;
use rmail_common::{imap_state, sieve_duplicates};
use rmail_sieve::{Error, Host, Message, Outcome, Script, TrackedId};

/// Folders an account may have before scripts stop adding more. Folder names
/// can come from the message (`fileinto "lists.${1}"`), so whoever writes to
/// the account would otherwise decide how many there are.
const MAX_FOLDERS: usize = 1000;
const MAX_FOLDER_NAME_BYTES: usize = 255;

/// Create the folder `fileinto` names when it is missing. An error files the
/// message in the inbox.
pub(super) fn ensure_folder(
    root: &Path,
    domain: &str,
    local: &str,
    name: &str,
    special_use: Option<&str>,
) -> Result<()> {
    ensure_folder_within(MAX_FOLDERS, root, domain, local, name, special_use)
}

fn ensure_folder_within(
    max_folders: usize,
    root: &Path,
    domain: &str,
    local: &str,
    name: &str,
    special_use: Option<&str>,
) -> Result<()> {
    if imap_state::folder_exists(root, domain, local, name)? {
        return Ok(());
    }
    if name.len() > MAX_FOLDER_NAME_BYTES || name.contains(char::is_control) {
        anyhow::bail!("not a folder name");
    }
    if imap_state::list_folders(root, domain, local)?.len() >= max_folders {
        anyhow::bail!("the account has {max_folders} folders or more");
    }
    // An attribute no folder can be given is left out (RFC 8579 section 4).
    let special_use = special_use.filter(|attribute| {
        imap_state::CREATABLE_SPECIAL_USES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(attribute))
    });
    match imap_state::create_folder_with_special_use(root, domain, local, name, special_use) {
        // Another delivery made it first.
        Err(_) if imap_state::folder_exists(root, domain, local, name)? => Ok(()),
        created => created,
    }
}

/// Scripts that may run at once. One can keep a thread busy for a while, and
/// tokio's blocking threads also serve DNS, files and the mail store.
const MAX_CONCURRENT_RUNS: usize = 16;
static RUNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CONCURRENT_RUNS);

/// Remember the message IDs a script asked about, once its actions are done.
pub(super) async fn remember(db: String, account: String, ids: Vec<TrackedId>) -> Result<()> {
    tokio::task::spawn_blocking(move || sieve_duplicates::remember(Path::new(&db), &account, &ids))
        .await?
}

/// What a run needs, owned, so it can leave the async threads: scripts read
/// the mail store and may compare a lot of text.
pub(super) struct Filter {
    pub db: String,
    pub mail_root: PathBuf,
    pub domain: String,
    pub local: String,
    pub source: String,
    pub mail_from: String,
    pub rcpt: String,
    /// The RCPT addresses that led to `rcpt`.
    pub given: Vec<String>,
}

impl Filter {
    /// Parse and run the script. An error means the message is delivered as
    /// if there were none.
    pub(super) async fn run(self, data: Bytes) -> Result<Outcome, Error> {
        let permit = RUNS.acquire().await;
        tokio::task::spawn_blocking(move || {
            // Held by the run itself: it goes on when the session is dropped.
            let _permit = permit;
            let message = Message::new(&data, &self.mail_from, &self.rcpt)
                .with_given_recipients(self.given.clone());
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

    fn mailboxes_for(&self, special_use: &str) -> Result<Vec<String>, Error> {
        let folders = imap_state::list_folders(&self.mail_root, &self.domain, &self.local)
            .map_err(host_error)?;
        Ok(folders
            .into_iter()
            .filter(|folder| {
                folder
                    .special_use
                    .as_deref()
                    .is_some_and(|attribute| attribute.eq_ignore_ascii_case(special_use))
            })
            .map(|folder| folder.name)
            .collect())
    }

    fn seen_before(&self, handle: &str, id: &str) -> Result<bool, Error> {
        sieve_duplicates::seen(Path::new(&self.db), &self.rcpt, handle, id).map_err(host_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_stop_adding_folders_at_the_limit() {
        let td = tempfile::tempdir().unwrap();
        let has = imap_state::list_folders(td.path(), "example.test", "user")
            .unwrap()
            .len();
        let ensure = |name: &str| {
            ensure_folder_within(has + 2, td.path(), "example.test", "user", name, None)
        };
        ensure("One").unwrap();
        ensure("Two").unwrap();
        assert!(ensure("Three").is_err());
        // One that is there can still be used.
        ensure("One").unwrap();
        assert!(ensure(&"x".repeat(300)).is_err());
        assert!(ensure("a\nb").is_err());
    }
}
