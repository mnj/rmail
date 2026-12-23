//! Running the recipient's Sieve script: the account it asks about.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use rmail_common::{imap_state, sieve_duplicates};
use rmail_sieve::{Error, Host, Message, Outcome, Script, TrackedId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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

/// Scripts that may run at once. One can keep a thread busy for seconds, and
/// tokio's blocking threads also serve DNS, files and the mail store.
const MAX_CONCURRENT_RUNS: usize = 16;
static RUNS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_RUNS);

/// Of those, for one account: its script must not hold up others' mail.
const MAX_ACCOUNT_RUNS: usize = 2;
/// The accounts whose scripts run or wait to.
static ACCOUNTS: LazyLock<Mutex<HashMap<String, Arc<Semaphore>>>> = LazyLock::new(Mutex::default);

/// How long a message waits to be filtered. Clients give up after some
/// minutes and send it again, to everyone; one that waited in vain is
/// delivered without its filter.
const MAX_WAIT: Duration = Duration::from_secs(10);
/// How long filtering one message for all its recipients may take.
pub(super) const MAX_FILTERING: Duration = Duration::from_secs(120);

/// One of an account's turns, or the wait for it.
struct Turn {
    account: String,
    permit: Option<OwnedSemaphorePermit>,
}

impl Turn {
    async fn take(account: &str) -> Self {
        let turns = lock(&ACCOUNTS)
            .entry(account.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_ACCOUNT_RUNS)))
            .clone();
        let mut turn = Self {
            account: account.to_string(),
            permit: None,
        };
        turn.permit = turns.acquire_owned().await.ok();
        turn
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut accounts = lock(&ACCOUNTS);
        self.permit = None;
        // Only the map holds it, so nobody runs or waits. New ones are
        // handed out under the same lock.
        if accounts
            .get(&self.account)
            .is_some_and(|turns| Arc::strong_count(turns) == 1)
        {
            accounts.remove(&self.account);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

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
    /// Parse and run the script, waiting for a turn no longer than `patience`.
    /// An error means the message is delivered as if there were none.
    pub(super) async fn run(self, data: Bytes, patience: Duration) -> Result<Outcome, Error> {
        // A timeout of nothing would still take a turn that is free.
        if patience.is_zero() {
            return Err(Error::Limit("filtering the message takes too long"));
        }
        let turn = async { (Turn::take(&self.rcpt).await, RUNS.acquire().await) };
        let Ok(turn) = tokio::time::timeout(patience.min(MAX_WAIT), turn).await else {
            return Err(Error::Limit("too many scripts are running"));
        };
        tokio::task::spawn_blocking(move || {
            // Held by the run itself: it goes on when the session is dropped.
            let _turn = turn;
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

    fn filter(rcpt: &str) -> Filter {
        Filter {
            db: String::new(),
            mail_root: PathBuf::new(),
            domain: String::new(),
            local: String::new(),
            source: "discard;".to_string(),
            mail_from: String::new(),
            rcpt: rcpt.to_string(),
            given: Vec::new(),
        }
    }

    /// An account that keeps its turns busy waits for itself, briefly, and
    /// others do not wait.
    #[tokio::test]
    async fn an_account_has_few_turns() {
        let (busy, other) = ("busy@turns.test", "other@turns.test");
        let taken = [Turn::take(busy).await, Turn::take(busy).await];
        let patience = Duration::from_millis(100);
        let data = Bytes::from_static(b"Subject: x\r\n\r\nb");
        assert!(matches!(
            filter(busy).run(data.clone(), patience).await,
            Err(Error::Limit(_))
        ));
        assert!(filter(other).run(data.clone(), MAX_WAIT).await.is_ok());
        drop(taken);
        assert!(matches!(
            filter(busy).run(data.clone(), Duration::ZERO).await,
            Err(Error::Limit(_))
        ));
        assert!(filter(busy).run(data, MAX_WAIT).await.is_ok());
        assert!(
            !lock(&ACCOUNTS)
                .keys()
                .any(|key| key.ends_with("@turns.test"))
        );
    }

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
