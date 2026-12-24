//! What is left to do in the mailbox once a message is out, or waits to be
//! sent: a copy goes to Sent, and the draft it was written as goes away.
//!
//! Nothing here can make sending fail any more. But the draft of an encrypted
//! message is readable, so it is not left behind without a word: while the
//! mailbox is in use this goes on in the background, and the user is told.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use rmail_common::draft_protection::{self, Noted};
use rmail_common::imap_state::{self, Listed};
use rmail_common::sqlite_pool::is_busy;
use rmail_common::{compose_store, folder_view, maildir};

use super::draft_choices::{self, Drafts};
use super::{Session, Shared, blocking};
use crate::busy;
use crate::outgoing::{keep_copy, mark_source, special_folder};

/// Seconds between the tries, together half an hour.
const RETRIES: [u64; 7] = [5, 15, 40, 60, 180, 600, 900];

/// The draft a message replaces.
#[derive(Clone)]
pub(super) struct OldDraft {
    pub uid: u64,
    pub uidvalidity: Option<u64>,
}

/// What was chosen for the draft that a window has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Chosen {
    /// It says so itself, or nothing is known.
    Here(Option<Noted>),
    /// By what is kept, for that one or, when it is gone or was replaced, for
    /// the one that came after it.
    Since(Option<Noted>),
}

impl OldDraft {
    /// What was chosen for it, whatever the window says; `message` is what the
    /// window makes of it. What cannot be known is unclear. A window that does
    /// not say what it knows is `silent`.
    pub(super) fn chosen(
        &self,
        drafts: Drafts,
        message: &[u8],
        silent: bool,
    ) -> anyhow::Result<Chosen> {
        let chosen = self.look_up(drafts, message, silent);
        Ok(match busy::optional(chosen)? {
            Some(Chosen::Since(None)) if silent => Chosen::Since(Some(Noted::Unclear)),
            Some(chosen) => chosen,
            None => Chosen::Since(Some(Noted::Unclear)),
        })
    }

    fn look_up(&self, drafts: Drafts, message: &[u8], silent: bool) -> anyhow::Result<Chosen> {
        let (root, domain, local) = (drafts.root, drafts.domain, drafts.local);
        let (folder, there) =
            folder_view::message_by_uid(root, domain, local, drafts.folder, self.uid)?;
        let same = self
            .uidvalidity
            .is_none_or(|seen| seen == folder.uidvalidity);
        if let Some(there) = there.filter(|there| same && !draft_choices::is_replaced(there)) {
            let bytes = maildir::read_message_file(&there.path)?;
            // What was found out the window may not know: when it began with
            // this draft, the one that it comes from could still be there.
            return Ok(match draft_choices::chosen_for(drafts, self.uid, &bytes)? {
                found @ Some(_) if draft_protection::noted(&bytes).is_none() => {
                    Chosen::Since(found)
                }
                said => Chosen::Here(said),
            });
        }
        let id = (self.uidvalidity, self.uid);
        let chosen = draft_choices::since(drafts, id, message, silent)?;
        Ok(Chosen::Since(chosen))
    }

    /// Delete it, with what is kept about it but how it was sent. It is no error
    /// when it is gone, or Drafts is another folder by now.
    pub(super) fn delete(&self, drafts: Drafts, sent_as: Option<Noted>) -> anyhow::Result<()> {
        let (root, domain, local) = (drafts.root, drafts.domain, drafts.local);
        let (folder, message) =
            folder_view::message_by_uid(root, domain, local, drafts.folder, self.uid)?;
        if self
            .uidvalidity
            .is_some_and(|seen| seen != folder.uidvalidity)
        {
            return Ok(());
        }
        let Some(message) = message else {
            return Ok(());
        };
        // Another program has put one in its place, which is still to be known.
        let id = (folder.uidvalidity, self.uid);
        let bytes = maildir::read_message_file(&message.path).unwrap_or_default();
        let is_replaced = draft_choices::is_replaced(&message);
        let kept = if is_replaced || bytes.is_empty() {
            Vec::new()
        } else {
            draft_choices::kept_for(drafts, id, &bytes).unwrap_or_default()
        };
        let listed = Listed {
            mailbox: drafts.folder,
            uidvalidity: Some(folder.uidvalidity),
            uids: &[self.uid],
        };
        match imap_state::delete_messages(root, domain, local, listed) {
            Err(error) if error.is::<imap_state::FolderReplaced>() => return Ok(()),
            deleted => deleted?,
        };
        // At worst another draft is taken for one that was to be protected.
        let _ = draft_choices::forget(drafts, &kept);
        if let Some(choice) = sent_as.filter(|_| !is_replaced) {
            let _ = draft_choices::sent(drafts, id, &bytes, choice);
        }
        Ok(())
    }
}

/// The message that was answered or forwarded.
#[derive(Clone)]
pub(super) struct Answered {
    pub folder: String,
    pub uid: u64,
    pub forwarded: bool,
}

/// What there is to do.
#[derive(Clone)]
pub(super) struct Rest {
    /// The message for Sent, with its Bcc.
    pub copy: Vec<u8>,
    pub draft: Option<OldDraft>,
    /// How the message was protected, as chosen.
    pub sent_as: Option<Noted>,
    /// The draft can be read, and what was sent cannot.
    pub encrypted: bool,
    pub recipients: Vec<String>,
    pub answered: Option<Answered>,
}

/// What became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Done {
    pub copied: bool,
    /// The draft is still there.
    pub draft_left: bool,
    /// It is tried again in the background.
    pub later: bool,
}

impl Rest {
    /// Do what can be done now. What is done is taken out; the error is why
    /// the rest is not.
    fn run(&mut self, state: &Shared, session: &Session) -> anyhow::Result<()> {
        let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
        let copied = self.keep_copy(root, session);
        match &copied {
            // Everything else would wait as long.
            Err(error) if is_busy(error) => return copied,
            // The draft is all there is of it, and as readable as the message.
            Err(_) if !self.encrypted => return copied,
            _ => {}
        }
        if let Some(draft) = &self.draft {
            let folder = special_folder(root, domain, local, "\\Drafts", "Drafts")?;
            let drafts = Drafts {
                root,
                domain,
                local,
                folder: &folder,
            };
            draft.delete(drafts, self.sent_as)?;
            self.draft = None;
        }
        // In a full mailbox there may be room for it now.
        copied.or_else(|_| self.keep_copy(root, session))
    }

    fn keep_copy(&mut self, root: &Path, session: &Session) -> anyhow::Result<()> {
        if !self.copy.is_empty() {
            keep_copy(root, &session.domain, &session.localpart, &self.copy)?;
            self.copy.clear();
        }
        Ok(())
    }

    /// Only for convenience, so it is not tried again.
    fn note(&self, state: &Shared, session: &Session) {
        let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
        let _ = compose_store::record_recipients(root, domain, local, &self.recipients);
        // Marking the original needs the write right in a shared folder.
        if let Some(answered) = &self.answered
            && let Ok(location) = super::locate(state, session, &answered.folder)
            && location.rights.contains(rmail_common::acl::Rights::WRITE)
        {
            let _ = mark_source(
                root,
                &location.domain,
                &location.localpart,
                &location.folder,
                answered.uid,
                answered.forwarded,
            );
        }
    }

    fn done(&self, later: bool) -> Done {
        Done {
            copied: self.copy.is_empty(),
            draft_left: self.draft.is_some(),
            later,
        }
    }
}

/// What is still being tried for messages that wait to be sent, by their id:
/// such a message can be taken back meanwhile. Locked while it is tried.
pub(super) type Waiting = Arc<Mutex<Option<Rest>>>;
static WAITING: LazyLock<Mutex<HashMap<String, Waiting>>> = LazyLock::new(Mutex::default);

/// What was not done yet for the message `id`, which may be taken back.
pub(super) fn waiting(id: &str) -> Option<Waiting> {
    lock(&WAITING).get(id).cloned()
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The account's database, as a file: another one is another account's, or of
/// another time.
fn database(state: &Shared, session: &Session) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let path = imap_state::state_db_path(&state.mail_root, &session.domain, &session.localpart);
    std::fs::metadata(path)
        .ok()
        .map(|file| (file.dev(), file.ino()))
}

/// Do it, or as much of it as is possible now. `held` is the message's id when
/// it waits to be sent.
pub(super) async fn tidy(state: Shared, session: Session, rest: Rest, held: Option<&str>) -> Done {
    let account = database(&state, &session);
    let (shared, who, mut now) = (state.clone(), session.clone(), rest.clone());
    let tried = blocking(move || {
        let result = now.run(&shared, &who);
        if !result.as_ref().is_err_and(is_busy) {
            now.note(&shared, &who);
        }
        Ok((now, result.err()))
    })
    .await;
    let (rest, error) = match tried {
        Ok((rest, None)) => return rest.done(false),
        Ok((rest, Some(error))) => (rest, error),
        Err(error) => (rest, error),
    };
    webmail_log!("warn", "sent_copy_failed", { "error": format!("{error:#}") });
    // With a full mailbox, say, it would not be different later.
    if !is_busy(&error) {
        return rest.done(false);
    }
    let done = rest.done(true);
    let waiting = Arc::new(Mutex::new(Some(rest)));
    let held = held.map(str::to_string);
    if let Some(id) = &held {
        lock(&WAITING).insert(id.clone(), waiting.clone());
    }
    tokio::spawn(async move {
        let mut settled = false;
        for seconds in RETRIES {
            tokio::time::sleep(pause(seconds)).await;
            let (state, session, waiting) = (state.clone(), session.clone(), waiting.clone());
            let finished = blocking(move || {
                if database(&state, &session) != account {
                    return Ok(true);
                }
                let mut waiting = lock(&waiting);
                let Some(rest) = waiting.as_mut() else {
                    return Ok(true);
                };
                match rest.run(&state, &session) {
                    Err(error) if is_busy(&error) => Ok(false),
                    result => {
                        if let Err(error) = result {
                            webmail_log!("warn", "sent_copy_failed", { "error": format!("{error:#}") });
                        }
                        rest.note(&state, &session);
                        *waiting = None;
                        Ok(true)
                    }
                }
            })
            .await;
            if finished.unwrap_or(true) {
                settled = true;
                break;
            }
        }
        if !settled {
            webmail_log!("warn", "sent_copy_given_up", { "address": session.address });
        }
        if let Some(id) = held {
            lock(&WAITING).remove(&id);
        }
    });
    done
}

#[cfg(not(test))]
fn pause(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// The tests hold a lock for longer than a request waits, not for minutes.
#[cfg(test)]
fn pause(_: u64) -> Duration {
    Duration::from_millis(500)
}
