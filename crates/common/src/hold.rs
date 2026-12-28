//! Scheduled sending: messages held until a release time (SMTP
//! FUTURERELEASE, RFC 4865; JMAP delayed send, RFC 8621 section 7).
//!
//! A held message is `<mail_root>/outbound/held/<id>.eml` with its envelope
//! in `<id>.json`, written last so a reader never sees half an entry. When
//! the time comes, the outbound worker hands it to the submission service
//! as the user who sent it (`local_submit`), so local and remote recipients,
//! rate limits, signing and filters are treated exactly as for mail sent
//! then. One recipient the service refuses does not keep the message from
//! the others: those it might take later are tried again for a while, and
//! for the rest a notice with the message goes to the sender's inbox. The
//! content is deleted only once every recipient or the sender has it; while
//! the notice cannot be delivered, webmail shows the message as not sent.
//!
//! Whoever sends, changes or takes back a message locks its `.eml` meanwhile
//! ([`Claim`]). The lock goes with the process that holds it, so nothing has
//! to be cleaned up after one that was killed.
//!
//! The `.json` is true at every moment. Just before the submission service
//! gets the end of the message, it is made to say that the message may have
//! been sent, and what it has to say once the service accepts it is written
//! next to it. So a crash loses neither the message nor the count of the
//! copies that may be out, and recording the outcome takes no more room on
//! the disk. A message that may have been sent is sent again only twice,
//! hours apart; then the sender is told.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::dav::order::About;
use crate::local_submit::{self, Refused, RefusedRecipient, Unconfirmed};
use crate::message_trace::{self, Facts, Outcome};
use crate::tracking::{self, TrackingEvent};

/// The longest a message may be held (RFC 4865 max-future-release-interval).
pub const MAX_HOLD_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Wait before retrying a release the submission service could not take. It
/// grows with the time spent trying, up to `MAX_RETRY_SECONDS`.
const RETRY_SECONDS: i64 = 5 * 60;
const MAX_RETRY_SECONDS: i64 = 60 * 60;
/// The wait when the service only had no room for the connection.
const BUSY_SECONDS: i64 = 45;
/// Whatever keeps the message from being sent becomes final after trying for
/// this long, so the sender hears of it.
const GIVE_UP_SECONDS: i64 = 2 * 24 * 60 * 60;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub id: String,
    /// The authenticated user the message is submitted as.
    pub user: String,
    pub mail_from: String,
    /// The recipients it is still to be sent to.
    pub recipients: Vec<String>,
    /// Unix time to release at.
    pub release_at: i64,
    /// The JMAP EmailSubmission this is, if any.
    #[serde(default)]
    pub submission_id: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// When the sender wanted it sent, once `release_at` is a retry.
    #[serde(default)]
    pub scheduled_for: Option<i64>,
    /// The last time it could not be sent to everyone.
    #[serde(default)]
    pub last_tried: Option<i64>,
    /// Seconds spent trying, without the time nobody tried.
    #[serde(default)]
    pub tried_for: i64,
    /// Some recipients have it; `recipients` are those still waiting.
    #[serde(default)]
    pub partly_sent: bool,
    /// How often the service got the message without confirming it.
    #[serde(default)]
    pub unconfirmed: u32,
    /// Recipients given up on, which the sender could not be told yet.
    #[serde(default)]
    pub unreported: Vec<Failed>,
    /// The message in the tracking history. [`hold`] starts one when it is
    /// empty.
    #[serde(default)]
    pub tracking_id: String,
    /// What it says about an event, if it is a scheduling message. It is not
    /// sent to those who were sent something newer in the meantime, and not
    /// before what else they are still to get about the event.
    #[serde(default)]
    pub about: Option<About>,
    /// How its author chose to protect it, for when it becomes a draft again
    /// (`crate::draft_protection`).
    #[serde(default)]
    pub draft_protection: Option<String>,
}

/// A recipient the message will not be sent to any more, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failed {
    pub address: String,
    pub reason: String,
    /// They might have it all the same.
    #[serde(default)]
    pub maybe_sent: bool,
}

/// What became of the recipients the service did not refuse one by one.
enum Rest {
    Sent,
    /// Nobody can say.
    Unconfirmed(String),
    Again {
        reason: String,
        busy: bool,
    },
    Failed(String),
}

impl Rest {
    /// For a message that was certainly not sent.
    fn of(error: &anyhow::Error) -> Self {
        let reason = format!("{error:#}");
        match error.downcast_ref::<Refused>() {
            Some(refused) if !refused.is_temporary() => Self::Failed(reason),
            refused => Self::Again {
                reason,
                busy: refused.is_some_and(Refused::is_busy),
            },
        }
    }
}

impl Held {
    /// Somebody has it, or might: too late to take it back.
    pub fn may_be_sent(&self) -> bool {
        self.partly_sent || self.unconfirmed > 0
    }

    fn is_due(&self, now: i64) -> bool {
        // A clock that was ahead for a while must not put off the next try
        // until then.
        let turned_back = |last: i64| last > now + MAX_RETRY_SECONDS;
        self.release_at <= now || self.last_tried.is_some_and(turned_back)
    }

    /// Nobody is left to send it to or to tell.
    fn is_done(&self) -> bool {
        self.recipients.is_empty() && self.unreported.is_empty()
    }

    /// What it is after an attempt at `now`, where `refused` are the
    /// recipients refused by name.
    fn after(&self, now: i64, refused: &[RefusedRecipient], rest: Rest) -> Self {
        let mut next = self.clone();
        next.scheduled_for.get_or_insert(self.release_at);
        // Only time in which it was tried as planned counts: after days
        // without a worker, or a leap of the clock, the first failure says
        // nothing about those days.
        let late = now - self.release_at;
        if let Some(last) = self.last_tried
            && (0..=MAX_RETRY_SECONDS).contains(&late)
        {
            next.tried_for += (now - last).max(0);
        }
        next.last_tried = Some(now);
        let give_up = next.tried_for >= GIVE_UP_SECONDS;
        let earlier = self.unconfirmed > 0;

        let mut waiting = Vec::new();
        next.last_error = refused.first().map(ToString::to_string);
        for recipient in refused {
            if recipient.is_temporary() && !give_up {
                waiting.push(recipient.address.clone());
            } else {
                next.unreported.push(Failed {
                    address: recipient.address.clone(),
                    reason: format!("{} {}", recipient.code, recipient.text),
                    maybe_sent: earlier,
                });
            }
        }
        let others: Vec<String> = self
            .recipients
            .iter()
            .filter(|address| !refused.iter().any(|refused| refused.address == **address))
            .cloned()
            .collect();
        let mut wait = next.tried_for.clamp(RETRY_SECONDS, MAX_RETRY_SECONDS);
        // Whether to try again for the others, and why not.
        let again = match rest {
            _ if others.is_empty() => None,
            Rest::Sent => {
                next.partly_sent = true;
                None
            }
            Rest::Unconfirmed(reason) => {
                next.unconfirmed += 1;
                let pause = unconfirmed_retry(next.unconfirmed);
                wait = wait.max(pause.unwrap_or(0));
                Some((pause.is_some() && !give_up, reason))
            }
            Rest::Again { reason, busy } => {
                if busy {
                    wait = BUSY_SECONDS;
                }
                Some((!give_up, reason))
            }
            Rest::Failed(reason) => Some((false, reason)),
        };
        if let Some((again, reason)) = again {
            next.last_error = Some(reason.clone());
            if again {
                waiting.extend(others);
            } else {
                let maybe_sent = next.unconfirmed > 0;
                next.unreported
                    .extend(others.into_iter().map(|address| Failed {
                        address,
                        reason: reason.clone(),
                        maybe_sent,
                    }));
            }
        }
        if waiting.is_empty() {
            // Only the notice is left, tried again when it cannot be stored.
            wait = MAX_RETRY_SECONDS;
        }
        next.release_at = now + wait;
        next.recipients = waiting;
        next
    }
}

/// How long to wait before sending again after the `count`th time the
/// service did not say whether it took the message; `None` when that was the
/// last. Each time may give the recipients another copy.
fn unconfirmed_retry(count: u32) -> Option<i64> {
    match count {
        1 => Some(60 * 60),
        2 => Some(6 * 60 * 60),
        _ => None,
    }
}

fn held_dir(mail_root: &Path) -> PathBuf {
    mail_root.join("outbound").join("held")
}

fn valid_id(id: &str) -> bool {
    id.len() == 25 && id.starts_with('H') && id[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The files of one held message.
#[derive(Debug, Clone)]
struct Files {
    eml: PathBuf,
    json: PathBuf,
}

impl Files {
    fn of(mail_root: &Path, id: &str) -> Result<Self> {
        if !valid_id(id) {
            anyhow::bail!("invalid held message id");
        }
        let dir = held_dir(mail_root);
        Ok(Self {
            eml: dir.join(format!("{id}.eml")),
            json: dir.join(format!("{id}.json")),
        })
    }

    /// The entry as it is to be once the service accepts the message.
    fn accepted(&self) -> PathBuf {
        self.json.with_extension("accepted")
    }

    /// The entry as it was before the service got the message.
    fn before(&self) -> PathBuf {
        self.json.with_extension("before")
    }

    fn exists(&self) -> bool {
        self.json.exists()
    }

    fn write(&self, held: &Held) -> Result<()> {
        write_atomic(&self.json, &serde_json::to_vec(held)?)?;
        self.stay_cancelled()
    }

    /// Put the entry `from` in place of the current one. Unlike a write this
    /// needs no room.
    fn replace_with(&self, from: &Path) -> Result<()> {
        std::fs::rename(from, &self.json)?;
        sync_dir(&self.json)?;
        self.stay_cancelled()
    }

    /// [`cancel`] waits for nobody. When it came while the entry was being
    /// written, the message is gone, and the entry has to go too.
    fn stay_cancelled(&self) -> Result<()> {
        if self.eml.exists() {
            Ok(())
        } else {
            self.remove()
        }
    }

    /// The entry goes first: without it the rest is nothing.
    fn remove(&self) -> Result<()> {
        remove_if_there(&self.json)?;
        for rest in [self.accepted(), self.before(), self.eml.clone()] {
            let _ = std::fs::remove_file(rest);
        }
        sync_dir(&self.json)
    }
}

/// False when there was none.
fn remove_if_there(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

/// Make the names in the directory of `path` survive a power cut.
fn sync_dir(path: &Path) -> Result<()> {
    let dir = path.parent().context("no directory")?;
    File::open(dir)?
        .sync_all()
        .with_context(|| format!("syncing {}", dir.display()))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Hold `data` for release at `held.release_at`; fills in and returns the id.
pub fn hold(mail_root: &Path, mut held: Held, data: &[u8]) -> Result<Held> {
    if held.recipients.is_empty() {
        anyhow::bail!("a held message needs recipients");
    }
    if data.is_empty() {
        anyhow::bail!("a held message needs content");
    }
    held.id = format!("H{:024x}", rand::random::<u128>() >> 32);
    let submitted = !held.tracking_id.is_empty();
    if !submitted {
        held.tracking_id = tracking::new_tracking_id("message");
    }
    std::fs::create_dir_all(held_dir(mail_root))?;
    let files = Files::of(mail_root, &held.id)?;
    let stored = write_atomic(&files.eml, data)
        .and_then(|()| write_atomic(&files.json, &serde_json::to_vec(&held)?));
    if let Err(error) = stored {
        let _ = files.remove();
        return Err(error);
    }
    // The submission service writes the history of what it takes itself.
    if !submitted {
        for recipient in &held.recipients {
            let facts = Facts {
                sender: Some(held.mail_from.clone()),
                header_id: message_trace::header_id(data),
                user: Some(held.user.clone()),
                due_at: Some(held.release_at),
                ..Facts::of(recipient, Outcome::Held)
            };
            note(mail_root, &held, "held", facts, None);
        }
    }
    Ok(held)
}

/// Add a step to the history of `held`.
fn note(mail_root: &Path, held: &Held, phase: &str, facts: Facts, reason: Option<String>) {
    // Held by an earlier version.
    if held.tracking_id.is_empty() {
        return;
    }
    let mut event = TrackingEvent::about("hold", &held.tracking_id, "message", phase, facts);
    event.detail = reason;
    tracking::note(mail_root, event);
}

/// Nobody who is still waiting for `held` gets it any more.
fn note_cancelled(mail_root: &Path, held: &Held, phase: &str) {
    let facts = Facts {
        outcome: Some(Outcome::Cancelled),
        ..Default::default()
    };
    note(mail_root, held, phase, facts, None);
}

/// What an attempt to send `before`, which is `after` now, came to.
fn note_attempt(mail_root: &Path, before: &Held, after: &Held) {
    let waiting = |address: &String| after.recipients.contains(address);
    let failed = |address: &String| after.unreported.iter().any(|one| one.address == *address);
    for one in after
        .unreported
        .iter()
        .filter(|one| before.recipients.contains(&one.address))
    {
        let facts = Facts::of(&one.address, Outcome::Bounced);
        note(
            mail_root,
            before,
            "release_failed",
            facts,
            Some(one.reason.clone()),
        );
    }
    for address in &after.recipients {
        let facts = Facts {
            due_at: Some(after.release_at),
            ..Facts::of(address, Outcome::Held)
        };
        note(
            mail_root,
            before,
            "release_delayed",
            facts,
            after.last_error.clone(),
        );
    }
    for address in before
        .recipients
        .iter()
        .filter(|address| !waiting(address) && !failed(address))
    {
        let facts = Facts::of(address, Outcome::Forwarded);
        note(mail_root, before, "released", facts, None);
    }
}

/// Write a file so that it has the old content or the new one, also after a
/// power cut.
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    // `<id>.eml.tmp`, `<id>.json.tmp`: one temp file per target.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let write = || -> Result<()> {
        let mut file = File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        sync_dir(path)
    };
    write().map_err(|error| {
        let _ = std::fs::remove_file(&tmp);
        error.context(format!("writing {}", path.display()))
    })
}

/// The held message `id`, unless it is sent or gone.
pub fn get(mail_root: &Path, id: &str) -> Result<Option<Held>> {
    match std::fs::read(Files::of(mail_root, id)?.json) {
        Ok(text) => Ok(Some(serde_json::from_slice(&text)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Remove a held message, whatever has become of it and whoever is at work on
/// it; false when it is gone already. A sender who changed their mind is for
/// [`take_back`].
pub fn cancel(mail_root: &Path, id: &str) -> Result<bool> {
    let files = Files::of(mail_root, id)?;
    let held = get(mail_root, id).ok().flatten();
    // A worker that is about to hand it over finds the entry gone and stops.
    let was_there = remove_if_there(&files.json)?;
    files.remove()?;
    // One that was writing the entry just then may have put it back before
    // the message went; after that it removes the entry itself.
    remove_if_there(&files.json)?;
    if let Some(held) = held.filter(|_| was_there) {
        note_cancelled(mail_root, &held, "held_removed");
    }
    Ok(was_there)
}

/// The result of [`Claim::take`].
#[derive(Debug)]
pub enum Taken {
    Claimed(Box<Claim>),
    /// Someone else has it: it is being sent, or taken back.
    Busy,
    /// It is sent, cancelled, or never was.
    Gone,
}

/// A held message nobody else can send, change or take back meanwhile: what
/// is decided on it holds. Dropping it ends that, and so does the end of the
/// process.
#[derive(Debug)]
pub struct Claim {
    pub held: Held,
    /// The message; empty when it is missing.
    pub data: Vec<u8>,
    files: Files,
    _lock: Lock,
}

/// The lock on an open file. Closing the file would end it too, but not
/// while a program being started still has its copy of the descriptor.
#[derive(Debug)]
struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor we own.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl Claim {
    pub fn take(mail_root: &Path, id: &str) -> Result<Taken> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let files = Files::of(mail_root, id)?;
        if !files.exists() {
            return Ok(Taken::Gone);
        }
        // Created when it is missing: the sender has to be told, and by one.
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&files.eml)
            .with_context(|| format!("opening {}", files.eml.display()))?;
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(Taken::Busy);
            }
            return Err(error).with_context(|| format!("locking {}", files.eml.display()));
        }
        let lock = Lock(lock);
        // Whoever had it before may have removed the file just locked.
        let current = std::fs::metadata(&files.eml).ok().map(|file| file.ino());
        if current != Some(lock.0.metadata()?.ino()) {
            return Ok(Taken::Gone);
        }
        // Read only now: what it said before may be out of date.
        let Some(held) = get(mail_root, id)? else {
            files.remove()?;
            return Ok(Taken::Gone);
        };
        let data = std::fs::read(&files.eml)?;
        let claim = Self {
            held,
            data,
            files,
            _lock: lock,
        };
        // Left by a worker that was killed.
        claim.tidy();
        Ok(Taken::Claimed(Box::new(claim)))
    }

    /// Drop what was prepared for an outcome that is settled.
    fn tidy(&self) {
        for file in [self.files.accepted(), self.files.before()] {
            let _ = std::fs::remove_file(file);
        }
    }

    /// An outcome is prepared and not settled.
    fn is_open(&self) -> bool {
        self.files.accepted().exists() || self.files.before().exists()
    }

    /// Delete it: it is sent, or the sender has it back.
    pub fn remove(self) -> Result<()> {
        self.files.remove()
    }

    /// Change the entry, or delete it when that leaves nothing to do. One
    /// that was cancelled meanwhile stays so.
    fn save(&mut self, held: Held) -> Result<()> {
        if held.is_done() || !self.files.exists() {
            self.files.remove()?;
        } else {
            self.files.write(&held)?;
        }
        self.held = held;
        Ok(())
    }

    /// Record that the service is getting the message now, which is as good
    /// as sent until it answers. What the answer may call for is written
    /// too, while there is room and nothing has happened yet.
    fn hand_over(&mut self, accepted: &Held, unconfirmed: Held) -> Result<()> {
        let (json, before) = (&self.files.json, self.files.before());
        if !accepted.is_done() {
            write_atomic(&self.files.accepted(), &serde_json::to_vec(accepted)?)?;
        }
        remove_if_there(&before)?;
        std::fs::hard_link(json, &before)
            .or_else(|_| std::fs::copy(json, &before).map(|_| ()))
            .with_context(|| format!("keeping {}", json.display()))?;
        self.save(unconfirmed)?;
        if !self.files.exists() {
            anyhow::bail!("cancelled");
        }
        Ok(())
    }

    /// Recipients of a scheduling message who were sent something newer about
    /// the event in the meantime.
    fn outdated(&self, conn: &rusqlite::Connection) -> Result<Vec<String>> {
        let mut outdated = Vec::new();
        if let Some(about) = &self.held.about {
            for recipient in &self.held.recipients {
                if about.is_outdated(conn, recipient)? {
                    outdated.push(recipient.clone());
                }
            }
        }
        Ok(outdated)
    }

    /// Do not send it to `recipients` any more.
    fn leave_out(&mut self, mail_root: &Path, recipients: &[String]) -> Result<()> {
        let mut held = self.held.clone();
        held.recipients.retain(|one| !recipients.contains(one));
        self.save(held)?;
        for address in recipients {
            let facts = Facts::of(address, Outcome::Cancelled);
            note(mail_root, &self.held, "superseded", facts, None);
        }
        Ok(())
    }

    /// The service accepted it.
    fn accept(&mut self, accepted: &Held) -> Result<()> {
        if accepted.is_done() || !self.files.exists() {
            self.files.remove()?;
        } else if self.files.accepted().exists() {
            self.files.replace_with(&self.files.accepted())?;
        }
        self.tidy();
        self.held = accepted.clone();
        Ok(())
    }

    /// The service refused it: it was not sent after all.
    fn refuse(&mut self, next: Held) -> Result<()> {
        if self.files.exists() && self.files.before().exists() {
            self.files.replace_with(&self.files.before())?;
        }
        self.tidy();
        self.save(next)
    }
}

/// Cancel a held message unless somebody may have it already; false when it
/// is too late.
pub fn take_back(mail_root: &Path, id: &str) -> Result<bool> {
    match Claim::take(mail_root, id)? {
        Taken::Claimed(claim) if !claim.held.may_be_sent() => {
            let held = claim.held.clone();
            claim.remove()?;
            note_cancelled(mail_root, &held, "taken_back");
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// What became of the scheduling messages `user` had waiting about an event
/// when something newer is sent about it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Earlier {
    /// Those who would have heard of the event from one that is now withdrawn,
    /// for the first time.
    pub never_heard: HashSet<String>,
    /// Those whose withdrawn message was not the first they would have had.
    pub withdrawn: HashSet<String>,
    /// Those who still get one, or are getting it just now.
    pub waiting: HashSet<String>,
}

/// Withdraw what `user` has waiting about the event `uid` from everyone who was
/// sent something newer. `conn` is the user's database, which knows that.
pub fn withdraw_outdated(
    mail_root: &Path,
    user: &str,
    conn: &rusqlite::Connection,
    uid: &str,
) -> Result<Earlier> {
    let mut earlier = Earlier::default();
    for held in about(mail_root, user, uid)? {
        let mut claim = match Claim::take(mail_root, &held.id)? {
            Taken::Claimed(claim) => claim,
            // The worker looks again before the next attempt.
            Taken::Busy => {
                earlier.waiting.extend(held.recipients);
                continue;
            }
            Taken::Gone => continue,
        };
        let outdated = claim.outdated(conn)?;
        let held = claim.held.clone();
        if !outdated.is_empty() {
            claim.leave_out(mail_root, &outdated)?;
        }
        let first = held.about.map(|about| about.first).unwrap_or_default();
        for recipient in held.recipients {
            if !outdated.contains(&recipient) {
                earlier.waiting.insert(recipient);
            } else if held.unconfirmed == 0 && first.contains(&recipient) {
                earlier.never_heard.insert(recipient);
            } else {
                earlier.withdrawn.insert(recipient);
            }
        }
    }
    Ok(earlier)
}

/// The scheduling messages about the event `uid` that `user` has waiting.
pub fn about(mail_root: &Path, user: &str, uid: &str) -> Result<Vec<Held>> {
    let mut held = waiting_for(mail_root, user)?;
    held.retain(|held| held.about.as_ref().is_some_and(|about| about.uid == uid));
    Ok(held)
}

/// Whether a scheduling message is still to be sent as it is, just before that.
enum Turn {
    Now,
    /// Nobody is left who needs it.
    Withdrawn,
    /// Something older about the event goes first.
    Later,
}

fn turn(mail_root: &Path, claim: &mut Claim) -> Result<Turn> {
    let Some(about_it) = claim.held.about.clone() else {
        return Ok(Turn::Now);
    };
    let user = claim.held.user.clone();
    let Some((local, domain)) = user.split_once('@') else {
        return Ok(Turn::Now);
    };
    if !has_mailbox(mail_root, &user) {
        return Ok(Turn::Now);
    }
    let conn = crate::jmap::store::open(mail_root, domain, local)?;
    let outdated = claim.outdated(&conn)?;
    if !outdated.is_empty() {
        claim.leave_out(mail_root, &outdated)?;
        if claim.held.recipients.is_empty() {
            return Ok(Turn::Withdrawn);
        }
    }
    for other in about(mail_root, &user, &about_it.uid)? {
        let older = other
            .about
            .as_ref()
            .is_some_and(|other| other.older_than(&about_it));
        // One that may be there already is only repeated, hours later.
        if !older || other.unconfirmed > 0 {
            continue;
        }
        for recipient in &other.recipients {
            let both = claim.held.recipients.contains(recipient);
            if both
                && let Some(about) = &other.about
                && !about.is_outdated(&conn, recipient)?
            {
                return Ok(Turn::Later);
            }
        }
    }
    Ok(Turn::Now)
}

/// Entries a stopped worker of an earlier version was sending, which had
/// them renamed to `<id>.sending`. Nobody knows how far it got.
pub fn recover(mail_root: &Path) -> Result<usize> {
    recover_at(mail_root, now())
}

fn recover_at(mail_root: &Path, now: i64) -> Result<usize> {
    let mut recovered = 0;
    for path in files_with(mail_root, "sending")? {
        let json = path.with_extension("json");
        if !json.exists() {
            let Ok(held) = serde_json::from_slice::<Held>(&std::fs::read(&path)?) else {
                // Named like the others, so that it is reported like them.
                std::fs::rename(&path, &json)?;
                continue;
            };
            let reason = "the server stopped while it was sending the message".to_string();
            let next = held.after(now, &[], Rest::Unconfirmed(reason));
            write_atomic(&json, &serde_json::to_vec(&next)?)?;
            recovered += 1;
        }
        std::fs::remove_file(&path)?;
    }
    Ok(recovered)
}

fn files_with(mail_root: &Path, extension: &str) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(held_dir(mail_root)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|found| found == extension))
        .collect())
}

/// How many messages `user` has waiting (to bound what one user can hold).
pub fn count_for(mail_root: &Path, user: &str) -> Result<usize> {
    Ok(waiting_for(mail_root, user)?.len())
}

/// The messages `user` has waiting, soonest first.
pub fn waiting_for(mail_root: &Path, user: &str) -> Result<Vec<Held>> {
    let mut held = list(mail_root)?.0;
    held.retain(|held| held.user == user);
    Ok(held)
}

/// The content of the held message `id`, if it is still waiting.
pub fn message(mail_root: &Path, id: &str) -> Result<Option<Vec<u8>>> {
    match std::fs::read(Files::of(mail_root, id)?.eml) {
        Ok(data) => Ok(Some(data)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// How far the headers of a waiting message are read for its Message-ID.
const HEADERS_READ: u64 = 64 * 1024;

/// When each message of `user` that nobody can have yet is to be sent, by its
/// Message-ID without the brackets.
pub fn planned(mail_root: &Path, user: &str) -> Result<HashMap<String, i64>> {
    let mut planned = HashMap::new();
    for held in waiting_for(mail_root, user)? {
        if held.may_be_sent() {
            continue;
        }
        let mut start = Vec::new();
        match File::open(Files::of(mail_root, &held.id)?.eml) {
            Ok(file) => file.take(HEADERS_READ).read_to_end(&mut start)?,
            // Sent or cancelled meanwhile.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if let Some(id) = crate::jmap::store::summarize(&start).message_id {
            planned.insert(id, held.scheduled_for.unwrap_or(held.release_at));
        }
    }
    Ok(planned)
}

/// The most messages one user may have waiting. The submission caps apply
/// when they are released; this keeps a user from piling up a backlog.
pub const MAX_HELD_PER_USER: usize = 200;

/// Held messages whose time has come.
pub fn due(mail_root: &Path, at: i64) -> Result<Vec<Held>> {
    let mut held = list(mail_root)?.0;
    held.retain(|held| held.is_due(at));
    Ok(held)
}

/// All held messages, soonest first, and the entries that cannot be read.
fn list(mail_root: &Path) -> Result<(Vec<Held>, Vec<PathBuf>)> {
    let (mut held, mut damaged) = (Vec::new(), Vec::new());
    for path in files_with(mail_root, "json")? {
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            // Sent or cancelled since the directory was read.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                damaged.push(path);
                continue;
            }
        };
        match serde_json::from_slice::<Held>(&text) {
            Ok(entry)
                if valid_id(&entry.id)
                    && path.file_stem().is_some_and(|stem| *stem == *entry.id) =>
            {
                held.push(entry);
            }
            _ => damaged.push(path),
        }
    }
    held.sort_by_key(|held| held.release_at);
    Ok((held, damaged))
}

/// Mark a JMAP submission as sent once its message is released.
fn finish_submission(mail_root: &Path, held: &Held) {
    let (Some(submission), Some((local, domain))) =
        (&held.submission_id, held.user.split_once('@'))
    else {
        return;
    };
    let finished = (|| -> Result<()> {
        let conn = crate::jmap::store::open(mail_root, domain, local)?;
        let changed = conn.execute(
            "UPDATE jmap_submissions SET undo_status = 'final'
             WHERE id = ?1 AND undo_status = 'pending'",
            rusqlite::params![submission],
        )?;
        if changed > 0 {
            crate::jmap::store::log_change(&conn, "EmailSubmission", submission, false, false)?;
        }
        Ok(())
    })();
    if let Err(error) = finished {
        crate::structured_log!("warn", "outbound", "held_submission_update_failed", {
            "submission": submission,
            "error": format!("{error:#}"),
        });
    }
}

/// Tell the sender in their inbox which recipients a scheduled message was
/// not sent to, with the message attached.
fn notify_refusal(mail_root: &Path, held: &Held, data: &[u8]) -> Result<()> {
    let (local, domain) = held
        .user
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("invalid user {:?}", held.user))?;
    if !has_mailbox(mail_root, &held.user) {
        // Delivering would create one.
        anyhow::bail!("{} has no mailbox", held.user);
    }
    // What became of the recipients that are not listed, if there are any.
    let others = match (held.partly_sent, held.recipients.is_empty()) {
        (false, true) => "",
        (true, true) => "The other recipients were sent the message.\r\n\r\n",
        (_, false) => {
            "For other recipients the server is still trying. You will hear about those it \
             cannot reach.\r\n\r\n"
        }
    };
    let release =
        chrono::DateTime::from_timestamp(held.scheduled_for.unwrap_or(held.release_at), 0)
            .map(|at| at.to_rfc2822())
            .unwrap_or_default();
    let list: String = held
        .unreported
        .iter()
        .map(|failed| format!("  {}: {}\r\n", failed.address, failed.reason))
        .collect();
    let not_sent = if held.unreported.iter().any(|failed| failed.maybe_sent) {
        "may not have been sent"
    } else {
        "was not sent"
    };
    let boundary = format!("=_held_{:032x}", rand::random::<u128>());
    let mut notice = format!(
        "From: Mail Delivery System <postmaster@{domain}>\r\nTo: {user}\r\n\
         Subject: Scheduled message {subject}{to_all}\r\nDate: {date}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n\
         Your message scheduled for {release} {not_sent} to:\r\n\r\n{list}\r\n\
         {others}{attached}\r\n",
        user = held.user,
        subject = not_sent.trim_start_matches("was "),
        to_all = if others.is_empty() {
            ""
        } else {
            " to everyone"
        },
        date = chrono::Utc::now().to_rfc2822(),
        attached = if data.is_empty() {
            "The message itself is lost, so it cannot be attached.\r\n"
        } else {
            "The message is attached.\r\n"
        },
    )
    .into_bytes();
    if !data.is_empty() {
        notice.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: message/rfc822\r\n\
                 Content-Transfer-Encoding: 8bit\r\nContent-Disposition: attachment\r\n\r\n"
            )
            .as_bytes(),
        );
        notice.extend_from_slice(data);
    }
    notice.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    crate::imap_state::deliver_message(mail_root, domain, local, &notice).map(|_| ())
}

fn has_mailbox(mail_root: &Path, user: &str) -> bool {
    user.split_once('@').is_some_and(|(local, domain)| {
        crate::imap_state::account_maildir(mail_root, domain, local).is_dir()
    })
}

/// How long a worker that is told to stop waits for messages it is handing
/// over. `TimeoutStopSec` of `rmail_outbound.service` is a little longer.
pub const STOP_GRACE: Duration = Duration::from_secs(80);
const PASS_INTERVAL: Duration = Duration::from_secs(15);
/// Messages handed over at once, at most one of each user.
const HANDOVERS: usize = 4;
/// After this long a handover makes room for another. The service is on this
/// host and mostly answers at once, but may take minutes when it is stuck on
/// one user's mail, which the others should not wait for.
const SLOW_AFTER: Duration = Duration::from_secs(30);
/// Handovers that may do so at a time.
const SLOW_HANDOVERS: usize = 32;
/// Messages of one user in a pass. The rest wait for the next, behind what
/// others have waiting.
const PER_USER_IN_PASS: usize = 5;
/// Wait after an error that could not be recorded with the message, such as
/// a full disk.
const UNRECORDED_RETRY: Duration = Duration::from_secs(5 * 60);

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// What the tasks of a [`Releaser`] share.
struct Shared {
    mail_root: PathBuf,
    submission: SocketAddr,
    clock: Clock,
    /// Permits go to whoever asked first, so users take turns.
    handovers: tokio::sync::Semaphore,
    slow_handovers: tokio::sync::Semaphore,
    slow_after: Duration,
    stopping: AtomicBool,
}

/// Hands held messages to the submission service when their time comes.
pub struct Releaser {
    shared: Arc<Shared>,
    /// One task per user with something due.
    tasks: tokio::task::JoinSet<Vec<String>>,
    users: HashMap<tokio::task::Id, String>,
    /// Messages not to be tried before then.
    put_off: HashMap<String, Instant>,
    /// Entries that cannot be read and were reported.
    damaged: HashSet<PathBuf>,
}

impl Releaser {
    pub fn new(mail_root: &Path, submission: SocketAddr) -> Self {
        Self::with_clock(mail_root, submission, Arc::new(now))
    }

    fn with_clock(mail_root: &Path, submission: SocketAddr, clock: Clock) -> Self {
        Self {
            shared: Arc::new(Shared {
                mail_root: mail_root.to_path_buf(),
                submission,
                clock,
                handovers: tokio::sync::Semaphore::new(HANDOVERS),
                slow_handovers: tokio::sync::Semaphore::new(SLOW_HANDOVERS),
                slow_after: SLOW_AFTER,
                stopping: AtomicBool::new(false),
            }),
            tasks: tokio::task::JoinSet::new(),
            users: HashMap::new(),
            put_off: HashMap::new(),
            damaged: HashSet::new(),
        }
    }

    /// Release messages until `stop` completes, and then finish those being
    /// handed over, for up to `grace`.
    pub async fn run(mut self, stop: impl Future<Output = ()>, grace: Duration) {
        tokio::pin!(stop);
        let mut passes = tokio::time::interval(PASS_INTERVAL);
        passes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = &mut stop => break,
                _ = passes.tick() => self.pass().await,
                Some(done) = self.tasks.join_next_with_id() => self.finished(done),
            }
        }
        self.shared.stopping.store(true, Ordering::Relaxed);
        self.shared.handovers.close();
        let finish = async { while self.tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(grace, finish).await.is_err() {
            // Their entries say that they may have been sent.
            crate::structured_log!("warn", "outbound", "held_handover_interrupted", {
                "messages": self.tasks.len(),
            });
        }
    }

    /// Start on what is due, for every user who has nothing under way.
    async fn pass(&mut self) {
        let root = self.shared.mail_root.clone();
        let listed = tokio::task::spawn_blocking(move || list(&root)).await;
        let (held, damaged) = match listed.map_err(anyhow::Error::from).flatten() {
            Ok(listed) => listed,
            Err(error) => {
                crate::structured_log!("error", "outbound", "held_release_failed", {
                    "error": format!("{error:#}"),
                });
                return;
            }
        };
        for path in damaged {
            if self.damaged.insert(path.clone()) {
                // Whose it is cannot be told without the entry.
                crate::structured_log!("error", "outbound", "held_entry_damaged", {
                    "path": path.display().to_string(),
                });
            }
        }
        self.put_off.retain(|_, until| *until > Instant::now());
        let now = (self.shared.clock)();
        let mut users: Vec<(String, VecDeque<String>)> = Vec::new();
        for held in held {
            let user = held.user.to_ascii_lowercase();
            if !held.is_due(now)
                || self.put_off.contains_key(&held.id)
                || self.users.values().any(|busy| *busy == user)
            {
                continue;
            }
            match users.iter_mut().find(|(known, _)| *known == user) {
                Some((_, ids)) if ids.len() >= PER_USER_IN_PASS => {}
                Some((_, ids)) => ids.push_back(held.id),
                None => users.push((user, VecDeque::from([held.id]))),
            }
        }
        for (user, ids) in users {
            let task = self.tasks.spawn(self.shared.clone().release_all(ids));
            self.users.insert(task.id(), user);
        }
    }

    fn finished(
        &mut self,
        done: std::result::Result<(tokio::task::Id, Vec<String>), tokio::task::JoinError>,
    ) {
        match done {
            Ok((task, put_off)) => {
                self.users.remove(&task);
                let until = Instant::now() + UNRECORDED_RETRY;
                self.put_off
                    .extend(put_off.into_iter().map(|id| (id, until)));
            }
            Err(error) => {
                self.users.remove(&error.id());
                crate::structured_log!("error", "outbound", "held_release_failed", {
                    "error": error.to_string(),
                });
            }
        }
    }
}

impl Shared {
    /// Release messages of one user, one after the other. Returns those to
    /// leave alone for a while.
    async fn release_all(self: Arc<Self>, ids: VecDeque<String>) -> Vec<String> {
        let mut put_off = Vec::new();
        for id in ids {
            let Ok(permit) = self.handovers.acquire().await else {
                break;
            };
            if self.stopping.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = self.release_in_turn(&id, permit).await {
                crate::structured_log!("error", "outbound", "held_release_failed", {
                    "id": id,
                    "error": format!("{error:#}"),
                });
                put_off.push(id);
            }
        }
        put_off
    }

    /// Release a message, and let the next have the turn if it takes long.
    async fn release_in_turn(
        self: &Arc<Self>,
        id: &str,
        turn: tokio::sync::SemaphorePermit<'_>,
    ) -> Result<()> {
        let release = self.release(id);
        tokio::pin!(release);
        if let Ok(released) = tokio::time::timeout(self.slow_after, &mut release).await {
            return released;
        }
        let slow = self.slow_handovers.try_acquire();
        let _turn = if slow.is_ok() {
            drop(turn);
            None
        } else {
            Some(turn)
        };
        release.await
    }

    /// Fails only when what happened could not be recorded.
    async fn release(self: &Arc<Self>, id: &str) -> Result<()> {
        let (root, wanted) = (self.mail_root.clone(), id.to_string());
        let taken = tokio::task::spawn_blocking(move || Claim::take(&root, &wanted)).await??;
        let Taken::Claimed(mut claim) = taken else {
            return Ok(());
        };
        let now = (self.clock)();
        let held = claim.held.clone();
        if !held.is_due(now) {
            // Someone was here since the list was made.
            return Ok(());
        }
        if held.recipients.is_empty() {
            return self.report(claim).await;
        }
        if claim.data.is_empty() {
            let reason = "the message is missing on the server".to_string();
            let next = held.after(now, &[], Rest::Failed(reason));
            return self
                .record(claim, held, move |claim| claim.save(next.clone()))
                .await;
        }
        let root = self.mail_root.clone();
        let (back, turn) = tokio::task::spawn_blocking(move || {
            let turn = turn(&root, &mut claim);
            (claim, turn)
        })
        .await?;
        claim = back;
        let held = match turn {
            Ok(Turn::Now) => claim.held.clone(),
            Ok(Turn::Withdrawn) => {
                crate::structured_log!("info", "outbound", "held_message_superseded", {
                    "id": held.id,
                    "user": held.user,
                });
                return self.report(claim).await;
            }
            Ok(Turn::Later) => {
                let mut later = claim.held.clone();
                later.release_at = now + BUSY_SECONDS;
                return tokio::task::spawn_blocking(move || claim.save(later)).await?;
            }
            // Not known, so it waits: sent now, it could take back what the
            // newer one said.
            Err(error) => {
                let next = held.after(now, &[], Rest::of(&error));
                return self
                    .record(claim, held, move |claim| claim.save(next.clone()))
                    .await;
            }
        };
        let offer = match local_submit::offer(
            self.submission,
            &self.mail_root,
            &held.user,
            &held.mail_from,
            &held.recipients,
            &claim.data,
        )
        .await
        {
            Ok(offer) => offer,
            Err(error) => {
                let refused = error.downcast_ref::<Refused>();
                if refused.is_some_and(Refused::is_unknown_account)
                    && !has_mailbox(&self.mail_root, &held.user)
                {
                    // Removing an account cancels its scheduled mail, except
                    // for a message being sent just then. Whoever gets the
                    // address next must not find it.
                    crate::structured_log!("warn", "outbound", "held_message_dropped", {
                        "id": held.id,
                        "user": held.user,
                    });
                    tokio::task::spawn_blocking(move || claim.remove()).await??;
                    note_cancelled(&self.mail_root, &held, "held_removed");
                    return Ok(());
                }
                let refused = refused.map_or(&[][..], |refused| &refused.recipients);
                let next = held.after(now, refused, Rest::of(&error));
                return self
                    .record(claim, held, move |claim| claim.save(next.clone()))
                    .await;
            }
        };
        // It may take minutes, and is on the disk if it is needed again.
        claim.data = Vec::new();
        let refused = offer.refused.clone();
        let accepted = held.after(now, &refused, Rest::Sent);
        let reason = "the server got the message and has not confirmed it".to_string();
        let unconfirmed = held.after(now, &refused, Rest::Unconfirmed(reason));
        let expected = accepted.clone();
        // Should this fail, the offer is dropped and nothing is sent.
        claim = tokio::task::spawn_blocking(move || {
            claim.hand_over(&expected, unconfirmed).map(|()| claim)
        })
        .await??;
        match offer.hand_over().await {
            Ok(()) => {
                crate::structured_log!("info", "outbound", "held_message_released", {
                    "id": held.id,
                    "user": held.user,
                    "recipients": held.recipients.len() - refused.len(),
                });
                self.record(claim, held, move |claim| claim.accept(&accepted))
                    .await
            }
            Err(error) if error.is::<Unconfirmed>() => {
                crate::structured_log!("warn", "outbound", "held_message_unconfirmed", {
                    "id": held.id,
                    "user": held.user,
                    "error": format!("{error:#}"),
                });
                self.record(claim, held, |claim| {
                    claim.tidy();
                    Ok(())
                })
                .await
            }
            Err(error) => {
                let next = held.after((self.clock)(), &refused, Rest::of(&error));
                self.record(claim, held, move |claim| claim.refuse(next.clone()))
                    .await
            }
        }
    }

    /// Record the outcome of an attempt, and tell the sender if need be. It
    /// is tried until it works for as long as the worker runs: until then
    /// the entry says that the message may have been sent, at worst.
    async fn record(
        self: &Arc<Self>,
        mut claim: Box<Claim>,
        before: Held,
        outcome: impl Fn(&mut Claim) -> Result<()> + Send + Sync + 'static,
    ) -> Result<()> {
        let outcome = Arc::new(outcome);
        let mut reported = false;
        loop {
            let (apply, root) = (outcome.clone(), self.mail_root.clone());
            let (back, result) = tokio::task::spawn_blocking(move || {
                let result = apply(&mut claim);
                if result.is_ok() && (claim.held.may_be_sent() || claim.held.is_done()) {
                    finish_submission(&root, &claim.held);
                }
                (claim, result)
            })
            .await?;
            claim = back;
            let Err(error) = result else { break };
            if !claim.is_open() {
                // It was not sent, and the entry says so.
                return Err(error);
            }
            if !std::mem::replace(&mut reported, true) {
                crate::structured_log!("error", "outbound", "held_outcome_not_recorded", {
                    "id": claim.held.id,
                    "error": format!("{error:#}"),
                });
            }
            tokio::time::sleep(PASS_INTERVAL).await;
        }
        let held = &claim.held;
        note_attempt(&self.mail_root, &before, held);
        if !held.is_done() {
            crate::structured_log!("warn", "outbound", "held_message_retry", {
                "id": held.id,
                "user": held.user,
                "waiting": held.recipients.len(),
                "refused": held.unreported.len(),
                "error": held.last_error,
            });
        }
        self.report(claim).await
    }

    /// Tell the sender about recipients given up on.
    async fn report(self: &Arc<Self>, mut claim: Box<Claim>) -> Result<()> {
        if claim.held.unreported.is_empty() {
            return Ok(());
        }
        let shared = self.clone();
        tokio::task::spawn_blocking(move || {
            if !claim.files.exists() {
                return Ok(());
            }
            let data = std::fs::read(&claim.files.eml)?;
            let mut told = claim.held.clone();
            told.unreported.clear();
            if !told.is_done() {
                // While there is room: a notice nobody remembers would be
                // repeated.
                write_atomic(&claim.files.accepted(), &serde_json::to_vec(&told)?)?;
            }
            match notify_refusal(&shared.mail_root, &claim.held, &data) {
                Ok(()) => {
                    claim.accept(&told)?;
                    if told.is_done() {
                        finish_submission(&shared.mail_root, &told);
                    }
                    Ok(())
                }
                // The sender's own mailbox may be full. The message is not
                // dropped behind their back: webmail shows it as not sent,
                // and the notice is tried again.
                Err(error) => {
                    crate::structured_log!("warn", "outbound", "held_notice_failed", {
                        "id": claim.held.id,
                        "user": claim.held.user,
                        "error": format!("{error:#}"),
                    });
                    claim.tidy();
                    let mut later = claim.held.clone();
                    if later.recipients.is_empty() {
                        later.release_at = (shared.clock)() + MAX_RETRY_SECONDS;
                    }
                    claim.save(later)
                }
            }
        })
        .await?
    }
}

/// Send a message that may have been sent already no more. False when it was
/// not sent yet, which is for [`take_back`]; `None` when someone else has it.
pub fn stop_sending(mail_root: &Path, id: &str) -> Result<Option<bool>> {
    let mut claim = match Claim::take(mail_root, id)? {
        Taken::Claimed(claim) => claim,
        Taken::Busy => return Ok(None),
        Taken::Gone => return Ok(Some(true)),
    };
    if !claim.held.may_be_sent() {
        return Ok(Some(false));
    }
    let mut held = claim.held.clone();
    held.recipients.clear();
    claim.save(held)?;
    note_cancelled(mail_root, &claim.held, "taken_back");
    finish_submission(mail_root, &claim.held);
    Ok(Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicI64;
    use tokio::sync::{mpsc, oneshot};

    const HOUR: i64 = 60 * 60;
    const USER: &str = "user@example.test";

    fn held(release_at: i64) -> Held {
        Held {
            user: USER.to_string(),
            mail_from: USER.to_string(),
            recipients: vec!["to@remote.test".to_string()],
            release_at,
            ..Default::default()
        }
    }

    /// A message of a submission service waiting for its answer, which is no
    /// answer when it is dropped.
    struct Arrival {
        from: String,
        answer: oneshot::Sender<&'static str>,
    }

    struct Script {
        greeting: &'static str,
        auth: &'static str,
        rcpt: fn(&str) -> &'static str,
        /// The answer to every message, unless `arrivals` is asked.
        data: &'static str,
        arrivals: Option<mpsc::UnboundedSender<Arrival>>,
    }

    impl Default for Script {
        fn default() -> Self {
            Self {
                greeting: "220 test",
                auth: "235 ok",
                rcpt: |_| "250 ok",
                data: "250 ok",
                arrivals: None,
            }
        }
    }

    struct Service {
        address: SocketAddr,
        /// Commands with addresses, and `.` for each complete message.
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl Service {
        async fn start(script: Script) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (log, script) = (seen.clone(), Arc::new(script));
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(Self::session(stream, script.clone(), log.clone()));
                }
            });
            Self { address, seen }
        }

        /// One that asks `arrivals` for every answer.
        async fn asking() -> (Self, mpsc::UnboundedReceiver<Arrival>) {
            let (tx, rx) = mpsc::unbounded_channel();
            let script = Script {
                arrivals: Some(tx),
                ..Default::default()
            };
            (Self::start(script).await, rx)
        }

        async fn session(
            stream: tokio::net::TcpStream,
            script: Arc<Script>,
            seen: Arc<Mutex<Vec<String>>>,
        ) {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let mut from = String::new();
            let mut in_data = false;
            let _ = write
                .write_all(format!("{}\r\n", script.greeting).as_bytes())
                .await;
            while let Ok(Some(line)) = lines.next_line().await {
                if in_data && line != "." {
                    continue;
                }
                if line.starts_with("MAIL") || line.starts_with("RCPT") || line == "." {
                    seen.lock().unwrap().push(line.clone());
                }
                let reply = match line.split(' ').next().unwrap() {
                    "." => {
                        in_data = false;
                        match &script.arrivals {
                            None => script.data,
                            Some(arrivals) => {
                                let (answer, answered) = oneshot::channel();
                                let from = from.clone();
                                let _ = arrivals.send(Arrival { from, answer });
                                answered.await.unwrap_or("")
                            }
                        }
                    }
                    "AUTH" => script.auth,
                    "MAIL" => {
                        from = line;
                        "250 ok"
                    }
                    "RCPT" => (script.rcpt)(&line),
                    "DATA" => {
                        in_data = true;
                        "354 go"
                    }
                    _ => "250 ok",
                };
                if reply.is_empty()
                    || write
                        .write_all(format!("{reply}\r\n").as_bytes())
                        .await
                        .is_err()
                {
                    return;
                }
            }
        }

        fn copies(&self) -> usize {
            let seen = self.seen.lock().unwrap();
            seen.iter().filter(|line| *line == ".").count()
        }

        fn recipients(&self) -> Vec<String> {
            let seen = self.seen.lock().unwrap();
            seen.iter()
                .filter_map(|line| line.strip_prefix("RCPT TO:<"))
                .map(|line| line.trim_end_matches('>').to_string())
                .collect()
        }
    }

    /// A mail root with a clock of its own.
    struct Fixture {
        dir: tempfile::TempDir,
        time: Arc<AtomicI64>,
    }

    impl Fixture {
        fn new() -> Self {
            let fixture = Self::without_account();
            crate::imap_state::init_account(fixture.root(), "example.test", "user").unwrap();
            fixture
        }

        fn without_account() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                time: Arc::new(AtomicI64::new(1_800_000_000)),
            }
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        fn now(&self) -> i64 {
            self.time.load(Ordering::SeqCst)
        }

        fn wait(&self, seconds: i64) {
            self.time.fetch_add(seconds, Ordering::SeqCst);
        }

        /// Hold a message that is due.
        fn hold(&self, recipients: &[&str]) -> String {
            let mut entry = held(self.now());
            entry.recipients = recipients.iter().map(ToString::to_string).collect();
            hold(self.root(), entry, b"Subject: plan\r\n\r\nthe plan\r\n")
                .unwrap()
                .id
        }

        fn worker(&self, address: SocketAddr) -> Releaser {
            let time = self.time.clone();
            let clock = Arc::new(move || time.load(Ordering::SeqCst));
            let mut worker = Releaser::with_clock(self.root(), address, clock);
            // However long a busy disk takes.
            Arc::get_mut(&mut worker.shared).unwrap().slow_after = Duration::MAX;
            worker
        }

        /// One pass of a new worker, to its end. Returns the messages it
        /// could not record the outcome of.
        async fn pass(&self, address: SocketAddr) -> Vec<String> {
            let mut worker = self.worker(address);
            worker.pass().await;
            while let Some(done) = worker.tasks.join_next_with_id().await {
                worker.finished(done);
            }
            worker.put_off.into_keys().collect()
        }

        fn entry(&self, id: &str) -> Option<Held> {
            get(self.root(), id).unwrap()
        }

        fn inbox(&self) -> Vec<String> {
            crate::imap_state::load_folder(self.root(), "example.test", "user", "INBOX")
                .unwrap()
                .1
                .iter()
                .map(|message| std::fs::read_to_string(&message.path).unwrap())
                .collect()
        }

        fn quota(&self, bytes: Option<u64>) {
            crate::imap_state::set_storage_quota(self.root(), "example.test", "user", bytes)
                .unwrap();
        }

        fn files(&self) -> Vec<std::ffi::OsString> {
            std::fs::read_dir(held_dir(self.root()))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect()
        }

        /// Make every write for the message fail, as on a full disk. Files
        /// can still be renamed and removed.
        fn fill_disk(&self, id: &str) -> Vec<PathBuf> {
            let files = Files::of(self.root(), id).unwrap();
            let blocked: Vec<_> = [&files.json, &files.accepted()]
                .map(|file| PathBuf::from(format!("{}.tmp", file.display())))
                .to_vec();
            for path in &blocked {
                std::fs::create_dir(path).unwrap();
            }
            blocked
        }
    }

    fn claimed(root: &Path, id: &str) -> Box<Claim> {
        match Claim::take(root, id).unwrap() {
            Taken::Claimed(claim) => claim,
            other => panic!("{other:?}"),
        }
    }

    async fn unreachable() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    #[tokio::test]
    async fn release_submits_as_the_sender_and_reports_refusals() {
        let fixture = Fixture::new();
        let service = Service::start(Script::default()).await;
        fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        assert_eq!(
            *service.seen.lock().unwrap(),
            [
                "MAIL FROM:<user@example.test>",
                "RCPT TO:<to@remote.test>",
                "."
            ]
        );
        assert!(fixture.files().is_empty());

        let service = Service::start(Script {
            rcpt: |_| "550 5.1.1 no such user",
            ..Default::default()
        })
        .await;
        fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        assert!(fixture.files().is_empty());
        let notice = fixture.inbox().remove(0);
        assert!(
            notice.contains("Subject: Scheduled message not sent\r\n"),
            "{notice}"
        );
        assert!(notice.contains("no such user"), "{notice}");
        assert!(
            notice.contains("\r\nSubject: plan\r\n\r\nthe plan\r\n"),
            "{notice}"
        );
    }

    /// Tell the guest something about the event, and leave it waiting.
    fn plan(fixture: &Fixture, method: crate::dav::itip::Method, id: &str) -> (String, About) {
        let conn = crate::jmap::store::open(fixture.root(), "example.test", "user").unwrap();
        let calendar = crate::dav::text::parse(&format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e-1\r\n{id}DTSTART:20270201T090000Z\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
        .unwrap();
        let to = ["to@remote.test"];
        let number = crate::dav::order::number(&conn, 0, method, &calendar, &to, fixture.now());
        let about = About::of(method, &calendar, number.unwrap()).unwrap();
        let entry = Held {
            about: Some(about.clone()),
            ..held(fixture.now())
        };
        let data = format!("Subject: {method:?}\r\n\r\n{id}");
        let entry = hold(fixture.root(), entry, data.as_bytes()).unwrap();
        (entry.id, about)
    }

    #[tokio::test]
    async fn a_scheduling_message_is_not_sent_after_a_newer_one() {
        use crate::dav::itip::Method;
        let fixture = Fixture::new();
        let service = Service::start(Script::default()).await;
        let (invitation, _) = plan(&fixture, Method::Request, "");
        let (cancellation, _) = plan(&fixture, Method::Cancel, "");
        // The invitation is found first, and is dropped.
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 1);
        for id in [invitation, cancellation] {
            assert_eq!(fixture.entry(&id), None);
        }
        assert!(fixture.inbox().is_empty(), "nothing failed");

        // Not known whether there is something newer: it waits.
        let (id, _) = plan(&fixture, Method::Request, "");
        let path = crate::imap_state::state_db_path(fixture.root(), "example.test", "user");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("ALTER TABLE dav_sent RENAME COLUMN number TO away")
            .unwrap();
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 1);
        let entry = fixture.entry(&id).unwrap();
        assert!(entry.release_at > fixture.now() && entry.unreported.is_empty());
        conn.execute_batch("ALTER TABLE dav_sent RENAME COLUMN away TO number")
            .unwrap();
        fixture.wait(RETRY_SECONDS);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 2);
        assert!(fixture.files().is_empty());
    }

    /// The organizer may have the old answer already. Repeated after a newer one
    /// it would count again.
    #[tokio::test]
    async fn an_unconfirmed_scheduling_message_is_not_repeated_after_a_newer_one() {
        use crate::dav::itip::Method;
        let fixture = Fixture::new();
        let service = Service::start(Script {
            data: "",
            ..Default::default()
        })
        .await;
        let (accepted, _) = plan(&fixture, Method::Reply, "");
        fixture.pass(service.address).await;
        assert_eq!(fixture.entry(&accepted).unwrap().unconfirmed, 1);
        // The next answer goes straight into the organizer's calendar.
        let (declined, _) = plan(&fixture, Method::Reply, "");
        assert!(cancel(fixture.root(), &declined).unwrap());
        fixture.wait(HOUR);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 1);
        assert!(fixture.files().is_empty() && fixture.inbox().is_empty());
    }

    #[tokio::test]
    async fn scheduling_messages_for_one_person_keep_their_order() {
        use crate::dav::itip::Method;
        let fixture = Fixture::new();
        let service = Service::start(Script::default()).await;
        // Off as a whole, and invited to one occurrence after that.
        let (cancellation, _) = plan(&fixture, Method::Cancel, "");
        let one = "RECURRENCE-ID:20270208T090000Z\r\n";
        let (invitation, _) = plan(&fixture, Method::Request, one);
        // The first one has to be tried again later.
        let mut claim = claimed(fixture.root(), &cancellation);
        let mut later = claim.held.clone();
        later.release_at = fixture.now() + RETRY_SECONDS;
        claim.save(later).unwrap();
        drop(claim);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 0);
        let waits = fixture.entry(&invitation).unwrap();
        assert!(waits.last_error.is_none() && waits.tried_for == 0);
        fixture.wait(RETRY_SECONDS);
        fixture.pass(service.address).await;
        fixture.wait(RETRY_SECONDS);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 2);
        assert!(fixture.files().is_empty());
    }

    #[test]
    fn what_is_withdrawn_tells_who_never_heard_of_the_event() {
        use crate::dav::itip::Method;
        let fixture = Fixture::new();
        let (id, mut about) = plan(&fixture, Method::Request, "");
        about.first = vec!["to@remote.test".to_string()];
        let mut claim = claimed(fixture.root(), &id);
        let entry = Held {
            about: Some(about),
            recipients: vec!["to@remote.test".into(), "two@remote.test".into()],
            ..claim.held.clone()
        };
        claim.save(entry).unwrap();
        drop(claim);
        let conn = crate::jmap::store::open(fixture.root(), "example.test", "user").unwrap();
        let withdraw = || withdraw_outdated(fixture.root(), USER, &conn, "e-1").unwrap();
        // Nothing newer yet.
        let names = |of: &HashSet<String>| of.len();
        assert_eq!(names(&withdraw().waiting), 2);
        let (newer, _) = plan(&fixture, Method::Cancel, "");
        cancel(fixture.root(), &newer).unwrap();
        // Busy: it might be sent.
        let busy = claimed(fixture.root(), &id);
        assert_eq!(names(&withdraw().waiting), 2);
        drop(busy);
        let earlier = withdraw();
        assert!(earlier.never_heard.contains("to@remote.test"));
        assert!(earlier.waiting.contains("two@remote.test") && earlier.withdrawn.is_empty());
        assert_eq!(fixture.entry(&id).unwrap().recipients, ["two@remote.test"]);
        assert_eq!(
            withdraw_outdated(fixture.root(), USER, &conn, "e-2").unwrap(),
            Earlier::default()
        );
    }

    #[tokio::test]
    async fn refused_recipients_do_not_keep_the_message_from_the_others() {
        let fixture = Fixture::new();
        let service = Service::start(Script {
            rcpt: |line| match line {
                "RCPT TO:<gone@example.test>" => "550 5.1.1 No such user",
                "RCPT TO:<full@example.test>" => "452 4.2.2 Mailbox storage limit exceeded",
                _ => "250 ok",
            },
            ..Default::default()
        })
        .await;
        let scheduled = fixture.now();
        let id = fixture.hold(&[
            "friend@them.test",
            "gone@example.test",
            "full@example.test",
            "bad",
        ]);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 1);

        // Reported at once, with the message; the full mailbox is tried again.
        let notice = fixture.inbox().remove(0);
        assert!(notice.contains("not sent to everyone"), "{notice}");
        assert!(notice.contains("gone@example.test: 550 5.1.1"), "{notice}");
        assert!(notice.contains("bad: 553"), "{notice}");
        assert!(!notice.contains("full@example.test"), "{notice}");
        assert!(notice.contains("\r\nthe plan\r\n"), "{notice}");
        let waiting = fixture.entry(&id).unwrap();
        assert_eq!(waiting.recipients, ["full@example.test"]);
        assert_eq!(waiting.scheduled_for, Some(scheduled));
        assert!(waiting.partly_sent && waiting.unreported.is_empty());

        // Only the one left is tried, and not forever.
        let mut tries = 0;
        while let Some(waiting) = fixture.entry(&id) {
            fixture.wait(waiting.release_at - fixture.now());
            fixture.pass(service.address).await;
            tries += 1;
        }
        assert!(tries > 24, "{tries}");
        assert!((fixture.now() - scheduled - GIVE_UP_SECONDS).abs() <= 2 * HOUR);
        let recipients = service.recipients();
        assert_eq!(recipients.len(), 3 + tries);
        assert!(recipients[3..].iter().all(|to| to == "full@example.test"));
        assert_eq!(service.copies(), 1);
        let notices = fixture.inbox();
        assert_eq!(notices.len(), 2);
        assert!(notices[1].contains("full@example.test: 452 4.2.2"));
        assert!(notices[1].contains("\r\nthe plan\r\n"));
        assert!(fixture.files().is_empty());
    }

    #[tokio::test]
    async fn a_busy_service_only_delays_the_message() {
        let fixture = Fixture::new();
        let service = Service::start(Script {
            data: "452 4.3.1 Too many large messages",
            ..Default::default()
        })
        .await;
        let id = fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        let waiting = fixture.entry(&id).unwrap();
        assert_eq!(waiting.recipients, ["to@remote.test"]);
        assert_eq!(waiting.release_at, fixture.now() + RETRY_SECONDS);
        assert!(waiting.last_error.as_ref().unwrap().contains("4.3.1"));
        // It got the message and refused it, so it can be taken back.
        assert!(!waiting.may_be_sent());
        assert_eq!(fixture.files().len(), 2, "{:?}", fixture.files());
        assert!(fixture.inbox().is_empty());
        assert!(take_back(fixture.root(), &id).unwrap());

        // Too many connections pass quickly.
        let service = Service::start(Script {
            greeting: "421 4.7.0 Connection rate limit exceeded",
            ..Default::default()
        })
        .await;
        let id = fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        let waiting = fixture.entry(&id).unwrap();
        assert!(waiting.release_at <= fixture.now() + 60 - PASS_INTERVAL.as_secs() as i64);
    }

    #[tokio::test]
    async fn a_message_the_sender_cannot_get_back_is_kept() {
        let fixture = Fixture::new();
        fixture.quota(Some(10));
        let refusing = Service::start(Script {
            rcpt: |_| "550 5.1.1 no such user",
            ..Default::default()
        })
        .await;
        let id = fixture.hold(&["to@remote.test"]);
        for _ in 0..3 {
            fixture.pass(refusing.address).await;
            // The sender can see what is wrong, and still take it back.
            let waiting = fixture.entry(&id).unwrap();
            assert!(waiting.recipients.is_empty() && !waiting.may_be_sent());
            assert_eq!(waiting.unreported[0].address, "to@remote.test");
            assert!(waiting.unreported[0].reason.contains("no such user"));
            assert_eq!(waiting.release_at, fixture.now() + MAX_RETRY_SECONDS);
            fixture.wait(MAX_RETRY_SECONDS);
        }
        assert!(fixture.inbox().is_empty());
        // What is final is not tried again; only the notice is.
        assert_eq!(refusing.recipients().len(), 1);
        fixture.quota(None);
        fixture.pass(refusing.address).await;
        assert!(fixture.inbox()[0].contains("to@remote.test: 550 5.1.1 no such user"));
        assert!(fixture.files().is_empty());
        assert_eq!(refusing.recipients().len(), 1);
    }

    #[tokio::test]
    async fn a_message_nobody_confirms_is_sent_a_few_times_at_most() {
        let fixture = Fixture::new();
        let service = Service::start(Script {
            rcpt: |line| match line {
                "RCPT TO:<gone@example.test>" => "550 5.1.1 No such user",
                _ => "250 ok",
            },
            data: "",
            ..Default::default()
        })
        .await;
        let id = fixture.hold(&["to@remote.test", "gone@example.test"]);
        for (copies, wait) in [(1, HOUR), (2, 6 * HOUR)] {
            fixture.pass(service.address).await;
            let waiting = fixture.entry(&id).unwrap();
            assert_eq!(waiting.recipients, ["to@remote.test"]);
            assert_eq!(waiting.unconfirmed, copies);
            assert_eq!(waiting.release_at, fixture.now() + wait);
            // Only what is certain is reported yet.
            assert_eq!(fixture.inbox().len(), 1);
            assert!(!take_back(fixture.root(), &id).unwrap());
            fixture.wait(wait);
        }
        fixture.pass(service.address).await;
        assert!(fixture.files().is_empty());
        assert_eq!(service.copies(), 3);
        let notices = fixture.inbox();
        assert_eq!(notices.len(), 2);
        assert!(notices[0].contains("Subject: Scheduled message not sent to everyone\r\n"));
        assert!(notices[0].contains("gone@example.test: 550 5.1.1"));
        assert!(!notices[0].contains("to@remote.test:"));
        let last = &notices[1];
        assert!(
            last.contains("Subject: Scheduled message may not have been sent\r\n"),
            "{last}"
        );
        assert!(
            last.contains("to@remote.test: the server got the message"),
            "{last}"
        );
        assert!(!last.contains("gone@example.test:"), "{last}");
    }

    /// A worker that is killed after the service got the message leaves what
    /// a lost answer leaves, however often it happens.
    #[tokio::test]
    async fn copies_sent_by_killed_workers_count() {
        let fixture = Fixture::new();
        let (service, mut arrivals) = Service::asking().await;
        let id = fixture.hold(&["to@remote.test"]);
        for copies in 1..=3 {
            let mut worker = fixture.worker(service.address);
            worker.pass().await;
            let arrival = arrivals.recv().await.unwrap();
            // The service has it, and nobody is there to hear that.
            worker.tasks.shutdown().await;
            drop(worker);
            let _ = arrival.answer.send("250 ok");
            let waiting = fixture.entry(&id).unwrap();
            assert_eq!(waiting.unconfirmed, copies);
            assert!(!take_back(fixture.root(), &id).unwrap());
            assert!(!waiting.is_due(fixture.now()));
            fixture.wait(waiting.release_at - fixture.now());
        }
        for _ in 0..3 {
            fixture.pass(service.address).await;
            fixture.wait(6 * HOUR);
        }
        assert_eq!(service.copies(), 3);
        assert!(fixture.inbox()[0].contains("may not have been sent"));
        assert!(fixture.files().is_empty());
    }

    /// Killed before that, nothing was sent, and nothing is counted.
    #[tokio::test]
    async fn a_worker_killed_before_the_handover_changes_nothing() {
        let fixture = Fixture::new();
        let id = fixture.hold(&["to@remote.test"]);
        let before = fixture.entry(&id).unwrap();
        // Accepts the connection and says nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut worker = fixture.worker(silent.local_addr().unwrap());
        worker.pass().await;
        let _connection = silent.accept().await.unwrap();
        assert!(matches!(
            Claim::take(fixture.root(), &id).unwrap(),
            Taken::Busy
        ));
        worker.tasks.shutdown().await;
        assert_eq!(fixture.entry(&id).unwrap(), before);
        let service = Service::start(Script::default()).await;
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 1);
        assert!(fixture.files().is_empty());
    }

    #[tokio::test]
    async fn a_worker_told_to_stop_finishes_what_it_is_handing_over() {
        let fixture = Fixture::new();
        let (service, mut arrivals) = Service::asking().await;
        let first = fixture.hold(&["to@remote.test"]);
        fixture.wait(1);
        let second = fixture.hold(&["to@remote.test"]);
        let run = |grace| {
            let worker = fixture.worker(service.address);
            let (stop, stopped) = oneshot::channel::<()>();
            let stopped = async {
                let _ = stopped.await;
            };
            (stop, tokio::spawn(worker.run(stopped, grace)))
        };
        let (stop, worker) = run(Duration::from_secs(600));
        let arrival = arrivals.recv().await.unwrap();
        drop(stop);
        arrival.answer.send("250 ok").unwrap();
        worker.await.unwrap();
        assert!(fixture.entry(&first).is_none());
        // Nothing new is started.
        assert_eq!(service.copies(), 1);
        assert_eq!(fixture.entry(&second).unwrap().unconfirmed, 0);

        // It does not wait for ever, and then the message may be out.
        let (stop, worker) = run(Duration::ZERO);
        let _arrival = arrivals.recv().await.unwrap();
        drop(stop);
        worker.await.unwrap();
        assert_eq!(fixture.entry(&second).unwrap().unconfirmed, 1);
    }

    #[tokio::test]
    async fn an_unreachable_service_is_not_waited_for_forever() {
        let fixture = Fixture::new();
        let start = fixture.now();
        let id = fixture.hold(&["to@remote.test"]);
        let address = unreachable().await;
        while let Some(waiting) = fixture.entry(&id) {
            assert!(fixture.inbox().is_empty());
            assert!(fixture.now() - start <= GIVE_UP_SECONDS + HOUR);
            fixture.wait((waiting.release_at - fixture.now()).max(0));
            fixture.pass(address).await;
        }
        assert!(fixture.now() - start >= GIVE_UP_SECONDS);
        let notices = fixture.inbox();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("Subject: Scheduled message not sent\r\n"));
        assert!(fixture.files().is_empty());
    }

    /// When the services start together after days, the first attempt may
    /// come too early. That is no reason to give up.
    #[test]
    fn time_nobody_tried_in_does_not_count() {
        let again = || Rest::Again {
            reason: "refused".into(),
            busy: false,
        };
        let start = 1_800_000_000;
        let mut entry = held(start).after(start, &[], again());
        let offline = entry.release_at + 5 * 24 * HOUR;
        entry = entry.after(offline, &[], again());
        assert_eq!(entry.recipients.len(), 1);
        assert_eq!(entry.release_at, offline + RETRY_SECONDS);
        // Nor just before the limit.
        entry.tried_for = GIVE_UP_SECONDS - 1;
        let offline = entry.release_at + 5 * 24 * HOUR;
        entry = entry.after(offline, &[], again());
        assert_eq!(entry.recipients.len(), 1);
        entry = entry.after(entry.release_at, &[], again());
        assert!(entry.recipients.is_empty());
        assert_eq!(entry.unreported.len(), 1);
    }

    #[test]
    fn a_clock_that_leaps_neither_ends_nor_stops_the_attempts() {
        let again = || Rest::Again {
            reason: "refused".into(),
            busy: false,
        };
        let start = 1_800_000_000;
        let year = 365 * 24 * HOUR;
        let mut now = start;
        let mut entry = held(start);
        for leap in [0, year, -year, 3 * HOUR, -3 * HOUR, -year, year] {
            now += leap;
            assert!(entry.is_due(now), "after a leap of {leap}");
            entry = entry.after(now, &[], again());
            assert_eq!(entry.recipients.len(), 1);
            assert_eq!(entry.release_at, now + RETRY_SECONDS);
            assert!(!entry.is_due(now));
            now = entry.release_at;
        }
        assert!(entry.tried_for <= HOUR, "{}", entry.tried_for);

        // Nor are copies sent faster, but for one leap each.
        let unsure = || Rest::Unconfirmed("no answer".into());
        entry = held(now).after(now, &[], unsure());
        assert!(!entry.is_due(now - HOUR / 2) && !entry.is_due(now + HOUR / 2));
        entry = entry.after(now + year, &[], unsure());
        assert!(entry.is_due(now));
        entry = entry.after(now, &[], unsure());
        assert!(entry.recipients.is_empty() && entry.unreported[0].maybe_sent);
    }

    #[tokio::test]
    async fn mail_of_a_deleted_account_is_not_submitted_again_and_again() {
        let fixture = Fixture::without_account();
        let no_account = || Script {
            auth: local_submit::UNKNOWN_ACCOUNT,
            ..Default::default()
        };
        let service = Service::start(no_account()).await;
        // Its mail is gone too: no mailbox is made for the notice.
        fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        assert!(fixture.files().is_empty());
        assert!(!has_mailbox(fixture.root(), USER));

        let fixture = Fixture::new();
        fixture.hold(&["to@remote.test"]);
        fixture.pass(service.address).await;
        assert!(fixture.inbox()[0].contains("550 5.1.1 No such account"));
        assert!(fixture.files().is_empty());

        // The services disagree on their secret: that is not final.
        for auth in [
            "454 4.7.0 Temporary authentication failure",
            "535 5.7.8 Authentication credentials invalid",
        ] {
            let service = Service::start(Script {
                auth,
                ..Default::default()
            })
            .await;
            let id = fixture.hold(&["to@remote.test"]);
            fixture.pass(service.address).await;
            let waiting = fixture.entry(&id).unwrap();
            assert_eq!(waiting.recipients, ["to@remote.test"], "{auth}");
            assert_eq!(fixture.inbox().len(), 1);
        }
    }

    /// Who already has it is recorded without any room left.
    #[tokio::test]
    async fn a_full_disk_neither_loses_nor_repeats_a_message() {
        let fixture = Fixture::new();
        let (tx, mut arrivals) = mpsc::unbounded_channel();
        let service = Service::start(Script {
            rcpt: |line| match line {
                "RCPT TO:<full@example.test>" => "452 4.2.2 Mailbox storage limit exceeded",
                _ => "250 ok",
            },
            arrivals: Some(tx),
            ..Default::default()
        })
        .await;
        let id = fixture.hold(&["friend@them.test", "full@example.test"]);
        for (answer, waiting, sent) in [
            (
                "452 4.3.1 Later",
                &["friend@them.test", "full@example.test"][..],
                false,
            ),
            ("250 ok", &["full@example.test"][..], true),
        ] {
            let pass = fixture.pass(service.address);
            let full = async {
                let arrival = arrivals.recv().await.unwrap();
                // Meanwhile it is listed, as what it may be by now.
                let entry = waiting_for(fixture.root(), USER).unwrap().remove(0);
                assert_eq!(entry.unconfirmed, 1);
                let blocked = fixture.fill_disk(&id);
                arrival.answer.send(answer).unwrap();
                blocked
            };
            let (put_off, blocked) = tokio::join!(pass, full);
            // Without the reason and the time of the next try, it is right
            // about who has it, and left alone for a while.
            assert_eq!(put_off.is_empty(), sent);
            let entry = fixture.entry(&id).unwrap();
            assert_eq!(entry.recipients, waiting);
            assert_eq!((entry.partly_sent, entry.unconfirmed), (sent, 0));

            // Nothing is sent that could not be recorded.
            let copies = service.copies();
            fixture.wait(HOUR);
            assert_eq!(
                fixture.pass(service.address).await,
                std::slice::from_ref(&id)
            );
            assert_eq!(service.copies(), copies);
            for path in blocked {
                std::fs::remove_dir(path).unwrap();
            }
        }
    }

    /// Somebody with a backlog, or whose messages take long, does not hold
    /// up the others.
    #[tokio::test]
    async fn users_take_turns() {
        let fixture = Fixture::new();
        let (service, mut arrivals) = Service::asking().await;
        for _ in 0..3 * PER_USER_IN_PASS {
            fixture.hold(&["to@remote.test"]);
        }
        fixture.wait(1);
        for other in 0..6 {
            let mut entry = held(fixture.now());
            entry.user = format!("other{other}@example.test");
            entry.mail_from = entry.user.clone();
            hold(fixture.root(), entry, b"x").unwrap();
        }
        let mut worker = fixture.worker(service.address);
        worker.pass().await;
        let mut open = VecDeque::new();
        for _ in 0..HANDOVERS {
            open.push_back(arrivals.recv().await.unwrap());
        }
        let busy = format!("MAIL FROM:<{USER}>");
        let mut begun: Vec<String> = open.iter().map(|open| open.from.clone()).collect();
        while begun.iter().filter(|from| **from != busy).count() < 6 {
            let users: HashSet<_> = open.iter().map(|open| &open.from).collect();
            assert_eq!(users.len(), HANDOVERS, "one of each user");
            // Another pass meanwhile starts nothing more.
            let tasks = worker.tasks.len();
            worker.pass().await;
            assert_eq!(worker.tasks.len(), tasks);
            assert!(arrivals.try_recv().is_err());
            open.pop_front().unwrap().answer.send("250 ok").unwrap();
            let next: Arrival = arrivals.recv().await.unwrap();
            begun.push(next.from.clone());
            open.push_back(next);
        }
        let turns = begun.iter().filter(|from| **from == busy).count();
        assert!(turns <= 2, "{begun:?}");
        worker.tasks.shutdown().await;
    }

    /// Handovers that hang make room, though not for any number.
    #[tokio::test]
    async fn slow_handovers_do_not_hold_up_everybody() {
        let fixture = Fixture::new();
        let (service, mut arrivals) = Service::asking().await;
        for user in 0..=HANDOVERS + SLOW_HANDOVERS {
            let mut entry = held(fixture.now());
            entry.user = format!("user{user}@example.test");
            hold(fixture.root(), entry, b"x").unwrap();
        }
        let mut worker = fixture.worker(service.address);
        let shared = Arc::get_mut(&mut worker.shared).unwrap();
        shared.slow_after = Duration::ZERO;
        worker.pass().await;
        let mut next = async || {
            let arrival = tokio::time::timeout(Duration::from_secs(60), arrivals.recv()).await;
            arrival.expect("another handover").unwrap()
        };
        let mut open = Vec::new();
        for _ in 0..HANDOVERS + SLOW_HANDOVERS {
            open.push(next().await);
        }
        assert_eq!(worker.shared.slow_handovers.available_permits(), 0);
        assert_eq!(worker.shared.handovers.available_permits(), 0);
        for arrival in open {
            arrival.answer.send("250 ok").unwrap();
        }
        next().await.answer.send("250 ok").unwrap();
        while let Some(done) = worker.tasks.join_next().await {
            done.unwrap();
        }
        // Each was sent once.
        assert_eq!(service.copies(), HANDOVERS + SLOW_HANDOVERS + 1);
        assert!(fixture.files().is_empty());
    }

    #[tokio::test]
    async fn a_pass_takes_a_few_messages_of_each_user() {
        let fixture = Fixture::new();
        for _ in 0..2 * PER_USER_IN_PASS {
            fixture.hold(&["to@remote.test"]);
        }
        let service = Service::start(Script::default()).await;
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), PER_USER_IN_PASS);
        fixture.pass(service.address).await;
        assert_eq!(service.copies(), 2 * PER_USER_IN_PASS);
        assert!(fixture.files().is_empty());
    }

    #[tokio::test]
    async fn damaged_entries_are_reported_and_do_not_stop_others() {
        let fixture = Fixture::new();
        let service = Service::start(Script::default()).await;
        let lost = fixture.hold(&["to@remote.test"]);
        std::fs::remove_file(Files::of(fixture.root(), &lost).unwrap().eml).unwrap();
        let damaged = Files::of(fixture.root(), &fixture.hold(&["to@remote.test"])).unwrap();
        std::fs::write(&damaged.json, "{\"id\":").unwrap();
        fixture.hold(&["to@remote.test"]);

        let mut worker = fixture.worker(service.address);
        worker.pass().await;
        while let Some(done) = worker.tasks.join_next_with_id().await {
            worker.finished(done);
        }
        assert_eq!(service.copies(), 1);
        assert_eq!(worker.damaged, HashSet::from([damaged.json.clone()]));
        // The sender learns that the message is lost, and which.
        assert!(fixture.entry(&lost).is_none());
        let notice = fixture.inbox().remove(0);
        assert!(
            notice.contains("to@remote.test: the message is missing"),
            "{notice}"
        );
        assert!(!notice.contains("message/rfc822"), "{notice}");
        // The damaged entry stays for whoever can repair it.
        assert_eq!(fixture.files().len(), 2);
    }

    #[test]
    fn a_claimed_message_is_neither_taken_back_nor_claimed_twice() {
        let fixture = Fixture::without_account();
        let (root, id) = (fixture.root(), fixture.hold(&["to@remote.test"]));
        let mut claim = claimed(root, &id);
        assert!(matches!(Claim::take(root, &id).unwrap(), Taken::Busy));
        assert!(!take_back(root, &id).unwrap());
        assert_eq!(stop_sending(root, &id).unwrap(), None);
        assert_eq!(count_for(root, USER).unwrap(), 1, "it stays listed");
        drop(claim);

        // What was sent to some cannot be taken back, only stopped.
        assert_eq!(stop_sending(root, &id).unwrap(), Some(false));
        claim = claimed(root, &id);
        let mut sent = claim.held.clone();
        sent.partly_sent = true;
        claim.save(sent.clone()).unwrap();
        drop(claim);
        assert!(!take_back(root, &id).unwrap());
        assert_eq!(fixture.entry(&id), Some(sent));
        assert_eq!(stop_sending(root, &id).unwrap(), Some(true));
        assert!(fixture.files().is_empty());
        assert!(matches!(Claim::take(root, &id).unwrap(), Taken::Gone));
        assert!(fixture.files().is_empty(), "a claim leaves nothing behind");
    }

    #[test]
    fn a_message_is_taken_back_once() {
        let fixture = Fixture::without_account();
        for _ in 0..20 {
            let id = fixture.hold(&["to@remote.test"]);
            let start = std::sync::Barrier::new(4);
            let taken = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            take_back(fixture.root(), &id).unwrap()
                        })
                    })
                    .collect();
                threads
                    .into_iter()
                    .map(|thread| thread.join().unwrap())
                    .filter(|taken| *taken)
                    .count()
            });
            assert_eq!(taken, 1);
            assert!(fixture.files().is_empty());
        }
    }

    /// The process that `a_claim_ends_with_its_process` kills.
    #[test]
    fn claim_and_wait() {
        let Ok(target) = std::env::var("RMAIL_TEST_CLAIM") else {
            return;
        };
        let (root, id) = target.rsplit_once('|').unwrap();
        let _claim = claimed(Path::new(root), id);
        std::fs::write(Path::new(root).join("claimed"), "").unwrap();
        // Until the test is over, whatever becomes of it.
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
    }

    #[test]
    fn a_claim_ends_with_its_process() {
        let fixture = Fixture::without_account();
        let (root, id) = (fixture.root(), fixture.hold(&["to@remote.test"]));
        let root = root.canonicalize().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "hold::tests::claim_and_wait"])
            .env("RMAIL_TEST_CLAIM", format!("{}|{id}", root.display()))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        while !root.join("claimed").exists() {
            assert!(child.try_wait().unwrap().is_none(), "it ended early");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(Claim::take(&root, &id).unwrap(), Taken::Busy));
        assert_eq!(count_for(&root, USER).unwrap(), 1);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(take_back(&root, &id).unwrap());
    }

    /// Removing an account waits for nobody, and what it cancels is gone.
    #[test]
    fn an_entry_written_during_a_cancellation_does_not_return() {
        let fixture = Fixture::without_account();
        let root = fixture.root();
        // The message went while the entry was being written.
        let id = fixture.hold(&["to@remote.test"]);
        let mut claim = claimed(root, &id);
        std::fs::remove_file(&claim.files.eml).unwrap();
        claim.save(claim.held.clone()).unwrap();
        assert!(fixture.files().is_empty(), "{:?}", fixture.files());
        // As a race, with every way to write one.
        for round in 0..60 {
            let id = fixture.hold(&["to@remote.test"]);
            let mut claim = claimed(root, &id);
            let mut accepted = claim.held.clone();
            accepted.partly_sent = true;
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    cancel(root, &id).unwrap();
                });
                start.wait();
                let next = claim.held.clone();
                if claim.hand_over(&accepted, next.clone()).is_ok() {
                    let _ = match round % 2 {
                        0 => claim.accept(&accepted),
                        _ => claim.refuse(next),
                    };
                }
            });
            drop(claim);
            assert!(fixture.entry(&id).is_none(), "round {round}");
        }
    }

    #[tokio::test]
    async fn a_message_cancelled_while_it_is_sent_does_not_return() {
        let fixture = Fixture::new();
        let (service, mut arrivals) = Service::asking().await;
        let id = fixture.hold(&["to@remote.test"]);
        let cancel_it = async {
            let arrival = arrivals.recv().await.unwrap();
            assert!(cancel(fixture.root(), &id).unwrap());
            arrival.answer.send("452 4.3.1 Later").unwrap();
        };
        tokio::join!(fixture.pass(service.address), cancel_it);
        assert!(fixture.files().is_empty(), "{:?}", fixture.files());
    }

    #[test]
    fn held_messages_wait_for_their_time_and_can_be_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let later = hold(dir.path(), held(now() + 3600), b"Subject: later\r\n\r\nx").unwrap();
        let soon = hold(dir.path(), held(now() - 1), b"Subject: now\r\n\r\nx").unwrap();
        let ready = due(dir.path(), now()).unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, soon.id);
        assert!(get(dir.path(), &later.id).unwrap().is_some());
        assert!(cancel(dir.path(), &later.id).unwrap());
        assert!(!cancel(dir.path(), &later.id).unwrap());
        assert!(get(dir.path(), &later.id).unwrap().is_none());
        assert!(cancel(dir.path(), "../../etc/passwd").is_err());
    }

    #[test]
    fn what_an_earlier_version_was_sending_may_have_been_sent() {
        let fixture = Fixture::without_account();
        let id = fixture.hold(&["to@remote.test"]);
        let files = Files::of(fixture.root(), &id).unwrap();
        // An entry with the fields of then, claimed the way of then.
        let old = format!(
            r#"{{"id":"{id}","user":"{USER}","mail_from":"{USER}","recipients":["to@remote.test"],"release_at":5,"refused_since":7,"partly_sent":false}}"#
        );
        std::fs::remove_file(&files.json).unwrap();
        std::fs::write(files.json.with_extension("sending"), old).unwrap();
        assert_eq!(recover_at(fixture.root(), fixture.now()).unwrap(), 1);
        assert_eq!(recover_at(fixture.root(), fixture.now()).unwrap(), 0);
        let entry = waiting_for(fixture.root(), USER).unwrap().remove(0);
        assert_eq!((entry.unconfirmed, entry.scheduled_for), (1, Some(5)));
        assert_eq!(entry.release_at, fixture.now() + HOUR);
        assert_eq!(fixture.files().len(), 2);
    }
}
