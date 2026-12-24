//! What an administrator sees of the outbound spools and can do to them, for
//! the console and `rmail_queuectl`.
//!
//! - Listing is bounded: only file names are read for the whole spool; of the
//!   messages on a page (or, with a filter, of a limited number per request)
//!   only the start is read, never the whole message.
//! - Actions name their messages one by one and the spool they are in. A
//!   message that has moved on since it was listed is skipped and reported,
//!   and messages being delivered are never touched.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rmail_common::config::OutboundConfig;
use rmail_common::outbound::{DeliverBy, DeliverByMode, QueueControl, control_path_for_eml};
use rmail_common::terminal::printable;
use serde::Serialize;

use crate::{move_message_and_control, write_control_atomic};

/// Most messages on one page.
pub const MAX_PAGE: usize = 200;
/// Most messages one action can name.
pub const MAX_ACTION: usize = 1_000;
/// How many messages one request looks at, and for how long it opens them,
/// before it answers with what it has and where to go on.
const SCAN_MESSAGES: usize = 10_000;
const SCAN_TIME: Duration = Duration::from_secs(3);
/// How much of a message is read: the envelope and enough of the header to
/// find the subject below a normal number of trace and signature fields.
const HEAD_BYTES: u64 = 32 * 1024;
const MAX_CONTROL_BYTES: u64 = 64 * 1024;
const MAX_SUBJECT_CHARS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Spool {
    Queue,
    Inflight,
    Failed,
    Sent,
}

impl Spool {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "queue" => Self::Queue,
            "inflight" => Self::Inflight,
            "failed" => Self::Failed,
            "sent" => Self::Sent,
            _ => bail!("unknown spool {name:?}; use queue, inflight, failed or sent"),
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queue => "queue",
            Self::Inflight => "inflight",
            Self::Failed => "failed",
            Self::Sent => "sent",
        }
    }

    pub fn dir(self, mail_root: &Path) -> PathBuf {
        let outbound = mail_root.join("outbound");
        match self {
            Self::Queue => outbound.join("maildrop").join("queue"),
            Self::Inflight => outbound.join("maildrop").join("inflight"),
            Self::Failed => outbound.join("failed"),
            Self::Sent => outbound.join("sent"),
        }
    }
}

/// Which messages to show; empty fields match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Part of the envelope sender.
    pub sender: String,
    /// Part of the recipient.
    pub recipient: String,
    /// The recipient's whole domain.
    pub domain: String,
}

impl Filter {
    /// Normalize what an admin typed.
    pub fn new(sender: &str, recipient: &str, domain: &str) -> Self {
        let domain = domain.trim().trim_start_matches('@').to_lowercase();
        Self {
            sender: sender.trim().to_lowercase(),
            recipient: recipient.trim().to_lowercase(),
            // The spool holds the IDNA form of a domain.
            domain: rmail_common::domain::canonicalize_domain(&domain).unwrap_or(domain),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.sender.is_empty() && self.recipient.is_empty() && self.domain.is_empty()
    }

    fn matches(&self, head: &Head) -> bool {
        let contains = |value: &Option<String>, needle: &str| {
            needle.is_empty()
                || value
                    .as_ref()
                    .is_some_and(|value| value.to_lowercase().contains(needle))
        };
        contains(&head.sender, &self.sender)
            && contains(&head.recipient, &self.recipient)
            && (self.domain.is_empty()
                || head
                    .recipient
                    .as_ref()
                    .and_then(|recipient| recipient.rsplit_once('@'))
                    .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(&self.domain)))
    }
}

/// What the start of a spooled message says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Head {
    sender: Option<String>,
    recipient: Option<String>,
    subject: Option<String>,
    deliver_by: Option<DeliverBy>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// The spool file, which names the message in an action.
    pub name: String,
    /// `None` for a report that has no one to bounce to.
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub subject: Option<String>,
    pub size: u64,
    /// Unix seconds.
    pub queued_at: Option<i64>,
    pub control: Option<QueueControl>,
    /// The last error in plain words; `control.last_error` has the original.
    pub problem: Option<String>,
    /// Unix time at which a message still in the queue is returned to its
    /// sender; `None` when it is out of the queue or the settings are not
    /// known.
    pub gives_up_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub entries: Vec<Entry>,
    /// Messages in the spool, whatever the filter.
    pub total: usize,
    /// Pass as `before` for the next page. Set with a short page when a
    /// filtered search stopped at its limit; `None` at the end.
    pub next: Option<String>,
}

/// The names a filter selects, for an action on all of them.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Selection {
    pub names: Vec<String>,
    /// Messages that could not be opened, so may match without being named.
    pub unreadable: usize,
    /// Pass as `before` to go on with the older messages; `None` when all
    /// have been looked at.
    pub next: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Deliver now, with the full time to try again. From `failed` and `sent`
    /// the message goes back to the queue. What was sent goes out a second
    /// time, so that is refused for more than one message at once.
    Retry,
    /// Deliver before messages of a lower priority.
    Promote { priority: i32 },
    /// Remove the message for good.
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub name: String,
    pub reason: String,
    /// The message is still there and could not be changed, rather than
    /// having moved on since it was listed.
    pub failed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub affected: usize,
    pub skipped: Vec<Skipped>,
}

/// Whether `name` can be a message in a spool, rather than a path out of it.
pub fn valid_name(name: &str) -> bool {
    name.len() <= 255
        && name.len() > ".eml".len()
        && name.ends_with(".eml")
        && !name.starts_with('.')
        && !name.contains(['/', '\\', '\0'])
}

struct Names {
    /// Newest first: file names start with the time the message was queued.
    names: Vec<String>,
    total: usize,
    /// There are older ones than those returned.
    more: bool,
}

/// The newest `keep` message names in `dir`, older than `before`. Holds no
/// more than that many in memory, however large the spool is.
fn newest(dir: &Path, before: Option<&str>, keep: usize) -> Result<Names> {
    let mut kept: BinaryHeap<Reverse<String>> = BinaryHeap::with_capacity(keep.min(1_024) + 1);
    let mut total = 0;
    let mut more = false;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Names {
                names: Vec::new(),
                total,
                more,
            });
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !valid_name(&name) || !entry.file_type()?.is_file() {
            continue;
        }
        total += 1;
        if before.is_some_and(|before| name.as_str() >= before) {
            continue;
        }
        kept.push(Reverse(name));
        if kept.len() > keep {
            kept.pop();
            more = true;
        }
    }
    let names = kept
        .into_sorted_vec()
        .into_iter()
        .map(|Reverse(name)| name)
        .collect();
    Ok(Names { names, total, more })
}

fn clean(text: &str, max_chars: usize) -> String {
    let mut cleaned = printable(text)
        .chars()
        .take(max_chars + 1)
        .collect::<String>();
    if cleaned.chars().count() > max_chars {
        cleaned.pop();
        cleaned.push('…');
    }
    cleaned
}

/// Parse the start of a spooled message: rMail's envelope lines, an empty
/// line, then the message as it was submitted.
fn parse_head(data: &[u8]) -> Head {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    let mut head = Head::default();
    for line in lines.by_ref() {
        if line.is_empty() {
            break;
        }
        let address = |value: &str| Some(clean(value.trim(), 1_000)).filter(|v| !v.is_empty());
        if let Some(value) = line.strip_prefix("X-RMail-Envelope-From:") {
            head.sender = address(value);
        } else if let Some(value) = line.strip_prefix("X-RMail-Envelope-To:") {
            head.recipient = address(value);
        } else if let Some(value) = line.strip_prefix("X-RMail-Deliver-By:") {
            head.deliver_by = DeliverBy::decode(value).ok();
        }
    }
    let mut subject: Option<String> = None;
    let mut in_subject = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(subject) = subject.as_mut().filter(|_| in_subject) {
                subject.push(' ');
                subject.push_str(line.trim());
            }
        } else {
            let value = line.split_once(':').and_then(|(name, value)| {
                name.trim_end()
                    .eq_ignore_ascii_case("subject")
                    .then_some(value)
            });
            in_subject = value.is_some();
            // The last one, as mail readers show it.
            subject = value.map(|value| value.trim().to_string()).or(subject);
        }
    }
    head.subject = subject
        .map(|subject| {
            clean(
                rmail_common::mime::decode_rfc2047_words(&subject).trim(),
                MAX_SUBJECT_CHARS,
            )
        })
        .filter(|subject| !subject.is_empty());
    head
}

fn read_start(path: &Path, limit: u64) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let mut data = Vec::new();
    file.take(limit).read_to_end(&mut data)?;
    Ok((data, metadata))
}

fn read_control(eml: &Path) -> Option<QueueControl> {
    let (data, _) = read_start(&control_path_for_eml(eml), MAX_CONTROL_BYTES).ok()?;
    serde_json::from_slice(&data).ok()
}

/// One message for the list, or `None` when it does not match or has left
/// the spool since its name was read.
fn read_entry(
    dir: &Path,
    name: &str,
    filter: &Filter,
    policy: Option<&OutboundConfig>,
) -> Option<Entry> {
    let eml = dir.join(name);
    let (data, metadata) = read_start(&eml, HEAD_BYTES).ok()?;
    let head = parse_head(&data);
    if !filter.matches(&head) {
        return None;
    }
    let control = read_control(&eml);
    let queued_at = control
        .as_ref()
        .map(|control| control.created_at)
        .filter(|created_at| *created_at > 0)
        .or_else(|| {
            let modified = metadata.modified().ok()?;
            let age = modified.duration_since(UNIX_EPOCH).ok()?;
            i64::try_from(age.as_secs()).ok()
        });
    let gives_up_at = policy.and_then(|policy| {
        let since = control
            .as_ref()
            .and_then(|control| control.requeued_at)
            .or(queued_at)?;
        let expires = since.saturating_add(policy.lifetime_seconds(head.sender.is_none()));
        // RFC 2852: the sender may want it back sooner.
        let return_by = head
            .deliver_by
            .filter(|by| by.mode == DeliverByMode::Return)
            .map(|by| by.deadline);
        Some(return_by.map_or(expires, |by| by.min(expires)))
    });
    Some(Entry {
        gives_up_at,
        name: name.to_string(),
        sender: head.sender,
        recipient: head.recipient,
        subject: head.subject,
        size: metadata.len(),
        queued_at,
        problem: control.as_ref().and_then(explain),
        control,
    })
}

/// One page of a spool, newest message first. `policy` tells when queued
/// messages are given up.
pub fn list(
    mail_root: &Path,
    spool: Spool,
    filter: &Filter,
    before: Option<&str>,
    limit: usize,
    policy: Option<&OutboundConfig>,
) -> Result<Page> {
    let policy = policy.filter(|_| matches!(spool, Spool::Queue | Spool::Inflight));
    let limit = limit.clamp(1, MAX_PAGE);
    let dir = spool.dir(mail_root);
    let keep = if filter.is_empty() {
        limit
    } else {
        SCAN_MESSAGES
    };
    let newest = newest(&dir, before, keep)?;
    let started = Instant::now();
    let mut names = newest.names.into_iter();
    let mut entries = Vec::new();
    let mut last = None;
    for name in names.by_ref() {
        entries.extend(read_entry(&dir, &name, filter, policy));
        last = Some(name);
        if entries.len() == limit || started.elapsed() > SCAN_TIME {
            break;
        }
    }
    Ok(Page {
        entries,
        total: newest.total,
        next: last.filter(|_| newest.more || names.len() > 0),
    })
}

/// The names of the messages a filter matches, newest first, for a bulk
/// action that then names exactly those. Looks at a limited number of
/// messages, starting below `before`; go on from `next` for the rest.
pub fn select(
    mail_root: &Path,
    spool: Spool,
    filter: &Filter,
    before: Option<&str>,
) -> Result<Selection> {
    scan(
        &spool.dir(mail_root),
        filter,
        before,
        SCAN_MESSAGES,
        SCAN_TIME,
        |_| true,
    )
}

/// [`select`] through the whole spool, however large it is and however long
/// that takes, for the command line. Messages whose name is not `wanted` are
/// left out without being opened.
pub fn select_all(
    mail_root: &Path,
    spool: Spool,
    filter: &Filter,
    wanted: impl Fn(&str) -> bool,
) -> Result<Selection> {
    scan(
        &spool.dir(mail_root),
        filter,
        None,
        usize::MAX,
        Duration::MAX,
        wanted,
    )
}

fn scan(
    dir: &Path,
    filter: &Filter,
    before: Option<&str>,
    messages: usize,
    time: Duration,
    wanted: impl Fn(&str) -> bool,
) -> Result<Selection> {
    let mut newest = newest(dir, before, messages)?;
    let mut selection = Selection {
        next: newest.names.last().filter(|_| newest.more).cloned(),
        ..Selection::default()
    };
    newest.names.retain(|name| wanted(name));
    if filter.is_empty() {
        selection.names = newest.names;
        return Ok(selection);
    }
    let started = Instant::now();
    let mut names = newest.names.into_iter();
    while let Some(name) = names.next() {
        // Asked after at least one message, so that every request gets further.
        let out_of_time = started.elapsed() > time && names.len() > 0;
        if out_of_time {
            selection.next = Some(name.clone());
        }
        match read_start(&dir.join(&name), HEAD_BYTES) {
            Ok((data, _)) if filter.matches(&parse_head(&data)) => selection.names.push(name),
            Ok(_) => {}
            // Delivered or deleted since its name was read.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => selection.unreadable += 1,
        }
        if out_of_time {
            break;
        }
    }
    Ok(selection)
}

/// Do `action` to exactly the messages in `names`, all in `spool`.
///
/// Requests that make no sense are refused as a whole. A message that cannot
/// be acted on (most often because it was delivered meanwhile) is skipped
/// and reported, and the others go ahead.
pub fn apply(mail_root: &Path, spool: Spool, names: &[String], action: Action) -> Result<Outcome> {
    apply_each(mail_root, spool, names, action, |_| {})
}

/// [`apply`], which calls `before` with each name right before it changes
/// that message.
pub(crate) fn apply_each(
    mail_root: &Path,
    spool: Spool,
    names: &[String],
    action: Action,
    mut before: impl FnMut(&str),
) -> Result<Outcome> {
    if spool == Spool::Inflight {
        bail!("messages that are being delivered cannot be changed");
    }
    if spool != Spool::Queue && matches!(action, Action::Promote { .. }) {
        bail!("only queued messages can be delivered first");
    }
    if names.is_empty() {
        bail!("no messages named");
    }
    if names.len() > MAX_ACTION {
        bail!("at most {MAX_ACTION} messages can be changed at once");
    }
    if let Some(name) = names.iter().find(|name| !valid_name(name)) {
        bail!("invalid message name {name:?}");
    }
    let names = names.iter().collect::<BTreeSet<_>>();
    if spool == Spool::Sent && action == Action::Retry && names.len() > 1 {
        bail!("sent messages can only be sent again one at a time");
    }
    if action == Action::Delete {
        return delete(mail_root, spool, &names, before);
    }
    let mut outcome = Outcome::default();
    for name in names {
        before(name);
        let changed = match action {
            Action::Promote { priority } => change_queued(mail_root, name, |control| {
                control.priority = priority;
            }),
            _ if spool == Spool::Queue => change_queued(mail_root, name, QueueControl::requeue),
            _ => return_to_queue(mail_root, spool, name),
        };
        outcome.record(name, spool, changed);
    }
    Ok(outcome)
}

impl Outcome {
    /// `Ok(false)` means the message is not in the spool any more.
    fn record(&mut self, name: &str, spool: Spool, changed: Result<bool>) {
        let (reason, failed) = match changed {
            Ok(true) => {
                self.affected += 1;
                return;
            }
            Ok(false) => (format!("no longer in {}", spool.as_str()), false),
            Err(error) => (format!("{error:#}"), true),
        };
        self.skipped.push(Skipped {
            name: name.to_string(),
            reason,
            failed,
        });
    }
}

/// Hold the lock that keeps the worker's claims and an administrator's
/// changes to the same message apart, until the returned file is dropped.
///
/// Both move two files; interleaved, one could end up with the other's
/// control record. It is held for one message at a time, never for a delivery.
///
/// The directory itself is locked: a lock file made by `rmail_queuectl` run
/// as root could shut the worker out.
pub(crate) fn lock_spool(maildrop_dir: &Path) -> Result<fs::File> {
    let dir = fs::File::open(maildrop_dir)
        .or_else(|_| {
            fs::create_dir_all(maildrop_dir)?;
            fs::File::open(maildrop_dir)
        })
        .with_context(|| format!("opening {}", maildrop_dir.display()))?;
    // Some network file systems cannot lock a directory. Mail still has to
    // flow there, and without the lock only an ill-timed admin action can
    // cost a message its retry count.
    let _ = dir.lock();
    Ok(dir)
}

fn maildrop(mail_root: &Path) -> PathBuf {
    mail_root.join("outbound").join("maildrop")
}

/// Rewrite the control record of a message that waits in the queue. Under
/// the spool lock, so the worker cannot claim it in between.
fn change_queued(
    mail_root: &Path,
    name: &str,
    change: impl FnOnce(&mut QueueControl),
) -> Result<bool> {
    let _lock = lock_spool(&maildrop(mail_root))?;
    let eml = Spool::Queue.dir(mail_root).join(name);
    if !eml.is_file() {
        return Ok(false);
    }
    let mut control = read_control(&eml).unwrap_or_else(|| QueueControl::new(0));
    change(&mut control);
    write_control_atomic(&control_path_for_eml(&eml), &control)?;
    Ok(true)
}

/// Queue a failed or sent message again, with a new time to live.
fn return_to_queue(mail_root: &Path, spool: Spool, name: &str) -> Result<bool> {
    let _lock = lock_spool(&maildrop(mail_root))?;
    let eml = spool.dir(mail_root).join(name);
    if !eml.is_file() {
        return Ok(false);
    }
    if Spool::Inflight.dir(mail_root).join(name).exists() {
        bail!("it is being delivered");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (head, _) = read_start(&eml, HEAD_BYTES)?;
    if parse_head(&head)
        .deliver_by
        .is_some_and(|by| by.mode == DeliverByMode::Return && now >= by.deadline)
    {
        // The worker would give up at once and report the failure again.
        bail!("the time its sender allowed for delivery has passed, so it can only be deleted");
    }
    let mut control = read_control(&eml).unwrap_or_else(|| QueueControl::new(0));
    control.requeue();
    control.last_error = None;
    control.last_smtp_code = None;
    control.last_enhanced_status = None;
    // Reset where it is first: after a crash the message is either still in
    // its old spool or in the queue with a fresh record.
    write_control_atomic(&control_path_for_eml(&eml), &control)?;
    move_message_and_control(&eml, &Spool::Queue.dir(mail_root).join(name))?;
    Ok(true)
}

/// Remove messages for good. The message goes first and its control record
/// after that has reached the disk: a message whose record is gone would be
/// taken for a new one and delivered, while a record without a message does
/// nothing and is swept up when the worker starts.
fn delete(
    mail_root: &Path,
    spool: Spool,
    names: &BTreeSet<&String>,
    mut before: impl FnMut(&str),
) -> Result<Outcome> {
    let dir = spool.dir(mail_root);
    let maildrop = maildrop(mail_root);
    let mut outcome = Outcome::default();
    let mut removed = Vec::new();
    for name in names {
        let eml = dir.join(name);
        before(name);
        let result = lock_spool(&maildrop).and_then(|_lock| match fs::remove_file(&eml) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        });
        if matches!(result, Ok(true)) {
            removed.push(eml);
        }
        outcome.record(name, spool, result);
    }
    if removed.is_empty() {
        return Ok(outcome);
    }
    File::open(&dir)?.sync_all()?;
    let _lock = lock_spool(&maildrop)?;
    for eml in removed {
        // A record left behind is harmless, see above.
        let _ = fs::remove_file(control_path_for_eml(&eml));
    }
    Ok(outcome)
}

/// Say what went wrong in words an admin can act on, from the enhanced
/// status code (RFC 3463), the reply code or rMail's own message.
pub fn explain(control: &QueueControl) -> Option<String> {
    let error = control.last_error.as_deref()?;
    // What the worker puts before the last error of an expired message.
    if let Some((hours, reason)) = error
        .strip_prefix("not delivered within ")
        .and_then(|rest| rest.split_once(" hours; "))
    {
        return Some(format!(
            "Given up after {hours} hours. {}",
            explain_error(control, reason)
        ));
    }
    Some(explain_error(control, error))
}

fn explain_error(control: &QueueControl, error: &str) -> String {
    let lower = error.to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));
    let detail = control
        .last_enhanced_status
        .as_deref()
        .and_then(|status| status.split_once('.'))
        .map(|(_, detail)| detail);
    let code = control.last_smtp_code;
    let text = if lower == "deleted by admin" {
        "Deleted by an administrator."
    } else if has(&["(deliverby)"]) || detail == Some("4.7") {
        "It could not be delivered in the time allowed."
    } else if has(&["auth rejected"]) {
        if code.is_some_and(|code| code < 500) {
            "The relay could not check the user name and password set for it."
        } else {
            "The relay did not accept the user name and password set for it. Correct them on the Routing page."
        }
    } else if has(&["its credentials are not sent"]) {
        "The connection to the relay is not secure, so the user name and password set for it were not sent."
    } else if has(&["does not offer auth"]) {
        "The relay offers no way to sign in that this server supports."
    } else if has(&["greylist", "graylist"]) {
        "The recipient's server makes unknown senders wait (greylisting). A later attempt normally succeeds."
    } else if has(&["null mx"]) {
        "The recipient's domain does not accept mail."
    } else if let Some(text) = detail.and_then(explain_status) {
        text
    } else if let Some(code) = code {
        match code {
            552 => "The recipient's mailbox is full, or the message is too large.",
            550 | 551 | 553 => {
                "The recipient's server refused the message. The address may not exist, or the server blocks this one."
            }
            400..=499 => "The recipient's server asked to try again later.",
            _ => "The recipient's server refused the message.",
        }
    } else if has(&["failed to connect", "connection refused", "unreachable"]) {
        "The recipient's server could not be reached."
    } else if has(&["mta-sts", "starttls", "tls", "certificate", "dane"]) {
        "A secure connection to the recipient's server could not be set up."
    } else if has(&["resolving", "no addresses found", "dns"]) {
        "The recipient's domain could not be looked up in DNS."
    } else if has(&["timed out", "timeout"]) {
        "The recipient's server took too long to answer."
    } else if has(&["connection closed", "connection reset", "broken pipe"]) {
        "The recipient's server closed the connection."
    } else if has(&["does not support required"]) {
        "The recipient's server cannot take this kind of message."
    } else if has(&["no envelope recipient", "queue metadata", "queued message"]) {
        "The message in the queue is damaged."
    } else {
        "Delivery failed."
    };
    text.to_string()
}

fn explain_status(detail: &str) -> Option<&'static str> {
    Some(match detail {
        "1.1" | "1.6" => "The recipient's server says the address does not exist.",
        "1.2" => "The recipient's domain does not exist or takes no mail.",
        "1.3" => "The recipient's address is not valid.",
        "1.10" => "The recipient's domain does not accept mail.",
        "1.8" | "1.7" => "The recipient's server does not accept the sender's address.",
        "2.1" => "The recipient's mailbox is disabled.",
        "2.2" => "The recipient's mailbox is full.",
        "2.3" | "3.4" => "The message is too large for the recipient's server.",
        "3.1" => "The recipient's server is out of space.",
        "3.2" | "4.5" => "The recipient's server is too busy.",
        "4.1" | "4.2" => "The recipient's server could not be reached.",
        "4.3" | "4.4" => "The recipient's domain could not be looked up in DNS.",
        "4.6" => "The message went round in circles between servers.",
        "7.8" => "The relay did not accept the user name and password set for it.",
        "7.20" | "7.21" | "7.22" => {
            "The recipient's server did not accept the message's DKIM signature."
        }
        "7.23" | "7.24" => "The recipient's server says SPF does not allow this server to send.",
        "7.25" => "The recipient's server wants a matching reverse DNS name for this server.",
        "7.26" => {
            "The recipient's server could not verify the sender's domain (SPF, DKIM or DMARC)."
        }
        "7.30" | "7.10" => {
            "The message has to travel encrypted and the recipient's server cannot do that."
        }
        "7.0" | "7.1" | "7.2" | "7.27" | "7.28" | "7.29" => {
            "The recipient's server refused the message under its own rules, often because it suspects spam."
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{QueueIndex, recover_abandoned_inflight};

    fn put(root: &Path, spool: Spool, name: &str, from: &str, to: &str) -> PathBuf {
        let dir = spool.dir(root);
        fs::create_dir_all(&dir).unwrap();
        let eml = dir.join(name);
        fs::write(
            &eml,
            format!(
                "X-RMail-Envelope-From: {from}\r\nX-RMail-Envelope-To: {to}\r\n\r\n\
                 Received: from x\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\n and more\r\nTo: x\r\n\r\nSubject: body\r\n"
            ),
        )
        .unwrap();
        let mut control = QueueControl::new(0);
        control.attempts = 3;
        control.next_try = Some(i64::MAX);
        control.created_at = 1_700_000_000;
        control.last_error = Some("RCPT TO rejected: 550 5.1.1 (no such user)".into());
        control.last_smtp_code = Some(550);
        control.last_enhanced_status = Some("5.1.1".into());
        fs::write(
            control_path_for_eml(&eml),
            serde_json::to_vec(&control).unwrap(),
        )
        .unwrap();
        eml
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn listed(page: &Page) -> Vec<&str> {
        page.entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn the_subject_is_the_last_one_with_its_folds() {
        for (fields, subject) in [
            ("Subject: one\r\n more\r\nTo: x\r\n y", Some("one more")),
            (
                "Subject: one\r\n more\r\nSUBJECT : two\r\n\tlines\r\nTo: x",
                Some("two lines"),
            ),
            ("To: x\r\n Subject: folded", None),
        ] {
            let head = parse_head(format!("\r\n{fields}\r\n\r\nSubject: no\r\n").as_bytes());
            assert_eq!(head.subject.as_deref(), subject, "{fields}");
        }
    }

    #[test]
    fn a_page_shows_envelope_subject_and_a_readable_error() {
        let td = tempfile::tempdir().unwrap();
        put(
            td.path(),
            Spool::Failed,
            "1.eml",
            "ann@example.test",
            "bob@far.test",
        );
        let page = list(td.path(), Spool::Failed, &Filter::default(), None, 50, None).unwrap();
        let entry = &page.entries[0];
        assert_eq!(entry.sender.as_deref(), Some("ann@example.test"));
        assert_eq!(entry.recipient.as_deref(), Some("bob@far.test"));
        assert_eq!(entry.subject.as_deref(), Some("Grüße and more"));
        assert_eq!(entry.queued_at, Some(1_700_000_000));
        assert_eq!(
            entry.problem.as_deref(),
            Some("The recipient's server says the address does not exist.")
        );
        let control = entry.control.as_ref().unwrap();
        assert!(control.last_error.as_ref().unwrap().contains("550 5.1.1"));
    }

    #[test]
    fn waiting_messages_say_when_they_are_given_up() {
        const HOUR: i64 = 3600;
        const QUEUED: i64 = 1_700_000_000;
        let td = tempfile::tempdir().unwrap();
        put(td.path(), Spool::Queue, "4.eml", "a@b.test", "c@d.test");
        put(td.path(), Spool::Queue, "3.eml", "", "c@d.test");
        let limited = put(td.path(), Spool::Queue, "2.eml", "a@b.test", "c@d.test");
        let text = fs::read_to_string(&limited).unwrap();
        fs::write(
            &limited,
            format!("X-RMail-Deliver-By: {};R\r\n{text}", QUEUED + 60),
        )
        .unwrap();
        let retried = put(td.path(), Spool::Queue, "1.eml", "a@b.test", "c@d.test");
        let mut control = read_control(&retried).unwrap();
        control.requeued_at = Some(QUEUED + HOUR);
        write_control_atomic(&control_path_for_eml(&retried), &control).unwrap();
        put(td.path(), Spool::Failed, "1.eml", "a@b.test", "c@d.test");

        let policy = OutboundConfig::default();
        let shown = |spool, policy| {
            list(td.path(), spool, &Filter::default(), None, 50, policy)
                .unwrap()
                .entries
                .iter()
                .map(|entry| entry.gives_up_at.map(|at| at - QUEUED))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            shown(Spool::Queue, Some(&policy)),
            [
                Some(120 * HOUR),
                Some(48 * HOUR),
                Some(60),
                Some(121 * HOUR)
            ]
        );
        assert_eq!(shown(Spool::Failed, Some(&policy)), [None]);
        assert_eq!(shown(Spool::Queue, None), [None; 4]);
    }

    #[test]
    fn hostile_and_damaged_messages_are_listed_without_reading_them_whole() {
        let td = tempfile::tempdir().unwrap();
        let dir = Spool::Queue.dir(td.path());
        fs::create_dir_all(&dir).unwrap();
        // A sparse 1 GiB message: only its start is read.
        let big = File::create(dir.join("3.eml")).unwrap();
        big.set_len(1 << 30).unwrap();
        fs::write(dir.join("2.eml"), [0xff, 0xfe, b'\n', b'\n', b'S']).unwrap();
        fs::write(dir.join("2.eml.json"), b"not json").unwrap();
        fs::write(
            dir.join("1.eml"),
            format!(
                "X-RMail-Envelope-To: a@b.test\r\n\r\nSubject: {}\u{7}\r\n",
                "x".repeat(20_000)
            ),
        )
        .unwrap();
        fs::write(dir.join("0.eml"), b"").unwrap();
        fs::write(dir.join(".hidden.eml"), b"").unwrap();
        let started = Instant::now();
        let page = list(td.path(), Spool::Queue, &Filter::default(), None, 50, None).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(listed(&page), ["3.eml", "2.eml", "1.eml", "0.eml"]);
        assert_eq!(page.entries[0].size, 1 << 30);
        assert!(page.entries[1].control.is_none());
        let subject = page.entries[2].subject.as_ref().unwrap();
        assert_eq!(subject.chars().count(), MAX_SUBJECT_CHARS + 1);
    }

    #[test]
    fn pages_are_newest_first_and_do_not_overlap() {
        let td = tempfile::tempdir().unwrap();
        for n in 0..5 {
            put(
                td.path(),
                Spool::Sent,
                &format!("10{n}.eml"),
                "a@example.test",
                "b@far.test",
            );
        }
        let page = |before: Option<&str>| {
            list(td.path(), Spool::Sent, &Filter::default(), before, 2, None).unwrap()
        };
        let first = page(None);
        assert_eq!(listed(&first), ["104.eml", "103.eml"]);
        assert_eq!(first.total, 5);
        // A message that arrives meanwhile does not shift the next page.
        put(td.path(), Spool::Sent, "105.eml", "a@b.test", "b@far.test");
        let second = page(first.next.as_deref());
        assert_eq!(listed(&second), ["102.eml", "101.eml"]);
        let third = page(second.next.as_deref());
        assert_eq!(listed(&third), ["100.eml"]);
        assert_eq!(third.next, None);
        let missing = tempfile::tempdir().unwrap();
        let empty = list(
            missing.path(),
            Spool::Sent,
            &Filter::default(),
            None,
            2,
            None,
        )
        .unwrap();
        assert_eq!((empty.total, empty.next), (0, None));
    }

    #[test]
    fn filters_look_at_the_envelope_not_the_file_name() {
        let td = tempfile::tempdir().unwrap();
        for (name, from, to) in [
            ("1.far_test.eml", "ann@example.test", "bob@far.test"),
            ("2.eml", "ann@example.test", "bob@sub.far.test"),
            ("3.eml", "eve@example.test", "Zoe@FAR.test"),
        ] {
            put(td.path(), Spool::Failed, name, from, to);
        }
        let find = |sender: &str, recipient: &str, domain: &str| {
            let filter = Filter::new(sender, recipient, domain);
            let page = list(td.path(), Spool::Failed, &filter, None, 50, None).unwrap();
            let selection = select(td.path(), Spool::Failed, &filter, None).unwrap();
            assert_eq!(selection.next, None);
            assert_eq!(listed(&page), selection.names);
            selection.names
        };
        assert_eq!(find("ANN@", "", ""), ["2.eml", "1.far_test.eml"]);
        assert_eq!(find("", "", "@far.test"), ["3.eml", "1.far_test.eml"]);
        assert_eq!(find("", "zoe", ""), ["3.eml"]);
        assert_eq!(find("ann", "", "far.test"), ["1.far_test.eml"]);
        assert!(find("", "far_test", "").is_empty());
        assert_eq!(find("", "", "").len(), 3);
    }

    #[test]
    fn a_selection_goes_on_past_what_one_request_looks_at() {
        let td = tempfile::tempdir().unwrap();
        let dir = Spool::Failed.dir(td.path());
        for n in 0..7 {
            let to = if n % 3 == 0 {
                "b@old.test"
            } else {
                "b@new.test"
            };
            put(
                td.path(),
                Spool::Failed,
                &format!("10{n}.eml"),
                "a@b.test",
                to,
            );
        }
        let old = Filter::new("", "", "old.test");
        for (filter, time, expected) in [
            (&old, SCAN_TIME, vec!["106.eml", "103.eml", "100.eml"]),
            // Out of time after every single message.
            (&old, Duration::ZERO, vec!["106.eml", "103.eml", "100.eml"]),
            (
                &Filter::default(),
                SCAN_TIME,
                vec![
                    "106.eml", "105.eml", "104.eml", "103.eml", "102.eml", "101.eml", "100.eml",
                ],
            ),
        ] {
            let mut found = Vec::new();
            let mut before = None;
            let mut requests = 0;
            loop {
                let part = scan(&dir, filter, before.as_deref(), 2, time, |_| true).unwrap();
                found.extend(part.names);
                requests += 1;
                assert!(requests <= 8, "no progress past {before:?}");
                before = part.next;
                if before.is_none() {
                    break;
                }
            }
            assert_eq!(found, expected);
            assert!(requests > 1);
            let all = select_all(td.path(), Spool::Failed, filter, |_| true).unwrap();
            assert_eq!((all.names, all.next), (names(&expected), None));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_selection_counts_what_it_could_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::tempdir().unwrap();
        put(td.path(), Spool::Failed, "2.eml", "a@b.test", "c@d.test");
        let eml = put(td.path(), Spool::Failed, "1.eml", "a@b.test", "c@d.test");
        fs::set_permissions(&eml, fs::Permissions::from_mode(0o0)).unwrap();
        if File::open(&eml).is_ok() {
            return; // root reads everything
        }
        let filter = Filter::new("", "", "d.test");
        let selection = select_all(td.path(), Spool::Failed, &filter, |_| true).unwrap();
        assert_eq!(selection.names, ["2.eml"]);
        assert_eq!(selection.unreadable, 1);
        // One that was not asked for does not matter.
        let selection = select_all(td.path(), Spool::Failed, &filter, |name| name != "1.eml");
        let selection = selection.unwrap();
        assert_eq!(selection.names, ["2.eml"]);
        assert_eq!(selection.unreadable, 0);
    }

    #[test]
    fn a_message_past_its_delivery_deadline_is_not_tried_again() {
        let td = tempfile::tempdir().unwrap();
        for (name, deliver_by) in [
            ("1.eml", "1700000000;R"),
            ("2.eml", "1700000000;N"),
            ("3.eml", "99999999999;R"),
        ] {
            let eml = put(td.path(), Spool::Failed, name, "a@b.test", "c@d.test");
            let message = fs::read_to_string(&eml).unwrap();
            fs::write(
                &eml,
                format!("X-RMail-Deliver-By: {deliver_by}\r\n{message}"),
            )
            .unwrap();
        }
        let outcome = apply(
            td.path(),
            Spool::Failed,
            &names(&["1.eml", "2.eml", "3.eml"]),
            Action::Retry,
        )
        .unwrap();
        assert_eq!(outcome.affected, 2);
        assert_eq!(outcome.skipped.len(), 1);
        assert_eq!(outcome.skipped[0].name, "1.eml");
        assert!(outcome.skipped[0].failed);
        assert!(
            outcome.skipped[0]
                .reason
                .contains("time its sender allowed")
        );
        // It stays as it was.
        let kept = read_control(&Spool::Failed.dir(td.path()).join("1.eml")).unwrap();
        assert_eq!((kept.attempts, kept.requeued_at), (3, None));
    }

    #[test]
    fn delete_removes_exactly_the_named_messages_and_their_records() {
        let td = tempfile::tempdir().unwrap();
        for spool in [Spool::Queue, Spool::Failed, Spool::Sent] {
            for name in ["1.eml", "11.eml"] {
                put(td.path(), spool, name, "a@b.test", "c@d.test");
            }
        }
        let outcome = apply(
            td.path(),
            Spool::Failed,
            &names(&["1.eml", "1.eml", "gone.eml"]),
            Action::Delete,
        )
        .unwrap();
        assert_eq!(outcome.affected, 1);
        assert_eq!(outcome.skipped.len(), 1);
        assert_eq!(outcome.skipped[0].name, "gone.eml");
        let failed = Spool::Failed.dir(td.path());
        assert!(!failed.join("1.eml").exists());
        assert!(!failed.join("1.eml.json").exists());
        assert!(failed.join("11.eml").exists() && failed.join("11.eml.json").exists());
        for spool in [Spool::Queue, Spool::Sent] {
            assert_eq!(
                select(td.path(), spool, &Filter::default(), None)
                    .unwrap()
                    .names
                    .len(),
                2
            );
        }
        // Deleting from the queue removes too, rather than moving to failed.
        apply(td.path(), Spool::Queue, &names(&["1.eml"]), Action::Delete).unwrap();
        assert!(!Spool::Queue.dir(td.path()).join("1.eml").exists());
        assert!(!failed.join("1.eml").exists());
    }

    #[test]
    fn bulk_actions_and_the_sent_cleanup_share_the_spool() {
        let td = tempfile::tempdir().unwrap();
        let all = (100..200).map(|n| format!("{n}.eml")).collect::<Vec<_>>();
        for name in &all {
            put(td.path(), Spool::Sent, name, "a@b.test", "c@d.test");
        }
        let maildrop = maildrop(td.path());
        fs::create_dir_all(&maildrop).unwrap();
        let start = std::sync::Barrier::new(2);
        let (removed, outcome) = std::thread::scope(|scope| {
            let cleanup = scope.spawn(|| {
                start.wait();
                crate::remove_old_sent(&maildrop, 0).unwrap()
            });
            start.wait();
            let outcome = apply(td.path(), Spool::Sent, &all, Action::Delete).unwrap();
            (cleanup.join().unwrap(), outcome)
        });
        // Each message was deleted by one of them, and the other took it for gone.
        assert_eq!(removed + outcome.affected, 100);
        assert_eq!(outcome.skipped.len(), removed);
        assert!(outcome.skipped.iter().all(|skipped| !skipped.failed));
        let left = fs::read_dir(Spool::Sent.dir(td.path())).unwrap().count();
        assert_eq!(left, 0, "no control record is left behind either");
    }

    #[test]
    fn a_delete_cut_short_never_leaves_a_message_that_would_be_sent() {
        let td = tempfile::tempdir().unwrap();
        let eml = put(td.path(), Spool::Queue, "1.eml", "a@b.test", "c@d.test");
        // Power lost after the message was removed, before its record was.
        fs::remove_file(&eml).unwrap();
        let maildrop = td.path().join("outbound/maildrop");
        assert_eq!(recover_abandoned_inflight(&maildrop).unwrap(), 0);
        assert!(!control_path_for_eml(&eml).exists());
        assert!(QueueIndex::new(&maildrop).claim(5).unwrap().is_none());
    }

    #[test]
    fn messages_in_flight_are_never_touched() {
        let td = tempfile::tempdir().unwrap();
        let eml = put(td.path(), Spool::Inflight, "1.eml", "a@b.test", "c@d.test");
        for action in [
            Action::Retry,
            Action::Delete,
            Action::Promote { priority: 9 },
        ] {
            assert!(apply(td.path(), Spool::Inflight, &names(&["1.eml"]), action).is_err());
            // Nor through another spool's name for it.
            let outcome = apply(td.path(), Spool::Queue, &names(&["1.eml"]), action).unwrap();
            assert_eq!(outcome.affected, 0);
            assert_eq!(outcome.skipped[0].reason, "no longer in queue");
        }
        assert!(eml.exists() && control_path_for_eml(&eml).exists());
        assert!(!Spool::Queue.dir(td.path()).join("1.eml.json").exists());
    }

    #[test]
    fn retry_returns_a_failed_message_with_a_fresh_record() {
        let td = tempfile::tempdir().unwrap();
        put(td.path(), Spool::Failed, "1.eml", "a@b.test", "c@d.test");
        let outcome = apply(td.path(), Spool::Failed, &names(&["1.eml"]), Action::Retry).unwrap();
        assert_eq!(outcome.affected, 1);
        assert!(!Spool::Failed.dir(td.path()).join("1.eml.json").exists());
        let queued = Spool::Queue.dir(td.path()).join("1.eml");
        let control = read_control(&queued).unwrap();
        assert_eq!(control.attempts, 0);
        assert_eq!(control.next_try, None);
        assert_eq!(control.last_error, None);
        // Its time starts again, but reports still name the real arrival.
        assert!(control.queued_since() > 1_700_000_000);
        assert_eq!(control.created_at, 1_700_000_000);
    }

    #[test]
    fn sent_messages_are_sent_again_only_one_at_a_time() {
        let td = tempfile::tempdir().unwrap();
        for name in ["1.eml", "2.eml"] {
            put(td.path(), Spool::Sent, name, "a@b.test", "c@d.test");
        }
        let retry = |list: &[&str]| apply(td.path(), Spool::Sent, &names(list), Action::Retry);
        assert!(retry(&["1.eml", "2.eml"]).is_err());
        assert!(!Spool::Queue.dir(td.path()).exists());
        assert_eq!(retry(&["2.eml"]).unwrap().affected, 1);
        assert!(Spool::Queue.dir(td.path()).join("2.eml").exists());
        assert!(Spool::Sent.dir(td.path()).join("1.eml").exists());
    }

    #[test]
    fn queued_messages_are_retried_and_promoted_in_place() {
        let td = tempfile::tempdir().unwrap();
        let eml = put(td.path(), Spool::Queue, "1.eml", "a@b.test", "c@d.test");
        let one = names(&["1.eml"]);
        apply(
            td.path(),
            Spool::Queue,
            &one,
            Action::Promote { priority: 10 },
        )
        .unwrap();
        let control = read_control(&eml).unwrap();
        assert_eq!((control.priority, control.attempts), (10, 3));
        apply(td.path(), Spool::Queue, &one, Action::Retry).unwrap();
        let control = read_control(&eml).unwrap();
        assert_eq!((control.priority, control.attempts), (10, 0));
        assert!(control.queued_since() > 1_700_000_000);
        assert_eq!(control.next_try, None);
        // Promoting what was sent would send it again under another name.
        put(td.path(), Spool::Sent, "2.eml", "a@b.test", "c@d.test");
        for spool in [Spool::Sent, Spool::Failed] {
            let promote = Action::Promote { priority: 1 };
            assert!(apply(td.path(), spool, &names(&["2.eml"]), promote).is_err());
        }
    }

    #[test]
    fn a_claim_and_an_action_never_split_a_message_from_its_record() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let all = (0..60).map(|n| format!("{n}.eml")).collect::<Vec<_>>();
        for name in &all {
            let eml = put(&root, Spool::Queue, name, "a@b.test", "c@d.test");
            let mut control = read_control(&eml).unwrap();
            control.next_try = None;
            write_control_atomic(&control_path_for_eml(&eml), &control).unwrap();
        }
        let worker = {
            let maildrop = root.join("outbound/maildrop");
            std::thread::spawn(move || {
                let mut claimed = 0;
                for _ in 0..40 {
                    claimed += usize::from(
                        QueueIndex::new(&maildrop)
                            .claim(usize::MAX)
                            .unwrap()
                            .is_some(),
                    );
                }
                claimed
            })
        };
        let mut deleted = 0;
        for (n, name) in all.iter().enumerate().rev() {
            let action = if n % 2 == 0 {
                Action::Delete
            } else {
                Action::Retry
            };
            let outcome = apply(&root, Spool::Queue, std::slice::from_ref(name), action).unwrap();
            if action == Action::Delete {
                deleted += outcome.affected;
            }
        }
        let claimed = worker.join().unwrap();
        let mut left = 0;
        for spool in [Spool::Queue, Spool::Inflight] {
            for entry in fs::read_dir(spool.dir(&root)).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                let dir = spool.dir(&root);
                match name.strip_suffix(".json") {
                    Some(eml) => assert!(dir.join(eml).exists(), "stray record {name}"),
                    None => {
                        assert!(control_path_for_eml(&dir.join(&name)).exists(), "{name}");
                        left += 1;
                    }
                }
            }
        }
        assert_eq!(left + deleted, all.len());
        assert_eq!(
            select(&root, Spool::Inflight, &Filter::default(), None)
                .unwrap()
                .names
                .len(),
            claimed
        );
    }

    #[test]
    fn requests_that_are_not_a_plain_selection_are_refused() {
        let td = tempfile::tempdir().unwrap();
        for name in ["../1.eml", "a/b.eml", ".eml", "1", "*", ".x.eml", ""] {
            assert!(
                apply(td.path(), Spool::Failed, &names(&[name]), Action::Delete).is_err(),
                "{name:?}"
            );
        }
        assert!(apply(td.path(), Spool::Failed, &[], Action::Delete).is_err());
        let many = vec!["1.eml".to_string(); MAX_ACTION + 1];
        assert!(apply(td.path(), Spool::Failed, &many, Action::Delete).is_err());
    }

    #[test]
    fn errors_are_explained_from_codes_and_from_our_own_messages() {
        let explain_with = |error: &str, code: Option<u16>, status: Option<&str>| {
            let mut control = QueueControl::new(0);
            control.last_error = Some(error.into());
            control.last_smtp_code = code;
            control.last_enhanced_status = status.map(str::to_string);
            explain(&control).unwrap()
        };
        assert!(explain_with("x", Some(452), Some("4.2.2")).contains("mailbox is full"));
        assert!(explain_with("x", Some(451), None).contains("try again later"));
        assert!(explain_with("x", Some(554), Some("5.9.9")).contains("refused"));
        assert!(
            explain_with("resolving recipient MX records", None, None).contains("looked up in DNS")
        );
        assert!(
            explain_with(
                "failed to connect to mx.far.test:25 at any resolved address (192.0.2.1:25: timed out after 10s)",
                None,
                None
            )
            .contains("could not be reached")
        );
        assert_eq!(
            explain_with(
                "not delivered within 120 hours; RCPT TO rejected: 452 4.2.2 full",
                Some(452),
                Some("4.2.2")
            ),
            "Given up after 120 hours. The recipient's mailbox is full."
        );
        // The worker's own errors, which come without a reply code.
        for (error, status, expected) in [
            (
                "recipient domain far.test does not exist",
                Some("5.1.2"),
                "does not exist",
            ),
            (
                "recipient domain far.test publishes a Null MX record",
                Some("5.1.10"),
                "does not accept mail",
            ),
            (
                "remote host mx.far.test refused STARTTLS: 454 4.7.0 not now",
                None,
                "secure connection",
            ),
            (
                "TLS handshake with mx.far.test timed out",
                None,
                "secure connection",
            ),
            ("timed out waiting for SMTP reply", None, "took too long"),
            (
                "timed out sending to the SMTP server",
                None,
                "took too long",
            ),
            (
                "relay mx.far.test does not offer TLS, so its credentials are not sent",
                None,
                "were not sent",
            ),
            (
                "relay mx.far.test does not offer AUTH PLAIN",
                None,
                "no way to sign in",
            ),
        ] {
            let text = explain_with(error, None, status);
            assert!(text.contains(expected), "{error}: {text}");
        }
        assert!(explain_with("STARTTLS", None, None).contains("secure connection"));
        assert_eq!(explain_with("odd", None, None), "Delivery failed.");
        assert_eq!(explain(&QueueControl::new(0)), None);
    }
}
