//! What happened to a message: the searchable part of the tracking history.
//!
//! `events` holds every protocol step under a tracking id. Two smaller tables
//! beside it hold one row for each message and one for each of its recipients
//! with what became of it, kept up to date in the transaction that stores the
//! event. Searches read only these, by exact values that have an index, so
//! that they stay quick over millions of events.
//!
//! Nothing here holds a subject or any other part of a message's content than
//! its Message-ID.

#[cfg(test)]
mod tests;
mod timeline;

pub use timeline::{History, Level, Related, Step, history};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::outbound::{QueueControl, control_path_for_eml};
use crate::tracking::{self, TrackingEvent, truncate};

/// Most messages on one page.
pub const MAX_PAGE: usize = 200;
/// How long the database may work on one search.
const SEARCH_TIME: Duration = Duration::from_secs(4);
/// How long a search looks for more messages before it shows those it has.
const LOOKING_TIME: Duration = Duration::from_secs(2);
/// Messages looked at in one go when the queue has a say in the outcome.
const CANDIDATES: usize = 500;
/// A sender with fewer messages than this is looked through for an outcome.
/// One with more is a large part of what its domain sends, and that has an
/// index by outcome.
const FEW_MESSAGES: usize = 2_000;
/// Time spans with refusals that were only counted, shown with the results.
const LISTED_COUNTS: usize = 10;
/// Longest search text. A Message-ID is the longest thing to look for.
const MAX_QUERY_BYTES: usize = 1_000;
const MAX_ADDRESS_BYTES: usize = 320;
const MAX_FACT_BYTES: usize = 512;
const MAX_REASON_BYTES: usize = 512;
const MAX_TARGETS: usize = 50;
/// How many addresses the start of one may stand for.
const MAX_COMPLETIONS: usize = 40;
/// Recipients shown for a message in the results, and in its history.
const LISTED_RECIPIENTS: usize = 5;
const SHOWN_RECIPIENTS: usize = 1_000;
/// A message leaves the queue a moment before the history says so.
const SETTLE_MS: i64 = 60_000;

/// What became of a message for one recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Named as a recipient, but the message was never sent.
    Unfinished,
    /// In a mailbox here, or taken by the recipient's server.
    Delivered,
    /// Stored in the Junk folder.
    Junk,
    /// In the outbound queue.
    Waiting,
    /// Refused for good before this server took it.
    Refused,
    /// Refused for now; the sending server tries again.
    Deferred,
    /// Taken, and given up later.
    Bounced,
    /// Waiting for the time its sender chose.
    Held,
    /// Thrown away by a filter rule.
    Discarded,
    /// Passed on to other addresses, which have their own outcome.
    Forwarded,
    /// Taken back by its sender or deleted by an administrator.
    Cancelled,
    /// Not in the queue any more, and nothing says why.
    #[serde(other)]
    Unknown,
}

impl Outcome {
    pub const ALL: [Self; 12] = [
        Self::Unfinished,
        Self::Delivered,
        Self::Junk,
        Self::Waiting,
        Self::Refused,
        Self::Deferred,
        Self::Bounced,
        Self::Held,
        Self::Discarded,
        Self::Forwarded,
        Self::Cancelled,
        Self::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unfinished => "unfinished",
            Self::Delivered => "delivered",
            Self::Junk => "junk",
            Self::Waiting => "waiting",
            Self::Refused => "refused",
            Self::Deferred => "deferred",
            Self::Bounced => "bounced",
            Self::Held => "held",
            Self::Discarded => "discarded",
            Self::Forwarded => "forwarded",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    fn stored(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == name)
            .unwrap_or(Self::Unknown)
    }

    pub fn parse(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == name)
            .with_context(|| {
                let names: Vec<_> = Self::ALL.iter().map(|outcome| outcome.as_str()).collect();
                format!("unknown outcome {name:?}; use {}", names.join(", "))
            })
    }

    /// Whether this server took the message, whatever became of it then.
    pub fn is_taken(self) -> bool {
        !matches!(self, Self::Unfinished | Self::Refused | Self::Deferred)
    }

    /// What an SMTP reply that refuses something means for the message.
    pub fn of_refusal(code: Option<u16>) -> Self {
        match code {
            Some(400..=499) => Self::Deferred,
            _ => Self::Refused,
        }
    }
}

/// Who and what an event is about. The reason goes into the event's `detail`
/// and the reply code into `smtp_code`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// Envelope sender; empty for a report, which has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// The addresses the recipient stands for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// The mailbox whose rule or forwarding named the recipient.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// What this makes of the recipient, or without one, of every recipient
    /// that is still undecided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    /// The Message-ID header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The other server, or what the client called itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The account that signed in to send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    /// The message's file in the outbound queue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_file: Option<String>,
    /// Which attempt to send it this is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// When something happens next, in Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_at: Option<i64>,
    /// Tracking id of the message this one was made from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Tracking id of a message made from this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child: Option<String>,
}

impl Facts {
    /// `outcome` for `recipient`.
    pub fn of(recipient: impl Into<String>, outcome: Outcome) -> Self {
        Self {
            recipient: Some(recipient.into()),
            outcome: Some(outcome),
            ..Default::default()
        }
    }

    pub(crate) fn sanitize(&mut self) {
        let clean = |text: &mut String, limit: usize| {
            if text.contains(char::is_control) {
                *text = text.replace(char::is_control, " ");
            }
            truncate(text, limit);
        };
        for address in [&mut self.sender, &mut self.recipient, &mut self.via]
            .into_iter()
            .flatten()
        {
            clean(address, MAX_ADDRESS_BYTES);
        }
        self.targets.truncate(MAX_TARGETS);
        for target in &mut self.targets {
            clean(target, MAX_ADDRESS_BYTES);
        }
        for text in [
            &mut self.header_id,
            &mut self.folder,
            &mut self.host,
            &mut self.user,
            &mut self.queue_file,
            &mut self.parent,
            &mut self.child,
        ]
        .into_iter()
        .flatten()
        {
            clean(text, MAX_FACT_BYTES);
        }
        if let Some(id) = self.header_id.as_mut() {
            *id = bare_message_id(id).to_string();
        }
        self.header_id.take_if(|id| id.is_empty());
    }
}

/// Ties a message this server writes because of another one, a report or an
/// automatic reply, to that one.
#[derive(Debug)]
pub struct Link {
    service: &'static str,
    source: String,
    made: String,
    /// From before the message is in the queue: it can be sent before
    /// anything else happens.
    at_ms: i64,
}

impl Link {
    /// For the message `made` that is about to be queued because of `source`;
    /// both are tracking ids.
    pub fn new(service: &'static str, source: &str, made: &str) -> Self {
        Self {
            service,
            source: source.to_string(),
            made: made.to_string(),
            at_ms: tracking::now_millis(),
        }
    }

    /// The events for both messages once it is queued as `file`. `account`
    /// is whose automatic reply it is; without one it is a report.
    pub fn queued(self, recipient: &str, file: &Path, account: Option<&str>) -> [TrackingEvent; 2] {
        let (for_source, for_made) = match account {
            Some(_) => ("auto_reply", "reply_of"),
            None => ("reported", "report"),
        };
        let mut source = TrackingEvent::about(
            self.service,
            &self.source,
            "message",
            for_source,
            Facts {
                recipient: Some(recipient.to_string()),
                via: account.map(str::to_string),
                child: Some(self.made.clone()),
                ..Default::default()
            },
        );
        let mut made = TrackingEvent::about(
            self.service,
            &self.made,
            "message",
            for_made,
            Facts {
                sender: Some(String::new()),
                queue_file: queue_file(file),
                parent: Some(self.source.clone()),
                ..Facts::of(recipient, Outcome::Waiting)
            },
        );
        source.timestamp_ms = self.at_ms;
        made.timestamp_ms = self.at_ms;
        [source, made]
    }
}

/// What [`Facts::queue_file`] says about the message queued at `path`.
pub fn queue_file(path: &Path) -> Option<String> {
    Some(path.file_name()?.to_string_lossy().into_owned())
}

/// A Message-ID without its angle brackets, as it is kept and looked for.
fn bare_message_id(id: &str) -> &str {
    let id = id.trim();
    let id = id.strip_prefix('<').unwrap_or(id);
    id.strip_suffix('>').unwrap_or(id).trim()
}

/// The first Message-ID header of `data`, for [`Facts::header_id`].
pub fn header_id(data: &[u8]) -> Option<String> {
    let value = crate::trace_headers::values(data, "Message-ID").next()?;
    let value = &value[..value.len().min(2 * MAX_FACT_BYTES)];
    let id = String::from_utf8_lossy(value).trim().to_string();
    (!id.is_empty()).then_some(id)
}

/// The spelling an address is stored and looked up by.
fn address_key(address: &str) -> String {
    let mut key = match address.rsplit_once('@') {
        Some((local, domain)) => format!("{}@{}", local.to_lowercase(), domain_key(domain)),
        None => address.to_lowercase(),
    };
    truncate(&mut key, MAX_ADDRESS_BYTES);
    key
}

fn domain_key(domain: &str) -> String {
    if domain.is_ascii() {
        return domain.to_ascii_lowercase();
    }
    crate::domain::canonicalize_domain(domain).unwrap_or_else(|_| domain.to_lowercase())
}

/// How to call the server that a message for `address` goes to.
fn server_name(host: Option<&str>, address: Option<&str>) -> String {
    match (host, address.and_then(domain_of)) {
        (Some(host), _) if !host.is_empty() => host.to_string(),
        // Its own, or the relay that mail for the domain goes through.
        (_, Some(domain)) if !domain.is_empty() => format!("the server for {domain}"),
        _ => "the recipient's server".to_string(),
    }
}

fn domain_of(key: &str) -> Option<&str> {
    key.rsplit_once('@').map(|(_, domain)| domain)
}

/// Prepare a tracking database for searches; part of its migration. Events
/// from before stay findable by their tracking id.
pub(crate) fn migrate(connection: &Connection) -> Result<()> {
    let has_facts: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('events') WHERE name = 'facts')",
        [],
        |row| row.get(0),
    )?;
    if !has_facts {
        connection.execute_batch("ALTER TABLE events ADD COLUMN facts TEXT;")?;
    }
    // The outcome comes before the time in the indexes: few messages of a busy
    // domain have a rare outcome, and going through the others for them takes
    // a slow disk many seconds. For the same reason each recipient has the
    // sender too.
    //
    // An earlier version leaves the facts NULL. When one receives mail again,
    // after this version did, messages can be searched for only from after
    // that, which the trigger notes on its behalf.
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS messages(
             id INTEGER PRIMARY KEY,
             tracking_id TEXT NOT NULL UNIQUE,
             at_ms INTEGER NOT NULL,
             last_ms INTEGER NOT NULL,
             sender TEXT,
             sender_domain TEXT,
             header_id TEXT,
             parent TEXT
         );
         CREATE INDEX IF NOT EXISTS messages_at ON messages(at_ms);
         CREATE INDEX IF NOT EXISTS messages_sender ON messages(sender, at_ms) WHERE sender IS NOT NULL;
         CREATE INDEX IF NOT EXISTS messages_sender_domain ON messages(sender_domain, at_ms) WHERE sender_domain IS NOT NULL;
         CREATE INDEX IF NOT EXISTS messages_header_id ON messages(header_id, at_ms) WHERE header_id IS NOT NULL;
         CREATE TABLE IF NOT EXISTS message_recipients(
             message INTEGER NOT NULL,
             address TEXT NOT NULL,
             domain TEXT,
             at_ms INTEGER NOT NULL,
             changed_ms INTEGER NOT NULL,
             outcome TEXT NOT NULL,
             reason TEXT,
             smtp_code INTEGER,
             folder TEXT,
             host TEXT,
             queue_file TEXT,
             due_at INTEGER,
             sender TEXT,
             sender_domain TEXT,
             PRIMARY KEY(message, address)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS message_recipients_address ON message_recipients(address, outcome, at_ms, message);
         CREATE INDEX IF NOT EXISTS message_recipients_domain ON message_recipients(domain, outcome, at_ms, message) WHERE domain IS NOT NULL;
         CREATE INDEX IF NOT EXISTS message_recipients_outcome ON message_recipients(outcome, at_ms, message);
         CREATE INDEX IF NOT EXISTS message_recipients_sender ON message_recipients(sender_domain, outcome, at_ms, message, sender) WHERE sender_domain IS NOT NULL;
         CREATE INDEX IF NOT EXISTS message_recipients_queue_file ON message_recipients(queue_file) WHERE queue_file IS NOT NULL;
         CREATE TABLE IF NOT EXISTS message_search(
             id INTEGER PRIMARY KEY CHECK(id = 1),
             since_ms INTEGER NOT NULL
         );
         CREATE TRIGGER IF NOT EXISTS events_not_searchable AFTER INSERT ON events
         WHEN NEW.facts IS NULL AND NEW.service = 'smtpd' BEGIN
             UPDATE message_search SET since_ms = (strftime('%s', 'now') + 1) * 1000;
         END;",
    )?;
    Ok(())
}

/// Note that messages are recorded for searches from `since_ms` on, unless
/// they already were. Only the service that receives mail does: until it runs
/// in this version, new messages have no sender and recipients here.
pub(crate) fn searchable_from(connection: &Connection, since_ms: i64) -> Result<()> {
    if searchable_since(connection)?.is_none() {
        connection.execute(
            "INSERT INTO message_search(id, since_ms) VALUES(1, ?1) ON CONFLICT DO NOTHING",
            [since_ms],
        )?;
    }
    Ok(())
}

fn searchable_since(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    connection
        .query_row("SELECT since_ms FROM message_search", [], |row| row.get(0))
        .optional()
}

/// The detail of an event when it is what a server, a filter or a person
/// said, and not a note for those who watch the queue.
fn said(event: &TrackingEvent) -> Option<&str> {
    let is_note =
        event.kind == "delivery" && matches!(event.phase.as_str(), "attempting" | "delivered");
    event.detail.as_deref().filter(|_| !is_note)
}

fn reason_of(event: &TrackingEvent, outcome: Outcome) -> Option<String> {
    // Those it was passed on to say why, each for itself.
    let mut reason = said(event)
        .filter(|_| outcome != Outcome::Forwarded)
        .map(str::to_string);
    if let Some(reason) = reason.as_mut() {
        truncate(reason, MAX_REASON_BYTES);
    }
    reason
}

/// Give everyone who still waits for the message to be decided about the
/// outcome of a step that names nobody. Returns how many that were.
fn settle(
    transaction: &Transaction<'_>,
    message: i64,
    event: &TrackingEvent,
    outcome: Outcome,
) -> rusqlite::Result<usize> {
    transaction
        .prepare_cached(
            "UPDATE message_recipients SET changed_ms = ?2, outcome = ?3, reason = ?4, smtp_code = ?5, due_at = ?6
             WHERE message = ?1 AND outcome IN ('unfinished', 'held') AND changed_ms <= ?2",
        )?
        .execute(params![
            message,
            event.timestamp_ms,
            outcome.as_str(),
            reason_of(event, outcome),
            event.smtp_code,
            event.facts.as_ref().and_then(|facts| facts.due_at)
        ])
}

/// A recipient was written after a newer step of the message. When that step
/// was about the whole message, such as its cancellation, it did not reach
/// them, and is looked up here.
fn settle_late(
    transaction: &Transaction<'_>,
    tracking_id: &str,
    message: i64,
    since_ms: i64,
) -> rusqlite::Result<()> {
    let columns = tracking::event_columns(transaction)?;
    let mut newer = transaction.prepare_cached(&format!(
        "SELECT {columns} FROM events
         WHERE message_id = ?1 AND timestamp_ms >= ?2 AND facts <> '' ORDER BY timestamp_ms, id"
    ))?;
    let mut rows = newer.query(params![tracking_id, since_ms])?;
    while let Some(row) = rows.next()? {
        let event = tracking::event_from_row(row)?;
        let whole = event
            .facts
            .as_ref()
            .filter(|facts| facts.recipient.is_none())
            .and_then(|facts| facts.outcome);
        if let Some(outcome) = whole
            && settle(transaction, message, &event, outcome)? > 0
        {
            // It stood for the recipients that were not known.
            transaction
                .prepare_cached(
                    "DELETE FROM message_recipients WHERE message = ?1 AND address = ''",
                )?
                .execute([message])?;
        }
    }
    Ok(())
}

/// Bring the message `event` is about up to date.
pub(crate) fn apply(transaction: &Transaction<'_>, event: &TrackingEvent) -> rusqlite::Result<()> {
    let (Some(tracking_id), Some(facts)) = (event.message_id.as_deref(), event.facts.as_deref())
    else {
        return Ok(());
    };
    let sender = facts.sender.as_deref().map(address_key);
    // Usually the first step names the sender, but services write
    // independently.
    let had_no_sender = sender.is_some()
        && transaction
            .prepare_cached("SELECT sender IS NULL FROM messages WHERE tracking_id = ?1")?
            .query_row([tracking_id], |row| row.get::<_, bool>(0))
            .optional()?
            .unwrap_or(false);
    let (message, at_ms, last_ms, known_sender): (i64, i64, i64, Option<String>) = transaction
        .prepare_cached(
            "INSERT INTO messages(tracking_id, at_ms, last_ms, sender, sender_domain, header_id, parent)
             VALUES(?1, ?2, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(tracking_id) DO UPDATE SET
                 last_ms = MAX(last_ms, excluded.last_ms),
                 sender = COALESCE(sender, excluded.sender),
                 sender_domain = CASE WHEN sender IS NULL THEN excluded.sender_domain ELSE sender_domain END,
                 header_id = COALESCE(header_id, excluded.header_id),
                 parent = COALESCE(parent, excluded.parent)
             RETURNING id, at_ms, last_ms, sender",
        )?
        .query_row(
            params![
                tracking_id,
                event.timestamp_ms,
                sender,
                sender.as_deref().and_then(domain_of),
                facts.header_id,
                facts.parent
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    if had_no_sender {
        transaction
            .prepare_cached(
                "UPDATE message_recipients SET sender = ?2, sender_domain = ?3 WHERE message = ?1",
            )?
            .execute(params![
                message,
                known_sender,
                known_sender.as_deref().and_then(domain_of)
            ])?;
    }
    let Some(outcome) = facts.outcome else {
        return Ok(());
    };
    let reason = reason_of(event, outcome);
    // The services write independently, so an older step can come later.
    let mut set = transaction.prepare_cached(
        "INSERT INTO message_recipients(message, address, domain, at_ms, changed_ms, outcome, reason, smtp_code, folder, host, queue_file, due_at, sender, sender_domain)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(message, address) DO UPDATE SET
             changed_ms = excluded.changed_ms, outcome = excluded.outcome, reason = excluded.reason,
             smtp_code = excluded.smtp_code, folder = excluded.folder, host = excluded.host,
             queue_file = COALESCE(excluded.queue_file, queue_file), due_at = excluded.due_at
         WHERE excluded.changed_ms >= changed_ms AND excluded.outcome <> 'unfinished'",
    )?;
    let mut set = |address: &str| {
        let key = address_key(address);
        set.execute(params![
            message,
            key,
            domain_of(&key),
            at_ms,
            event.timestamp_ms,
            outcome.as_str(),
            reason,
            event.smtp_code,
            facts.folder,
            facts.host,
            facts.queue_file,
            facts.due_at,
            known_sender,
            known_sender.as_deref().and_then(domain_of)
        ])
    };
    if let Some(recipient) = &facts.recipient {
        set(recipient)?;
        for target in &facts.targets {
            set(target)?;
        }
        if last_ms > event.timestamp_ms {
            settle_late(transaction, tracking_id, message, event.timestamp_ms)?;
        }
        return Ok(());
    }
    let settled = settle(transaction, message, event, outcome)?;
    if settled == 0 && outcome != Outcome::Forwarded {
        let nobody: bool = transaction
            .prepare_cached(
                "SELECT NOT EXISTS(SELECT 1 FROM message_recipients WHERE message = ?1)",
            )?
            .query_row([message], |row| row.get(0))?;
        if nobody {
            // Refused before a recipient was named.
            set("")?;
        }
    }
    Ok(())
}

/// Record that automatic filing moved a message to `folder` of `account`'s
/// mailbox, where all that is known of it is its Message-ID. Nothing happens
/// when the history does not have it, or is busy.
pub fn note_filed(mail_root: &Path, header_id: &str, account: &str, folder: &str) {
    let result = tracking_id_of(mail_root, header_id, account);
    match result {
        Ok(Some(id)) => {
            let facts = Facts {
                folder: Some(folder.to_string()),
                ..Facts::of(account, Outcome::Delivered)
            };
            let event = TrackingEvent::about("classifier", id, "message", "filed", facts);
            tracking::note(mail_root, event);
        }
        Ok(None) => {}
        Err(error) => {
            crate::structured_log!("warn", "tracking", "event_dropped", { "events": 1, "error": format!("{error:#}") });
        }
    }
}

/// The latest message with this Message-ID that `address` got.
fn tracking_id_of(mail_root: &Path, header_id: &str, address: &str) -> Result<Option<String>> {
    let mut header_id = bare_message_id(header_id).to_string();
    truncate(&mut header_id, MAX_FACT_BYTES);
    if header_id.is_empty() {
        return Ok(None);
    }
    let Some(connection) = open(mail_root)? else {
        return Ok(None);
    };
    Ok(connection
        .query_row(
            "SELECT tracking_id FROM messages JOIN message_recipients ON message = id
             WHERE header_id = ?1 AND address = ?2 ORDER BY messages.at_ms DESC LIMIT 1",
            [&header_id, &address_key(address)],
            |row| row.get(0),
        )
        .optional()?)
}

/// The history, when it can be searched.
fn open(mail_root: &Path) -> Result<Option<Connection>> {
    let connection = tracking::open_to_read(mail_root)?;
    Ok(match connection {
        Some(connection) if tracking::is_current(&connection)? => Some(connection),
        _ => None,
    })
}

/// Whether the message with this tracking id was taken for anyone.
pub(crate) fn was_taken(connection: &Connection, tracking_id: &str) -> rusqlite::Result<bool> {
    let mut outcomes = connection.prepare_cached(
        "SELECT outcome FROM messages JOIN message_recipients ON message = id WHERE tracking_id = ?1",
    )?;
    let mut rows = outcomes.query([tracking_id])?;
    while let Some(row) = rows.next()? {
        if Outcome::stored(&row.get::<_, String>(0)?).is_taken() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Up to `limit` messages none of whose events are left.
pub(crate) fn without_events(connection: &Connection, limit: i64) -> rusqlite::Result<Vec<i64>> {
    // By its time and not by its id: one event of a clock that was wrong
    // would otherwise speak for all of them.
    let oldest: Option<i64> =
        connection.query_row("SELECT MIN(timestamp_ms) FROM events", [], |row| row.get(0))?;
    connection
        .prepare_cached(
            "SELECT id FROM messages WHERE at_ms < ?1 AND last_ms < ?1 ORDER BY at_ms LIMIT ?2",
        )?
        .query_map(params![oldest.unwrap_or(i64::MAX), limit], |row| row.get(0))?
        .collect()
}

/// Read what removing the message will change.
pub(crate) fn read_ahead(connection: &Connection, message: i64) -> rusqlite::Result<()> {
    connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM messages AS other INDEXED BY sqlite_autoindex_messages_1 WHERE other.tracking_id = messages.tracking_id)
                  + EXISTS(SELECT 1 FROM messages AS other INDEXED BY messages_sender WHERE other.sender = messages.sender AND other.at_ms = messages.at_ms)
                  + EXISTS(SELECT 1 FROM messages AS other INDEXED BY messages_sender_domain WHERE other.sender_domain = messages.sender_domain AND other.at_ms = messages.at_ms)
                  + EXISTS(SELECT 1 FROM messages AS other INDEXED BY messages_header_id WHERE other.header_id = messages.header_id AND other.at_ms = messages.at_ms)
             FROM messages WHERE id = ?1",
        )?
        .query_row([message], |_| Ok(()))
        .optional()?;
    let mut recipients = connection.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM message_recipients AS other INDEXED BY message_recipients_address WHERE other.address = row.address AND other.outcome = row.outcome AND other.at_ms = row.at_ms AND other.message = row.message)
              + EXISTS(SELECT 1 FROM message_recipients AS other INDEXED BY message_recipients_domain WHERE other.domain = row.domain AND other.outcome = row.outcome AND other.at_ms = row.at_ms AND other.message = row.message)
              + EXISTS(SELECT 1 FROM message_recipients AS other INDEXED BY message_recipients_sender WHERE other.sender_domain = row.sender_domain AND other.outcome = row.outcome AND other.at_ms = row.at_ms AND other.message = row.message)
              + EXISTS(SELECT 1 FROM message_recipients AS other INDEXED BY message_recipients_outcome WHERE other.outcome = row.outcome AND other.at_ms = row.at_ms AND other.message = row.message)
              + EXISTS(SELECT 1 FROM message_recipients AS other INDEXED BY message_recipients_queue_file WHERE other.queue_file = row.queue_file)
         FROM message_recipients AS row WHERE message = ?1",
    )?;
    let mut rows = recipients.query([message])?;
    while rows.next()?.is_some() {}
    Ok(())
}

pub(crate) fn remove(transaction: &Transaction<'_>, message: i64) -> rusqlite::Result<()> {
    transaction
        .prepare_cached("DELETE FROM message_recipients WHERE message = ?1")?
        .execute([message])?;
    transaction
        .prepare_cached("DELETE FROM messages WHERE id = ?1")?
        .execute([message])?;
    Ok(())
}

/// Like [`remove`], by the tracking id.
pub(crate) fn forget(transaction: &Transaction<'_>, tracking_id: &str) -> rusqlite::Result<()> {
    let message = transaction
        .prepare_cached("SELECT id FROM messages WHERE tracking_id = ?1")?
        .query_row([tracking_id], |row| row.get(0))
        .optional()?;
    message.map_or(Ok(()), |message| remove(transaction, message))
}

/// Whose address a search is about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    #[default]
    Any,
    Sender,
    Recipient,
}

impl Role {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "any" => Self::Any,
            "sender" => Self::Sender,
            "recipient" => Self::Recipient,
            _ => bail!("unknown role {name:?}; use any, sender or recipient"),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Search {
    /// An address or its start, a domain, a Message-ID, a tracking id or the
    /// name of a queue file. Empty for every message.
    pub text: String,
    pub role: Role,
    pub outcome: Option<Outcome>,
    /// The first and last moment a message may have arrived, in Unix
    /// milliseconds.
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    /// [`Found::next`] of the page before.
    pub after: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Found {
    /// Latest first.
    pub messages: Vec<Summary>,
    /// Where the next page starts; `None` on the last one.
    pub next: Option<String>,
    /// More addresses start with the text than were looked for.
    pub too_many_addresses: bool,
    /// Refusals in the time asked for that no message stands for, latest
    /// first: with the first page, when they can be what was looked for.
    pub counted: Vec<CountedRefusals>,
}

/// Of an address that is refused all the time, only the first refusals are
/// recorded one by one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CountedRefusals {
    /// An IPv4 address or an IPv6 network; empty for many of them together.
    pub address: String,
    pub from_ms: i64,
    pub last_ms: i64,
    pub attempts: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// The tracking id.
    pub id: String,
    pub at_ms: i64,
    pub last_ms: i64,
    /// Empty for a report, which has no sender; `None` when not known.
    pub sender: Option<String>,
    pub header_id: Option<String>,
    /// Those the search was about first.
    pub recipients: Vec<Recipient>,
    pub recipient_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Recipient {
    /// Empty when the message was refused before one was named.
    pub address: String,
    pub outcome: Outcome,
    pub changed_ms: i64,
    /// In plain language.
    pub state: String,
    /// What the other server or the rule said.
    pub reason: Option<String>,
    pub smtp_code: Option<u16>,
    /// The next attempt or the time of sending, in Unix seconds.
    pub due_at: Option<i64>,
    /// Where the message is on the Queue page.
    pub queued: Option<Queued>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Queued {
    pub spool: &'static str,
    pub name: String,
}

/// What the history covers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Coverage {
    /// The first event that is still kept.
    pub oldest_ms: Option<i64>,
    /// Messages from before can be found by their tracking id only; `None`
    /// when no service that receives mail has recorded for searches yet.
    pub searchable_since_ms: Option<i64>,
}

pub fn coverage(mail_root: &Path) -> Result<Coverage> {
    let Some(connection) = tracking::open_to_read(mail_root)? else {
        return Ok(Coverage::default());
    };
    Ok(Coverage {
        oldest_ms: connection
            .query_row("SELECT MIN(timestamp_ms) FROM events", [], |row| row.get(0))?,
        searchable_since_ms: if tracking::is_current(&connection)? {
            searchable_since(&connection)?
        } else {
            None
        },
    })
}

/// Stops a search that takes too long, so that no question keeps the disk
/// busy for minutes.
struct Limit {
    _done: mpsc::Sender<()>,
}

impl Limit {
    fn start(connection: &Connection, time: Duration) -> Self {
        let (done, waiting) = mpsc::channel::<()>();
        let handle = connection.get_interrupt_handle();
        std::thread::spawn(move || {
            // Again and again: an interrupt between two statements is lost.
            let mut wait = time;
            while waiting.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout) {
                handle.interrupt();
                wait = Duration::from_millis(20);
            }
        });
        Self { _done: done }
    }
}

fn is_interrupt(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code)
            == Some(rusqlite::ErrorCode::OperationInterrupted)
    })
}

/// The result, or `None` when the time was up before there was one.
fn in_time<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(result) => Ok(Some(result)),
        Err(error) if is_interrupt(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// One way in which a message can match the text.
enum Match {
    Everything,
    Sender(String),
    SenderDomain(String),
    Recipient(String),
    RecipientDomain(String),
    HeaderId(String),
    TrackingId(String),
    QueueFile(String),
}

impl Match {
    /// Whether it is about some recipients and not the whole message.
    fn is_recipient(&self) -> bool {
        matches!(
            self,
            Self::Recipient(_) | Self::RecipientDomain(_) | Self::QueueFile(_)
        )
    }

    fn is_address(&self) -> bool {
        matches!(self, Self::Recipient(_) | Self::RecipientDomain(_))
    }
}

/// Where a page ends: messages are listed by the time they arrived, and by
/// their number when it is the same.
type Position = (i64, i64);

fn parse_position(text: &str) -> Result<Position> {
    text.split_once('.')
        .and_then(|(at, id)| Some((at.parse().ok()?, id.parse().ok()?)))
        .context("invalid page")
}

/// Messages that match, latest first.
pub fn search(mail_root: &Path, search: &Search) -> Result<Found> {
    let text = search.text.trim();
    if text.len() > MAX_QUERY_BYTES {
        bail!("the search text is too long");
    }
    if text.contains(char::is_control) {
        bail!("the search text has characters that cannot be in an address or ID");
    }
    let after = search.after.as_deref().map(parse_position).transpose()?;
    let Some(connection) = open(mail_root)? else {
        return Ok(Found::default());
    };
    let _limit = Limit::start(&connection, SEARCH_TIME);
    find(mail_root, &connection, text, search, after, LOOKING_TIME)
}

/// The outcomes that messages shown with `wanted` can have in the database:
/// see [`Row::current`].
fn stored_as(wanted: Outcome) -> &'static [Outcome] {
    match wanted {
        Outcome::Waiting => &[Outcome::Waiting],
        Outcome::Delivered => &[Outcome::Delivered, Outcome::Waiting],
        Outcome::Bounced => &[Outcome::Bounced, Outcome::Waiting],
        Outcome::Unknown => &[Outcome::Unknown, Outcome::Waiting],
        Outcome::Unfinished => &[Outcome::Unfinished],
        Outcome::Junk => &[Outcome::Junk],
        Outcome::Refused => &[Outcome::Refused],
        Outcome::Deferred => &[Outcome::Deferred],
        Outcome::Held => &[Outcome::Held],
        Outcome::Discarded => &[Outcome::Discarded],
        Outcome::Forwarded => &[Outcome::Forwarded],
        Outcome::Cancelled => &[Outcome::Cancelled],
    }
}

/// Before the first page. A search that found out nothing in its time goes on
/// from there: what it read is in memory now, so it gets further.
const START: Position = (i64::MAX, i64::MAX);

/// `looking` is the time after which what was found is enough.
fn find(
    mail_root: &Path,
    connection: &Connection,
    text: &str,
    search: &Search,
    after: Option<Position>,
    looking: Duration,
) -> Result<Found> {
    let started = Instant::now();
    let limit = search.limit.clamp(1, MAX_PAGE);
    let first_page = after.is_none_or(|after| after == START);
    let mut found = Found::default();
    // Messages up to here were looked at.
    let mut position = after.unwrap_or(START);
    let Some((matches, too_many_addresses)) = in_time(matches_for(connection, text, search.role))?
    else {
        found.next = Some(page_after(position));
        return Ok(found);
    };
    found.too_many_addresses = too_many_addresses;
    let outcomes: Vec<Option<Outcome>> = match search.outcome {
        Some(wanted) => stored_as(wanted).iter().copied().map(Some).collect(),
        None => vec![None],
    };
    let every = Outcome::ALL.map(Some);
    let batch = if outcomes.contains(&Some(Outcome::Waiting)) {
        CANDIDATES.max(limit + 1)
    } else {
        limit + 1
    };
    let mut last = None;
    'pages: loop {
        // Whether the whole message matches or only some of its recipients.
        let mut positions = BTreeMap::<Position, bool>::new();
        for one in &matches {
            let outcomes = match search.outcome {
                // Their indexes go by outcome first.
                None if one.is_address() => &every[..],
                _ => &outcomes[..],
            };
            for outcome in outcomes {
                let after = (position != START).then_some(position);
                let Some(some) = in_time(positions_of(
                    connection, one, *outcome, search, after, batch,
                ))?
                else {
                    // Without them there is no telling which are the latest.
                    found.next = Some(page_after(position));
                    break 'pages;
                };
                for position in some {
                    *positions.entry(position).or_default() |= !one.is_recipient();
                }
            }
        }
        let more = positions.len() >= batch;
        for (next, whole) in positions.into_iter().rev().take(batch) {
            // Not before the first, or it would never get further.
            if started.elapsed() >= looking && position != after.unwrap_or(START) {
                found.next = Some(page_after(position));
                break 'pages;
            }
            let recipients = Wanted {
                matches: &matches,
                outcome: search.outcome,
                whole,
                listed: LISTED_RECIPIENTS,
            };
            let Some(summary) = in_time(summary(mail_root, connection, next.1, &recipients))?
            else {
                found.next = Some(page_after(position));
                break 'pages;
            };
            // It may have been removed a moment ago, or the queue has
            // something else to say.
            if let Some(summary) = summary {
                if found.messages.len() == limit {
                    found.next = last;
                    break 'pages;
                }
                found.messages.push(summary);
                last = Some(page_after(next));
            }
            position = next;
        }
        if !more {
            break;
        }
    }
    let may_be_counted = matches!(
        search.outcome,
        None | Some(Outcome::Refused | Outcome::Deferred | Outcome::Unfinished)
    );
    if first_page && may_be_counted && (text.is_empty() || found.messages.is_empty()) {
        found.counted = in_time(counted(connection, search))?.unwrap_or_default();
    }
    Ok(found)
}

fn page_after((at_ms, message): Position) -> String {
    format!("{at_ms}.{message}")
}

fn counted(connection: &Connection, search: &Search) -> Result<Vec<CountedRefusals>> {
    Ok(connection
        .prepare_cached(
            "SELECT address, from_ms, last_ms, attempts FROM counted_refusals
             WHERE last_ms >= ?1 AND from_ms <= ?2 ORDER BY from_ms DESC, attempts DESC LIMIT ?3",
        )?
        .query_map(
            params![
                search.from_ms.unwrap_or(i64::MIN),
                search.to_ms.unwrap_or(i64::MAX),
                LISTED_COUNTS as i64
            ],
            |row| {
                Ok(CountedRefusals {
                    address: row.get(0)?,
                    from_ms: row.get(1)?,
                    last_ms: row.get(2)?,
                    attempts: row.get::<_, i64>(3)?.max(0) as u64,
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?)
}

/// What the text can mean. True when it is the start of too many addresses.
fn matches_for(connection: &Connection, text: &str, role: Role) -> Result<(Vec<Match>, bool)> {
    if text.is_empty() {
        return Ok((vec![Match::Everything], false));
    }
    let senders = role != Role::Recipient;
    let recipients = role != Role::Sender;
    let mut matches = Vec::new();
    let add_domain = |matches: &mut Vec<Match>, domain: &str| {
        let domain = domain_key(domain);
        if senders {
            matches.push(Match::SenderDomain(domain.clone()));
        }
        if recipients {
            matches.push(Match::RecipientDomain(domain));
        }
    };
    if let Some(domain) = text.strip_prefix('@') {
        add_domain(&mut matches, domain);
        return Ok((matches, false));
    }
    let bare = bare_message_id(text);
    let mut id = bare.to_string();
    truncate(&mut id, MAX_FACT_BYTES);
    matches.push(Match::HeaderId(id));
    matches.push(Match::TrackingId(text.to_string()));
    matches.push(Match::QueueFile(text.to_string()));
    let address = address_key(bare);
    if address.is_empty() {
        return Ok((matches, false));
    }
    if !address.contains('@') {
        add_domain(&mut matches, bare);
    }
    let mut too_many = false;
    let mut add = |table: &str, column: &str, to_match: fn(String) -> Match| -> Result<()> {
        let (addresses, more) = completions(connection, table, column, &address)?;
        too_many |= more;
        matches.extend(addresses.into_iter().map(to_match));
        Ok(())
    };
    if senders {
        add("messages", "sender", Match::Sender)?;
    }
    if recipients {
        add("message_recipients", "address", Match::Recipient)?;
    }
    Ok((matches, too_many))
}

/// The address `start`, or else the first ones that begin with it. Each costs
/// one look into the index however many messages it has.
fn completions(
    connection: &Connection,
    table: &str,
    column: &str,
    start: &str,
) -> Result<(Vec<String>, bool)> {
    let mut next = connection.prepare_cached(&format!(
        "SELECT {column} FROM {table} WHERE {column} > ?1 ORDER BY {column} LIMIT 1"
    ))?;
    let exact: bool = connection
        .prepare_cached(&format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE {column} = ?1)"
        ))?
        .query_row([start], |row| row.get(0))?;
    if exact {
        return Ok((vec![start.to_string()], false));
    }
    let mut found = Vec::new();
    let mut position = start.to_string();
    while let Some(address) = next
        .query_row([&position], |row| row.get::<_, String>(0))
        .optional()?
        .filter(|address| address.starts_with(start))
    {
        if found.len() == MAX_COMPLETIONS {
            return Ok((found, true));
        }
        position.clone_from(&address);
        found.push(address);
    }
    Ok((found, false))
}

/// The latest `limit` messages of one kind of match, before `after`, in which
/// the database has `outcome` for a recipient.
fn positions_of(
    connection: &Connection,
    one: &Match,
    outcome: Option<Outcome>,
    search: &Search,
    after: Option<Position>,
    limit: usize,
) -> Result<Vec<Position>> {
    // The index is named because the planner has no statistics to choose by.
    let (table, index, column, value) = match one {
        Match::Everything if outcome.is_some() => {
            ("message_recipients", "message_recipients_outcome", "", "")
        }
        Match::Everything => ("messages", "messages_at", "", ""),
        Match::Sender(value) => ("messages", "messages_sender", "sender", value.as_str()),
        Match::SenderDomain(value) => (
            "messages",
            "messages_sender_domain",
            "sender_domain",
            value.as_str(),
        ),
        Match::HeaderId(value) => (
            "messages",
            "messages_header_id",
            "header_id",
            value.as_str(),
        ),
        Match::TrackingId(value) => (
            "messages",
            "sqlite_autoindex_messages_1",
            "tracking_id",
            value.as_str(),
        ),
        Match::Recipient(value) => (
            "message_recipients",
            "message_recipients_address",
            "address",
            value.as_str(),
        ),
        Match::RecipientDomain(value) => (
            "message_recipients",
            "message_recipients_domain",
            "domain",
            value.as_str(),
        ),
        Match::QueueFile(value) => (
            "message_recipients",
            "message_recipients_queue_file",
            "queue_file",
            value.as_str(),
        ),
    };
    let latest = search.to_ms.unwrap_or(i64::MAX);
    let from = Value::Integer(search.from_ms.unwrap_or(i64::MIN));
    let to = Value::Integer(after.map_or(latest, |(at, _)| at.min(latest)));

    // By outcome, senders are found through the index of their domains.
    let of_domain = match one {
        Match::SenderDomain(domain) if outcome.is_some() => Some((domain.as_str(), None)),
        Match::Sender(sender) if outcome.is_some() => match domain_of(sender) {
            Some(domain) if !has_few_messages(connection, sender, &from, &to)? => {
                Some((domain, Some(sender)))
            }
            _ => None,
        },
        _ => None,
    };
    let (table, index, column, value) = match of_domain {
        Some((domain, _)) => (
            "message_recipients",
            "message_recipients_sender",
            "sender_domain",
            domain,
        ),
        None => (table, index, column, value),
    };

    let id = if table == "messages" { "id" } else { "message" };
    let mut sql = format!(
        "SELECT DISTINCT at_ms, {id} FROM {table} INDEXED BY {index} WHERE at_ms >= ? AND at_ms <= ?"
    );
    let mut values = vec![from, to];
    if !column.is_empty() {
        sql += &format!(" AND {column} = ?");
        values.push(Value::Text(value.to_string()));
    }
    if let Some((_, Some(sender))) = of_domain {
        sql += " AND sender = ?";
        values.push(Value::Text(sender.clone()));
    }
    if let Some((at, message)) = after {
        sql += &format!(" AND (at_ms < ? OR {id} < ?)");
        values.extend([Value::Integer(at), Value::Integer(message)]);
    }
    if let Some(outcome) = outcome {
        sql += if table == "messages" {
            " AND EXISTS(SELECT 1 FROM message_recipients WHERE message = messages.id AND outcome = ?)"
        } else {
            " AND outcome = ?"
        };
        values.push(Value::Text(outcome.as_str().to_string()));
    }
    sql += &format!(" ORDER BY at_ms DESC, {id} DESC LIMIT {limit}");
    let positions = connection
        .prepare_cached(&sql)?
        .query_map(params_from_iter(values), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(positions)
}

fn has_few_messages(
    connection: &Connection,
    sender: &str,
    from: &Value,
    to: &Value,
) -> Result<bool> {
    let messages: i64 = connection
        .prepare_cached(&format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM messages INDEXED BY messages_sender
             WHERE sender = ?1 AND at_ms >= ?2 AND at_ms <= ?3 LIMIT {FEW_MESSAGES})"
        ))?
        .query_row(params![sender, from, to], |row| row.get(0))?;
    Ok(messages < FEW_MESSAGES as i64)
}

/// Which recipients of a message to show.
struct Wanted<'a> {
    matches: &'a [Match],
    outcome: Option<Outcome>,
    /// The message matches whoever its recipients are.
    whole: bool,
    listed: usize,
}

impl Wanted<'_> {
    /// Every recipient of a message, up to `listed`.
    fn all(listed: usize) -> Self {
        Self {
            matches: &[],
            outcome: None,
            whole: true,
            listed,
        }
    }

    /// Whether the search was about this recipient in particular.
    fn names(&self, row: &Row) -> bool {
        self.matches.iter().any(|one| match one {
            Match::Recipient(address) => *address == row.address,
            Match::RecipientDomain(domain) => {
                domain_of(&row.address).is_some_and(|other| other == domain)
            }
            Match::QueueFile(name) => row.queue_file.as_ref() == Some(name),
            _ => false,
        })
    }
}

/// The message as it is now; `None` when it is gone or none of its
/// recipients has the wanted outcome.
fn summary(
    mail_root: &Path,
    connection: &Connection,
    message: i64,
    wanted: &Wanted<'_>,
) -> Result<Option<Summary>> {
    let Some(mut summary) = connection
        .prepare_cached(
            "SELECT tracking_id, at_ms, last_ms, sender, header_id FROM messages WHERE id = ?1",
        )?
        .query_row([message], |row| {
            Ok(Summary {
                id: row.get(0)?,
                at_ms: row.get(1)?,
                last_ms: row.get(2)?,
                sender: row.get(3)?,
                header_id: row.get(4)?,
                recipients: Vec::new(),
                recipient_count: 0,
            })
        })
        .optional()?
    else {
        return Ok(None);
    };
    // With more recipients than are read, those that can be shown first.
    let stored = wanted.outcome.map_or(&[][..], stored_as);
    let mut rows = connection
        .prepare_cached(
            "SELECT address, outcome, changed_ms, reason, smtp_code, folder, host, queue_file, due_at
             FROM message_recipients WHERE message = ?1
             ORDER BY outcome IN (?3, ?4) DESC, address LIMIT ?2",
        )?
        .query_map(params![
            message,
            SHOWN_RECIPIENTS as i64,
            stored.first().copied().map(Outcome::as_str),
            stored.last().copied().map(Outcome::as_str)
        ], |row| {
            Ok(Row {
                address: row.get(0)?,
                outcome: Outcome::stored(&row.get::<_, String>(1)?),
                changed_ms: row.get(2)?,
                reason: row.get(3)?,
                smtp_code: row.get(4)?,
                folder: row.get(5)?,
                host: row.get(6)?,
                queue_file: row.get(7)?,
                due_at: row.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    summary.recipient_count = if rows.len() < SHOWN_RECIPIENTS {
        rows.len()
    } else {
        connection
            .prepare_cached("SELECT COUNT(*) FROM message_recipients WHERE message = ?1")?
            .query_row([message], |row| row.get::<_, i64>(0))? as usize
    };
    summary.recipients = match wanted.outcome {
        None => {
            rows.sort_by_key(|row| !wanted.names(row));
            rows.truncate(wanted.listed);
            rows.into_iter().map(|row| row.current(mail_root)).collect()
        }
        // The label and the filter are the same thing: what is known now.
        Some(outcome) => {
            let mut recipients: Vec<_> = rows
                .into_iter()
                .map(|row| (wanted.names(&row), row.current(mail_root)))
                .map(|(named, recipient)| {
                    let fits = recipient.outcome == outcome;
                    let rank = match (fits, named) {
                        (true, true) => 0,
                        (true, false) => 1,
                        (false, _) => 2,
                    };
                    (rank, recipient)
                })
                .collect();
            recipients.sort_by_key(|(rank, _)| *rank);
            let worst = if wanted.whole { 1 } else { 0 };
            if recipients.first().is_none_or(|(rank, _)| *rank > worst) {
                return Ok(None);
            }
            recipients.truncate(wanted.listed);
            recipients
                .into_iter()
                .map(|(_, recipient)| recipient)
                .collect()
        }
    };
    Ok(Some(summary))
}

struct Row {
    address: String,
    outcome: Outcome,
    changed_ms: i64,
    reason: Option<String>,
    smtp_code: Option<u16>,
    folder: Option<String>,
    host: Option<String>,
    queue_file: Option<String>,
    due_at: Option<i64>,
}

/// Where a message sent to other servers is now.
struct Spooled {
    queued: Queued,
    control: Option<QueueControl>,
}

fn spool_dir(mail_root: &Path, spool: &str) -> PathBuf {
    let outbound = mail_root.join("outbound");
    match spool {
        "queue" | "inflight" => outbound.join("maildrop").join(spool),
        _ => outbound.join(spool),
    }
}

fn locate(mail_root: &Path, name: &str) -> Option<Spooled> {
    if name.is_empty() || name.contains(['/', '\0']) || name == ".." {
        return None;
    }
    // Twice in the queue: a message between two attempts can go back there
    // behind this function's back.
    ["queue", "inflight", "queue", "failed", "dead", "sent"]
        .into_iter()
        .find_map(|spool| {
            let path = spool_dir(mail_root, spool).join(name);
            path.is_file().then(|| Spooled {
                queued: Queued {
                    spool,
                    name: name.to_string(),
                },
                control: std::fs::read(control_path_for_eml(&path))
                    .ok()
                    .and_then(|control| serde_json::from_slice(&control).ok()),
            })
        })
}

impl Row {
    /// The state now. Events can get lost, and an outbound worker of an
    /// earlier version does not say whom they are about, so for a message
    /// that should be waiting the queue itself has the last word.
    fn current(mut self, mail_root: &Path) -> Recipient {
        let mut attempts = None;
        let mut queued = None;
        let spooled = self
            .queue_file
            .as_deref()
            .filter(|_| matches!(self.outcome, Outcome::Waiting | Outcome::Bounced))
            .and_then(|name| locate(mail_root, name));
        if self.outcome == Outcome::Waiting {
            match &spooled {
                Some(Spooled {
                    queued: found,
                    control,
                }) => {
                    match found.spool {
                        "queue" | "inflight" => {}
                        "sent" => {
                            self.outcome = Outcome::Delivered;
                            // They are about the attempt before.
                            self.reason = None;
                            self.smtp_code = None;
                        }
                        _ => self.outcome = Outcome::Bounced,
                    }
                    if let Some(control) = control {
                        attempts = Some(control.attempts);
                        self.due_at = control.next_try.filter(|_| found.spool == "queue");
                        if self.outcome != Outcome::Delivered && control.last_error.is_some() {
                            self.reason.clone_from(&control.last_error);
                            self.smtp_code = control.last_smtp_code;
                        }
                    }
                }
                None if self.queue_file.is_some()
                    && tracking::now_millis() - self.changed_ms > SETTLE_MS =>
                {
                    self.outcome = Outcome::Unknown;
                    self.due_at = None;
                }
                None => {}
            }
        }
        if let Some(found) = spooled
            && found.queued.spool != "dead"
            && found.queued.spool != "sent"
        {
            queued = Some(found.queued);
        }
        let state = self.state(queued.as_ref(), attempts);
        Recipient {
            address: self.address,
            outcome: self.outcome,
            changed_ms: self.changed_ms,
            state,
            reason: self.reason.filter(|reason| !reason.is_empty()),
            smtp_code: self.smtp_code,
            due_at: self.due_at,
            queued,
        }
    }

    fn state(&self, queued: Option<&Queued>, attempts: Option<u32>) -> String {
        let other = server_name(self.host.as_deref(), Some(&self.address));
        match self.outcome {
            Outcome::Unfinished => "The sending server never sent the message itself".into(),
            Outcome::Delivered => match (&self.folder, &self.queue_file) {
                (Some(folder), _) => format!("Stored in {folder}"),
                (None, Some(_)) => format!("Taken by {other}"),
                (None, None) => "Delivered".into(),
            },
            Outcome::Junk => "Stored in Junk".into(),
            Outcome::Waiting if queued.is_some_and(|queued| queued.spool == "inflight") => {
                format!("Being sent to {other}")
            }
            Outcome::Waiting if self.reason.is_some() => match attempts {
                Some(attempts @ 2..) => {
                    format!("Waiting: {other} did not take it in {attempts} attempts")
                }
                _ => format!("Waiting: {other} did not take it yet"),
            },
            Outcome::Waiting => "Waiting for the first attempt to send it".into(),
            Outcome::Refused => "Refused".into(),
            Outcome::Deferred => "Turned away for now; the sending server should try again".into(),
            Outcome::Bounced => "Given up".into(),
            Outcome::Held => "Kept until the time its sender chose".into(),
            Outcome::Discarded => "Thrown away by a filter rule".into(),
            Outcome::Forwarded => "Passed on".into(),
            Outcome::Cancelled => "Cancelled".into(),
            Outcome::Unknown => {
                "Not in the queue any more; what became of it was not recorded".into()
            }
        }
    }
}
