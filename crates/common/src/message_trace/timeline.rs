//! The history of one message, told in plain language.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::{
    Facts, Limit, Outcome, SEARCH_TIME, SHOWN_RECIPIENTS, Summary, Wanted, bare_message_id,
    in_time, said, server_name, summary,
};
use crate::tracking::{self, TrackingEvent, event_columns, event_from_row, is_current};

/// Events shown for one message: the first ones and the last ones.
const FIRST_EVENTS: usize = 1_000;
const LAST_EVENTS: usize = 2_000;
/// What a connection did before the message.
const CONNECTION_EVENTS: usize = 40;
const MAX_RELATED: usize = 20;

#[derive(Debug, Clone, Serialize)]
pub struct History {
    /// `None` for a message recorded by an earlier version, whose sender and
    /// recipients are only in the events.
    pub message: Option<Summary>,
    pub id: String,
    /// Oldest first.
    pub steps: Vec<Step>,
    /// The protocol, oldest first, with what the connection did before.
    pub events: Vec<TrackingEvent>,
    /// How many events between the first and the last ones are left out.
    pub omitted_events: usize,
    pub related: Vec<Related>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Good,
    Warning,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub at_ms: i64,
    pub level: Level,
    pub text: String,
    /// What was said, word for word.
    pub detail: Option<String>,
    /// When it goes on, in Unix seconds.
    pub due_at: Option<i64>,
    /// Tracking id of the message this step led to or came from.
    pub message: Option<String>,
}

/// Another message that belongs to this one.
#[derive(Debug, Clone, Serialize)]
pub struct Related {
    pub relation: &'static str,
    #[serde(flatten)]
    pub message: Summary,
}

/// Everything known about the message with this tracking id, queue file name
/// or Message-ID; of several with the same Message-ID, the latest.
pub fn history(mail_root: &Path, id: &str) -> Result<Option<History>> {
    let id = id.trim();
    if id.is_empty() || id.len() > super::MAX_QUERY_BYTES || id.contains(char::is_control) {
        return Ok(None);
    }
    let Some(connection) = tracking::open_to_read(mail_root)? else {
        return Ok(None);
    };
    let _limit = Limit::start(&connection, SEARCH_TIME);
    in_time(read(mail_root, &connection, id))?
        .context("reading the history took too long; try again in a moment")
}

fn read(mail_root: &Path, connection: &Connection, id: &str) -> Result<Option<History>> {
    // Without the tables for searches there are only events.
    let row = if is_current(connection)? {
        find_row(connection, id)?
    } else {
        None
    };
    let of = |row, recipients| summary(mail_root, connection, row, &Wanted::all(recipients));
    let message = match row {
        Some(row) => of(row, SHOWN_RECIPIENTS)?,
        None => None,
    };
    let id = message
        .as_ref()
        .map_or(id, |message| &message.id)
        .to_string();
    let (events, omitted_events) = events_of(connection, &id)?;
    if message.is_none() && events.is_empty() {
        return Ok(None);
    }

    // Before this version events had no facts; then the protocol itself is
    // the best there is.
    let told = events.iter().any(|event| event.facts.is_some());
    let steps = events
        .iter()
        .filter_map(|event| step(event, told))
        .collect();

    let mut related = Vec::new();
    let mut seen = BTreeSet::from_iter(row);
    let mut add = |relation, other: Option<i64>| -> Result<()> {
        if let Some(other) = other
            && related.len() < MAX_RELATED
            && seen.insert(other)
            && let Some(message) = of(other, super::LISTED_RECIPIENTS)?
        {
            related.push(Related { relation, message });
        }
        Ok(())
    };
    let facts = || events.iter().filter_map(|event| event.facts.as_deref());
    for parent in facts().filter_map(|facts| facts.parent.as_deref()) {
        add("source", row_of(connection, parent)?)?;
    }
    for child in facts().filter_map(|facts| facts.child.as_deref()) {
        add("result", row_of(connection, child)?)?;
    }
    if let Some(header_id) = message
        .as_ref()
        .and_then(|message| message.header_id.as_ref())
    {
        for other in rows_with_header_id(connection, header_id)? {
            add("same_message_id", Some(other))?;
        }
    }

    let mut events = events;
    let mut all = connection_events(connection, &events)?;
    all.append(&mut events);
    Ok(Some(History {
        message,
        id,
        steps,
        events: all,
        omitted_events,
        related,
    }))
}

fn row_of(connection: &Connection, tracking_id: &str) -> Result<Option<i64>> {
    Ok(connection
        .prepare_cached("SELECT id FROM messages WHERE tracking_id = ?1")?
        .query_row([tracking_id], |row| row.get(0))
        .optional()?)
}

fn rows_with_header_id(connection: &Connection, header_id: &str) -> Result<Vec<i64>> {
    Ok(connection
        .prepare_cached(
            "SELECT id FROM messages WHERE header_id = ?1 ORDER BY at_ms DESC, id DESC LIMIT ?2",
        )?
        .query_map(params![header_id, MAX_RELATED as i64 + 1], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

fn find_row(connection: &Connection, id: &str) -> Result<Option<i64>> {
    if let Some(row) = row_of(connection, id)? {
        return Ok(Some(row));
    }
    let queued = connection
        .prepare_cached(
            "SELECT message FROM message_recipients WHERE queue_file = ?1 ORDER BY at_ms DESC LIMIT 1",
        )?
        .query_row([id], |row| row.get(0))
        .optional()?;
    if queued.is_some() {
        return Ok(queued);
    }
    let mut header_id = bare_message_id(id).to_string();
    super::truncate(&mut header_id, super::MAX_FACT_BYTES);
    Ok(rows_with_header_id(connection, &header_id)?
        .first()
        .copied())
}

fn events_of(connection: &Connection, id: &str) -> Result<(Vec<TrackingEvent>, usize)> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM events WHERE message_id = ?1",
        [id],
        |row| row.get(0),
    )?;
    let count = usize::try_from(count).unwrap_or(0);
    let columns = event_columns(connection)?;
    let read = |order: &str, limit: usize| -> Result<Vec<TrackingEvent>> {
        Ok(connection
            .prepare(&format!(
                "SELECT {columns} FROM events WHERE message_id = ?1 ORDER BY id {order} LIMIT ?2"
            ))?
            .query_map(params![id, limit as i64], event_from_row)?
            .collect::<rusqlite::Result<_>>()?)
    };
    let mut events = read("ASC", FIRST_EVENTS)?;
    let mut last = read("DESC", LAST_EVENTS.min(count.saturating_sub(events.len())))?;
    last.reverse();
    events.append(&mut last);
    let omitted = count.saturating_sub(events.len());
    // Two services write them, each a little behind.
    events.sort_by_key(|event| event.timestamp_ms);
    Ok((events, omitted))
}

/// What the connection that brought the message did before its first command.
fn connection_events(
    connection: &Connection,
    events: &[TrackingEvent],
) -> Result<Vec<TrackingEvent>> {
    let Some(first) = events
        .first()
        .filter(|event| event.service == "smtpd" && event.kind == "command")
    else {
        return Ok(Vec::new());
    };
    let columns = event_columns(connection)?;
    let mut before = connection
        .prepare(&format!(
            "SELECT {columns} FROM events WHERE connection_id = ?1 AND message_id IS NULL AND timestamp_ms <= ?2 ORDER BY id DESC LIMIT ?3"
        ))?
        .query_map(
            params![first.connection_id, first.timestamp_ms, CONNECTION_EVENTS as i64],
            event_from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    before.reverse();
    Ok(before)
}

fn or<'a>(text: Option<&'a str>, other: &'a str) -> &'a str {
    text.filter(|text| !text.is_empty()).unwrap_or(other)
}

/// The step an event was, or nothing when it says no more than another one.
/// Without facts (`told` false) the protocol is repeated instead.
fn step(event: &TrackingEvent, told: bool) -> Option<Step> {
    let none = Facts::default();
    let facts = event.facts.as_deref().unwrap_or(&none);
    let recipient = or(facts.recipient.as_deref(), "the recipient");
    let for_whom = match facts.recipient.as_deref() {
        Some(recipient) if !recipient.is_empty() => format!(" for {recipient}"),
        _ => String::new(),
    };
    let via = match facts.via.as_deref() {
        Some(via) if !via.is_empty() && Some(via) != facts.recipient.as_deref() => {
            format!(" (through {via})")
        }
        _ => String::new(),
    };
    let sender = match facts.sender.as_deref() {
        Some("") => "no sender, as reports have",
        other => or(other, "an unknown sender"),
    };
    let server = server_name(facts.host.as_deref(), facts.recipient.as_deref());
    let folder = or(facts.folder.as_deref(), "the mailbox");
    let refused = facts.outcome == Some(Outcome::Refused);
    let refusal = if refused { Level::Bad } else { Level::Warning };
    let mut detail = said(event).map(str::to_string);

    let (level, text) = match (event.kind.as_str(), event.phase.as_str()) {
        ("message", "sender_refused") => (
            refusal,
            if refused {
                format!("Refused at the start, from {sender}")
            } else {
                format!("Turned away for now at the start, from {sender}")
            },
        ),
        ("message", "recipient_accepted") => (
            Level::Info,
            if facts.targets.is_empty() || facts.targets == [recipient] {
                format!("Accepted {recipient} as a recipient")
            } else {
                format!(
                    "Accepted {recipient} as a recipient, which stands for {}",
                    facts.targets.join(", ")
                )
            },
        ),
        ("message", "recipient_refused") => (
            refusal,
            if refused {
                format!("Refused the recipient {recipient}")
            } else {
                format!("Turned away {recipient} for now; the sending server should try again")
            },
        ),
        ("message", "content_received") => {
            detail = None;
            let from = match (&facts.user, &facts.host) {
                (Some(user), _) if user != sender => format!(", sent by {user}, who signed in"),
                (Some(_), _) => ", who signed in".to_string(),
                (None, Some(host)) => match &event.peer_addr {
                    Some(peer) => format!(" through {host} ({peer})"),
                    None => format!(" through {host}"),
                },
                (None, None) => String::new(),
            };
            let encrypted = match facts.tls {
                Some(true) => ", encrypted",
                Some(false) => ", not encrypted",
                None => "",
            };
            if told {
                (
                    Level::Info,
                    format!("Received the message from {sender}{from}{encrypted}"),
                )
            } else {
                (Level::Info, "Received the message".to_string())
            }
        }
        ("message", "content_refused") => (
            refusal,
            if refused {
                "Refused the message".to_string()
            } else {
                "Turned the message away for now; the sending server should try again".to_string()
            },
        ),
        ("message", "checks_junk") => (
            Level::Warning,
            "Marked as junk by this server's checks".to_string(),
        ),
        ("message", "accepted") => {
            detail = None;
            (
                Level::Info,
                "Told the sending server that the message arrived".to_string(),
            )
        }
        ("message", "stored") => (
            if facts.outcome == Some(Outcome::Junk) {
                Level::Warning
            } else {
                Level::Good
            },
            format!("Stored in {folder}{for_whom}"),
        ),
        ("message", "had_it") => (
            Level::Info,
            format!("Not stored again{for_whom}, who had it from an earlier try"),
        ),
        ("message", "journaled") => (Level::Info, format!("Kept a copy in the archive{via}")),
        ("message", "not_delivered") => (refusal, format!("Not delivered{for_whom}")),
        ("message", "checks_refused") => (
            Level::Warning,
            "The content checks objected to the message".to_string(),
        ),
        ("message", "store_failed") => (refusal, format!("Could not store it{for_whom}")),
        ("message", "discarded") => (
            Level::Warning,
            format!("Thrown away by the filter rules of {recipient}"),
        ),
        ("message", "rejected_by_filter") => (
            Level::Bad,
            format!("Refused by the filter rules of {recipient}"),
        ),
        ("message", "not_forwarded") => (Level::Bad, format!("Not passed on to {recipient}{via}")),
        ("message", "passed_on") => (
            Level::Info,
            format!("The filter rules of {recipient} passed it on"),
        ),
        ("message", "queued") => (
            Level::Info,
            format!("Put in the queue to be sent to {recipient}{via}"),
        ),
        ("message", "auto_reply") => (
            Level::Info,
            format!("Sent an automatic reply to {recipient}{via}"),
        ),
        ("message", "reported") => (Level::Info, format!("Wrote a report to {recipient}")),
        ("message", "report") => (
            Level::Info,
            format!("This is a report to {recipient} about another message"),
        ),
        ("message", "reply_of") => (
            Level::Info,
            format!("This is an automatic reply to {recipient}"),
        ),
        ("message", "filed") => (
            if facts.outcome == Some(Outcome::Junk) {
                Level::Warning
            } else {
                Level::Info
            },
            format!("Moved to {folder}{for_whom} by automatic filing"),
        ),
        ("message", "held") => (
            Level::Info,
            "Kept until the time its sender chose".to_string(),
        ),
        ("message", "released") => (Level::Info, format!("Sent on{for_whom} as planned")),
        ("message", "release_failed") => (Level::Bad, format!("Could not be sent on{for_whom}")),
        ("message", "release_delayed") => (
            Level::Warning,
            format!("Could not be sent on yet{for_whom}"),
        ),
        ("message", "held_removed") => (
            Level::Warning,
            "Removed before it was sent, together with the account that wrote it".to_string(),
        ),
        ("message", "superseded") => (
            Level::Info,
            format!("Not sent{for_whom}: something newer about the event was"),
        ),
        ("message", "taken_back") => (Level::Warning, "Taken back by its sender".to_string()),
        ("delivery", "attempting") => (
            Level::Info,
            match facts
                .attempt
                .or_else(|| event.detail.as_deref().and_then(attempt_number))
            {
                Some(number) if number > 1 => format!("Attempt {number} to send it{for_whom}"),
                _ => format!("Started to send it{for_whom}"),
            },
        ),
        ("delivery", "delivered") => (
            Level::Good,
            format!("{} took it{for_whom}", capital(&server)),
        ),
        ("delivery", "retry_scheduled") => (
            Level::Warning,
            format!("{} did not take it{for_whom} yet", capital(&server)),
        ),
        ("delivery", "failed") => (Level::Bad, format!("Given up{for_whom}")),
        ("admin", "retry") => (
            Level::Info,
            format!("An administrator started another attempt{for_whom}"),
        ),
        ("admin", "promote") => (
            Level::Info,
            format!("An administrator moved it to the front of the queue{for_whom}"),
        ),
        ("admin", "delete") => (
            Level::Warning,
            format!("An administrator deleted it from the queue{for_whom}"),
        ),
        ("admin", "remove_copy") => (
            Level::Info,
            format!("An administrator deleted the copy kept after sending it{for_whom}"),
        ),
        ("command", _) if !told => {
            let line = detail.take()?;
            let who = if event.service == "smtpd" {
                "The sending server said"
            } else {
                "This server said"
            };
            (Level::Info, format!("{who}: {line}"))
        }
        ("reply", _) if !told => {
            let line = detail.take()?;
            let who = if event.service == "smtpd" {
                "This server answered"
            } else {
                "The other server answered"
            };
            let level = match event.smtp_code {
                Some(400..=499) => Level::Warning,
                Some(500..=599) => Level::Bad,
                _ => Level::Info,
            };
            (level, format!("{who}: {line}"))
        }
        _ => return None,
    };
    Some(Step {
        at_ms: event.timestamp_ms,
        level,
        text,
        detail: detail.filter(|detail| !detail.is_empty()),
        due_at: facts.due_at,
        message: facts.child.clone().or_else(|| facts.parent.clone()),
    })
}

/// The number in the outbound worker's "attempt 3 for 1712345678.eml".
fn attempt_number(detail: &str) -> Option<u32> {
    detail
        .strip_prefix("attempt ")?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

fn capital(text: &str) -> String {
    match text.strip_prefix("the ") {
        Some(rest) => format!("The {rest}"),
        None => text.to_string(),
    }
}
