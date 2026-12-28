//! Sending alerts: by mail, and to a webhook.
//!
//! Mail to an address of this server goes straight into the mailbox. The
//! service that sends mail may be what has stopped, and what it cannot
//! deliver is the most likely thing to be told about. Mail to others has no
//! other way than the queue.
//!
//! The webhook is a request from this server to an address that only the
//! administrator can set. It may lie in the server's own network, as those of
//! people who run their own server often do. What is kept in check instead is
//! what somebody could do with it: it is HTTPS with a certificate that is
//! looked at, follows no redirect, and of the answer nobody sees more than
//! its status.

use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::json;

use super::{Event, GIVE_UP_AFTER, Item, Level, WEBHOOK, open, parse_webhook, recipients};
use crate::config::Config;
use crate::imap_state::{self, StorageQuotaExceeded};
use crate::message_trace::{self, Facts};
use crate::outbound::{self, QueueOptions};
use crate::recipient::{Leads, Srs, hosted_here, leads_to};
use crate::tracking::{self, TrackingEvent};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(20);
/// Alerts named in one message. A server on which everything is wrong has one
/// thing wrong with it.
const MAX_ITEMS: usize = 30;
/// What a message says that was being sent when the console ended. It is not
/// sent again, as it may have arrived.
const INTERRUPTED: &str =
    "The console stopped while this was being sent, so it may or may not have arrived.";

/// What became of a message to one recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sent {
    /// A mail address, or `webhook`.
    pub recipient: String,
    /// Why it was not sent.
    pub error: Option<String>,
    /// Of mail that has to leave this server: where the history of messages
    /// has what became of it.
    pub tracking_id: Option<String>,
}

/// The alerts of a stored message.
pub(super) fn items(message: &str) -> Vec<Item> {
    serde_json::from_str(message).unwrap_or_default()
}

/// Send what waits to be sent. Fails only when that cannot be found out: what
/// went wrong with a message is stored with it.
pub async fn due(config: &Config, now: i64) -> Result<()> {
    let db = config.global.db_path.clone();
    let wanted = recipients(&config.alerts);
    loop {
        let (path, wanted) = (db.clone(), wanted.clone());
        let next = move || claim(Path::new(&path), &wanted, now);
        let Some(claimed) = tokio::task::spawn_blocking(next).await?? else {
            return Ok(());
        };
        let text = Text {
            host: config.global.server_hostname(),
            at: claimed.made_at,
            id: format!("{}-{}", claimed.made_at, claimed.id),
            items: items(&claimed.message),
            test: false,
        };
        let outcome = send(config, &claimed.recipient, &text).await;
        if let Err(error) = &outcome {
            crate::structured_log!(
                "warn", "web", "alert_not_sent",
                { "recipient": claimed.recipient, "attempt": claimed.attempts, "error": format!("{error:#}") }
            );
        }
        let path = db.clone();
        let settle = move || settle(Path::new(&path), &claimed, outcome, now);
        tokio::task::spawn_blocking(settle).await??;
    }
}

/// Send a message to everyone in the settings that says that alerts arrive,
/// also while they are turned off.
pub async fn test(config: &Config, now: i64) -> Result<Vec<Sent>> {
    let mut alerts = config.alerts.clone();
    alerts.enabled = true;
    let recipients = recipients(&alerts);
    if recipients.is_empty() {
        bail!("there is nobody to send to: enter a mail address or a webhook first");
    }
    let text = Text {
        host: config.global.server_hostname(),
        at: now,
        id: format!("{now}-test"),
        items: Vec::new(),
        test: true,
    };
    let mut sent = Vec::new();
    for recipient in recipients {
        let outcome = send(config, &recipient, &text).await;
        let (error, tracking_id) = match outcome {
            Ok(id) => (None, id),
            Err(error) => (Some(format!("{error:#}")), None),
        };
        sent.push(Sent {
            recipient,
            error,
            tracking_id,
        });
    }
    Ok(sent)
}

struct Claimed {
    id: i64,
    made_at: i64,
    recipient: String,
    message: String,
    attempts: i64,
}

/// The next message to send. It counts as sent from here on: should the
/// console end now, it is not sent a second time.
fn claim(db: &Path, wanted: &[String], now: i64) -> Result<Option<Claimed>> {
    let conn = open(db)?;
    loop {
        let claimed = conn
            .query_row(
                "UPDATE alert_messages SET attempts = attempts + 1, next_attempt = NULL, error = ?2
                 WHERE id = (SELECT id FROM alert_messages
                             WHERE next_attempt <= ?1 ORDER BY id LIMIT 1)
                 RETURNING id, made_at, recipient, message, attempts",
                params![now, INTERRUPTED],
                |row| {
                    Ok(Claimed {
                        id: row.get(0)?,
                        made_at: row.get(1)?,
                        recipient: row.get(2)?,
                        message: row.get(3)?,
                        attempts: row.get(4)?,
                    })
                },
            )
            .optional()?;
        match claimed {
            // Taken off the settings since, or alerts were turned off.
            Some(claimed) if !wanted.contains(&claimed.recipient) => {
                conn.execute(
                    "DELETE FROM alert_messages WHERE id = ?1",
                    params![claimed.id],
                )?;
            }
            claimed => return Ok(claimed),
        }
    }
}

/// Later each time, for as long as it is news.
fn again_after(attempts: i64) -> i64 {
    match attempts {
        ..=1 => 5 * 60,
        2 => 15 * 60,
        3 => 60 * 60,
        _ => LONGEST_WAIT,
    }
}

const LONGEST_WAIT: i64 = 4 * 60 * 60;

/// What waits by a clock that was ahead does not wait for that day.
pub(super) fn not_after(conn: &Connection, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE alert_messages SET made_at = MIN(made_at, ?1), next_attempt = MIN(next_attempt, ?1)
         WHERE next_attempt IS NOT NULL AND (made_at > ?1 OR next_attempt > ?1 + ?2)",
        params![now, LONGEST_WAIT],
    )?;
    Ok(())
}

fn settle(db: &Path, claimed: &Claimed, outcome: Result<Option<String>>, now: i64) -> Result<()> {
    let conn = open(db)?;
    match outcome {
        Ok(tracking_id) => conn.execute(
            "UPDATE alert_messages SET sent_at = ?2, error = NULL, tracking_id = ?3 WHERE id = ?1",
            params![claimed.id, now, tracking_id],
        )?,
        Err(error) => {
            let next = Some(now + again_after(claimed.attempts))
                .filter(|next| next - claimed.made_at < GIVE_UP_AFTER);
            conn.execute(
                "UPDATE alert_messages SET next_attempt = ?2, error = ?3 WHERE id = ?1",
                params![claimed.id, next, format!("{error:#}")],
            )?
        }
    };
    Ok(())
}

async fn send(config: &Config, recipient: &str, text: &Text) -> Result<Option<String>> {
    if recipient == WEBHOOK {
        let url = super::webhook_url(&config.alerts).context("no webhook is set")?;
        post(parse_webhook(url)?, &text.json()).await?;
        return Ok(None);
    }
    let db = config.global.db_path.clone();
    let mail_root = config.global.mail_root.clone();
    let recipient = recipient.to_string();
    let message = text.mail(&recipient);
    tokio::task::spawn_blocking(move || {
        deliver(Path::new(&db), Path::new(&mail_root), &recipient, &message)
    })
    .await?
}

/// Into the mailboxes the address stands for, and into the queue for those of
/// others. Returns where to look what became of the latter.
fn deliver(db: &Path, mail_root: &Path, recipient: &str, message: &[u8]) -> Result<Option<String>> {
    // Return addresses are made for mail that is forwarded, not to be entered
    // in the settings.
    let Leads {
        mailboxes,
        elsewhere,
    } = leads_to(db, &Srs::default(), recipient).context("the accounts could not be read")?;
    let own = [crate::trace_headers::return_path(None).as_bytes(), message].concat();
    let mut failed = None;
    let mut arrived = false;
    let mut tracking_id = None;
    for mailbox in mailboxes {
        let Some((local, domain)) = mailbox.address.split_once('@') else {
            continue;
        };
        let stored = imap_state::set_storage_quota(mail_root, domain, local, mailbox.quota_bytes)
            .and_then(|()| imap_state::deliver_message(mail_root, domain, local, &own));
        match stored {
            Ok(_) => arrived = true,
            Err(error) if error.is::<StorageQuotaExceeded>() => {
                failed = Some(anyhow::anyhow!("the mailbox is full"));
            }
            Err(error) => failed = Some(error.context("the mailbox could not be written to")),
        }
    }
    for address in elsewhere {
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        if hosted_here(db, domain)? {
            failed = Some(anyhow::anyhow!("there is no such address on this server"));
            continue;
        }
        match queue(mail_root, &address, message) {
            Ok(id) => {
                arrived = true;
                tracking_id = Some(id);
            }
            Err(error) => failed = Some(error.context("it could not be put into the queue")),
        }
    }
    match failed {
        // Sending it again would tell those twice that have it.
        Some(error) if !arrived => Err(error),
        None if !arrived => bail!("the address leads nowhere"),
        _ => Ok(tracking_id),
    }
}

fn queue(mail_root: &Path, address: &str, message: &[u8]) -> Result<String> {
    let id = tracking::new_tracking_id("message");
    let mut event = TrackingEvent::about(
        "web",
        &id,
        "message",
        "queued",
        Facts {
            header_id: message_trace::header_id(message),
            ..Facts::of(address, message_trace::Outcome::Waiting)
        },
    );
    let options = QueueOptions {
        tracking_id: Some(id.clone()),
        ..Default::default()
    };
    let path = outbound::queue_generated(mail_root, address, message, options)?;
    if let Some(facts) = event.facts.as_mut() {
        facts.queue_file = message_trace::queue_file(&path);
    }
    tracking::note(mail_root, event);
    Ok(id)
}

/// The errors are for the console and the log, and never name the address.
pub(super) async fn post(url: reqwest::Url, body: &serde_json::Value) -> Result<()> {
    let client = crate::tls::https_client()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        // Not to be sent on by whatever the environment says.
        .no_proxy()
        .user_agent(concat!("rMail-alerts/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let answer = client.post(url).json(body).send().await;
    // The rest of the answer is not read: nothing in it is needed, and it may
    // be long, or not for the eyes of whoever looks at the console.
    let answer = answer.map_err(|error| anyhow::anyhow!("{}", trouble(&error)))?;
    let status = answer.status();
    if status.is_success() {
        return Ok(());
    }
    if status.is_redirection() {
        bail!(
            "the webhook answered with a redirect (HTTP {}), which is not followed. Enter the address it leads to",
            status.as_u16()
        );
    }
    bail!("the webhook answered with HTTP {}", status.as_u16());
}

/// What reqwest says names the address or the host in it.
fn trouble(error: &reqwest::Error) -> &'static str {
    let mut chain: Vec<&dyn std::error::Error> = vec![error];
    while let Some(source) = chain.last().and_then(|error| error.source()) {
        chain.push(source);
    }
    let text = chain
        .iter()
        .map(|error| error.to_string().to_ascii_lowercase())
        .collect::<String>();
    if error.is_timeout() {
        "the webhook did not answer in time"
    } else if text.contains("certificate") {
        "the webhook's certificate is not valid, or not from a public authority"
    } else if text.contains("dns") || text.contains("lookup") {
        "the name of the webhook's server was not found"
    } else if error.is_connect() {
        "no connection to the webhook's server"
    } else {
        "the connection to the webhook broke off"
    }
}

pub(super) fn subject(items: &[Item]) -> String {
    let count = |events: &[Event]| {
        items
            .iter()
            .filter(|item| events.contains(&item.event))
            .collect::<Vec<_>>()
    };
    let named = |what: &str, items: &[&Item]| match items {
        [only] => format!("{what}: {}", only.title),
        many => format!("{what}: {} alerts", many.len()),
    };
    let parts = [
        ("New", &[Event::New][..]),
        ("Worse", &[Event::Worse]),
        ("Still open", &[Event::Reminder]),
        ("Over", &[Event::Over]),
    ];
    let parts = parts
        .into_iter()
        .map(|(what, events)| (what, count(events)))
        .filter(|(_, items)| !items.is_empty())
        .map(|(what, items)| named(what, &items))
        .collect::<Vec<_>>();
    parts.join(", ")
}

/// One message, in the forms it is sent in.
pub(super) struct Text {
    pub(super) host: String,
    pub(super) at: i64,
    /// The same however often it is sent.
    pub(super) id: String,
    pub(super) items: Vec<Item>,
    pub(super) test: bool,
}

fn time(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

impl Text {
    fn subject(&self) -> String {
        if self.test {
            "Test: alerts arrive here".to_string()
        } else {
            subject(&self.items)
        }
    }

    pub(super) fn body(&self) -> String {
        let host = &self.host;
        if self.test {
            return format!(
                "This is a test. When something on the mail server {host} breaks, the message about it arrives here.\n"
            );
        }
        let mut out = String::new();
        for (heading, event) in [
            ("NEW", Event::New),
            ("WORSE THAN BEFORE", Event::Worse),
            ("STILL OPEN", Event::Reminder),
            ("OVER", Event::Over),
        ] {
            let items = self.items.iter().filter(|item| item.event == event);
            for (number, item) in items.take(MAX_ITEMS).enumerate() {
                if number == 0 {
                    let _ = writeln!(out, "{heading}\n");
                }
                let level = match (event, item.level) {
                    (Event::Over, _) => "",
                    (_, Level::Problem) => " (problem)",
                    (_, Level::Warning) => " (warning)",
                };
                let _ = writeln!(out, "* {}{level}, since {}", item.title, time(item.since));
                if event != Event::Over {
                    let _ = writeln!(out, "  {}", item.detail);
                }
                out.push('\n');
            }
        }
        let _ = write!(
            out,
            "-- \nSent by the mail server {host}. Its admin console has more under Alerts,\nwhere these messages can also be turned off.\n"
        );
        out
    }

    pub(super) fn mail(&self, to: &str) -> Vec<u8> {
        let host = &self.host;
        // Titles can hold what somebody published in DNS.
        let subject = self
            .subject()
            .chars()
            .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
            .take(200)
            .collect::<String>();
        let date = chrono::DateTime::from_timestamp(self.at, 0).unwrap_or_default();
        // Encoded, as some of it is one long line to be copied.
        let body = B64.encode(self.body().replace('\n', "\r\n"));
        let mut out = format!(
            "From: rMail alerts <noreply-alerts@{host}>\r\nTo: <{to}>\r\nSubject: [{host}] {subject}\r\nDate: {}\r\nMessage-ID: {}\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
            date.to_rfc2822(),
            outbound::new_message_id(host),
        )
        .into_bytes();
        for line in body.as_bytes().chunks(76) {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    /// `text` alone is enough for a chat; the rest is for programs.
    pub(super) fn json(&self) -> serde_json::Value {
        let alerts = self
            .items
            .iter()
            .take(MAX_ITEMS)
            .map(|item| {
                json!({
                    "key": item.key,
                    "event": item.event,
                    "level": item.level,
                    "title": item.title,
                    "detail": item.detail,
                    "since": item.since,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "id": self.id,
            "server": self.host,
            "time": self.at,
            "test": self.test,
            "text": format!("[{}] {}\n\n{}", self.host, self.subject(), self.body()),
            "alerts": alerts,
        })
    }
}
