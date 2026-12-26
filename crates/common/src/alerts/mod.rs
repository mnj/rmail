//! Telling the administrator when something on the server breaks.
//!
//! What counts as broken is decided by the security check ([`checkup`]): this
//! only follows its report from one look to the next. [`note`] is given each
//! report. It writes down what began, what lasts and what is over, and puts
//! the messages about it in a queue of their own, all in one transaction:
//! whatever happens afterwards, nothing is told twice. [`send::due`] then
//! sends what waits there.
//!
//! The console makes the looks, every [`LOOK_EVERY`]. It follows what is open
//! also while no messages are wanted, for its own page.
//!
//! [`checkup`]: crate::checkup

mod send;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::checkup::{Check, Outcome, Report};
use crate::config::{AlertsAbout, AlertsConfig};

pub use send::{Sent, due, test};

pub const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);
/// Something has to be there this long, and be seen this often, before it is
/// an alert. An update or a restart is over sooner.
const BEGINS_AFTER: i64 = 10 * 60;
const BEGINS_SEEN: i64 = 3;
/// And it has to be gone this long before it is over. Something that comes and
/// goes is one alert that lasts.
const OVER_AFTER: i64 = 15 * 60;
const DAY: i64 = 86_400;
/// Without a look for this long, what is open is not known.
pub const OUTDATED_AFTER: i64 = 20 * 60;
/// So many messages are kept for the console to show what became of them.
const KEPT_MESSAGES: i64 = 50;
/// A message is no news any more after this long.
const GIVE_UP_AFTER: i64 = DAY;
const MAX_ADDRESSES: usize = 10;
const MAX_URL: usize = 2000;
/// The recipient under which messages to the webhook are kept. Its address
/// is a secret, and is only read from the settings.
pub(crate) const WEBHOOK: &str = "webhook";

/// What stops mail or loses it. A warning of these is as good as a problem,
/// and they are worth a reminder.
const IMPORTANT: &[&str] = &[
    "backup",
    "backup_offsite",
    "certificate",
    "certificate_in_use",
    "certificate_renewal",
    "data_readable",
    "disk_space",
    "queue",
    "services",
];

/// Tables of their own, made when they are first written to, so databases of
/// earlier versions need nothing done to them.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS alerts (
        key TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        detail TEXT NOT NULL,
        level INTEGER NOT NULL,
        remind INTEGER NOT NULL,
        first_seen INTEGER NOT NULL,
        seen INTEGER NOT NULL,
        gone_since INTEGER,
        worse_since INTEGER,
        begun_at INTEGER,
        told_level INTEGER,
        told_at INTEGER,
        reminded_at INTEGER
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS alert_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        made_at INTEGER NOT NULL,
        recipient TEXT NOT NULL,
        message TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt INTEGER,
        sent_at INTEGER,
        error TEXT,
        tracking_id TEXT
    );
    CREATE TABLE IF NOT EXISTS alert_looks (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        at INTEGER NOT NULL
    );
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Warning,
    Problem,
}

impl Level {
    fn number(self) -> i64 {
        match self {
            Self::Warning => 1,
            Self::Problem => 2,
        }
    }

    fn of(number: i64) -> Self {
        if number >= 2 {
            Self::Problem
        } else {
            Self::Warning
        }
    }
}

/// Something that is wrong now.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    /// The same for as long as it is the same trouble, whatever the text says.
    key: String,
    title: String,
    detail: String,
    level: Level,
    remind: bool,
}

/// What a report says that an alert can be about.
#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    states: Vec<State>,
    /// Too little to begin an alert, but one that is open is not over yet.
    lesser: Vec<State>,
    /// The checks that have a result. What is not among `states` and belongs
    /// to one of these is gone; about others there is no telling.
    judged: BTreeSet<String>,
    /// Those that are in the report without one.
    unjudged: BTreeSet<String>,
    /// All data could be read, so a check that is missing from the report was
    /// about something that is no longer there, such as a domain.
    complete: bool,
}

impl Seen {
    fn is_gone(&self, key: &str) -> bool {
        // One by one, but from a single check.
        let check = key.strip_prefix("services:").map_or(key, |_| "services");
        self.judged.contains(check) || (self.complete && !self.unjudged.contains(check))
    }
}

fn look_at(report: &Report, about: AlertsAbout) -> Seen {
    let mut seen = Seen::default();
    for check in &report.checks {
        // Whether alerts arrive cannot be told by one.
        if check.id == "alerts" {
            continue;
        }
        if check.result == Outcome::NotChecked {
            seen.unjudged.insert(check.id.clone());
            continue;
        }
        seen.judged.insert(check.id.clone());
        if check.id == "data_readable" {
            seen.complete = check.result == Outcome::Ok;
        }
        let important = IMPORTANT.contains(&check.id.as_str());
        let level = match check.result {
            Outcome::Problem => Level::Problem,
            Outcome::Warning => Level::Warning,
            // Without any backup the check leaves it open whether something
            // else makes one. Whoever wants alerts wants to hear of it, once.
            Outcome::Advice if check.id == "backup" && !check.dismissed => Level::Warning,
            Outcome::Ok | Outcome::Advice | Outcome::NotChecked => continue,
        };
        let state = State {
            key: check.id.clone(),
            title: check.title.clone(),
            detail: said(check),
            level,
            remind: check.result != Outcome::Advice && (important || level == Level::Problem),
        };
        let wanted = important || level == Level::Problem || about == AlertsAbout::All;
        let into = if wanted {
            &mut seen.states
        } else {
            &mut seen.lesser
        };
        if check.id == "services" && !check.named().is_empty() {
            // One by one, or nobody would hear of the second that stops.
            into.extend(check.named().iter().map(|name| service(name, &state)));
        } else {
            into.push(state);
        }
    }
    seen
}

/// What it is, and what to do about it.
fn said(check: &Check) -> String {
    let mut text = check.detail.clone();
    if let Some(fix) = &check.fix {
        text.push(' ');
        text.push_str(&fix.text);
    }
    text
}

fn service(name: &str, state: &State) -> State {
    State {
        key: format!("services:{name}"),
        title: format!("Service {name}"),
        detail: match state.level {
            Level::Problem => format!(
                "It is not running. To start it: sudo rmail_ctl service start --unit {name}. If it stops again, the log says why: sudo journalctl -u rmail_{name} -n 50"
            ),
            Level::Warning => "It has never been heard from. Either it has not been started on this server, or not since the last update.".to_string(),
        },
        ..state.clone()
    }
}

/// Why a message mentions an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    New,
    Worse,
    Reminder,
    Over,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub key: String,
    pub event: Event,
    pub level: Level,
    pub title: String,
    pub detail: String,
    /// Unix seconds.
    pub since: i64,
}

/// An alert as it is stored.
#[derive(Debug, Clone)]
struct Row {
    state: State,
    first_seen: i64,
    /// In how many looks.
    seen: i64,
    gone_since: Option<i64>,
    /// Since when it is worse than what was told.
    worse_since: Option<i64>,
    begun_at: Option<i64>,
    told_level: Option<Level>,
    told_at: Option<i64>,
    reminded_at: Option<i64>,
}

impl Row {
    fn new(state: State, now: i64) -> Self {
        Self {
            state,
            first_seen: now,
            seen: 0,
            gone_since: None,
            worse_since: None,
            begun_at: None,
            told_level: None,
            told_at: None,
            reminded_at: None,
        }
    }

    /// What was noted by a clock that was ahead was noted just now. Otherwise
    /// it would be years until the next reminder.
    fn not_after(&mut self, now: i64) {
        self.first_seen = self.first_seen.min(now);
        for time in [
            &mut self.gone_since,
            &mut self.worse_since,
            &mut self.begun_at,
            &mut self.told_at,
            &mut self.reminded_at,
        ] {
            *time = time.map(|time| time.min(now));
        }
    }

    fn see(&mut self, state: State, now: i64) {
        self.state = state;
        self.seen += 1;
        self.gone_since = None;
        if self.seen >= BEGINS_SEEN && now - self.first_seen >= BEGINS_AFTER {
            self.begun_at.get_or_insert(now);
        }
        if self.told_level.is_some_and(|told| self.state.level > told) {
            self.worse_since = Some(self.worse_since.unwrap_or(now));
        } else {
            self.worse_since = None;
        }
    }

    /// Whether it has been gone for so long that it is over.
    fn miss(&mut self, now: i64) -> bool {
        let since = self.gone_since.unwrap_or(now);
        self.gone_since = Some(since);
        now - since >= OVER_AFTER
    }

    fn item(&self, event: Event) -> Item {
        Item {
            key: self.state.key.clone(),
            event,
            level: self.state.level,
            title: self.state.title.clone(),
            detail: self.state.detail.clone(),
            since: self.first_seen,
        }
    }

    /// What is to be told about it now, but for reminders.
    fn news(&self, now: i64) -> Option<Event> {
        self.begun_at?;
        match (self.told_level, self.worse_since) {
            (None, _) => Some(Event::New),
            (_, Some(since)) if now - since >= BEGINS_AFTER => Some(Event::Worse),
            _ => None,
        }
    }

    fn to_be_reminded_of(&self, now: i64) -> bool {
        let last = self.told_at.max(self.reminded_at);
        self.state.remind && self.gone_since.is_none() && last.is_some_and(|last| now - last >= DAY)
    }
}

/// Take note of `report`, and queue what there is to tell. Nothing is queued
/// when alerts are off.
pub fn note(db: &Path, config: &AlertsConfig, report: &Report, now: i64) -> Result<()> {
    let seen = look_at(report, config.about);
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut rows = rows(&tx)?;
    rows.values_mut().for_each(|row| row.not_after(now));
    send::not_after(&tx, now)?;
    let mut items = Vec::new();
    let mut there = BTreeSet::new();
    for state in &seen.states {
        there.insert(&state.key);
        rows.entry(state.key.clone())
            .or_insert_with(|| Row::new(state.clone(), now))
            .see(state.clone(), now);
    }
    for state in &seen.lesser {
        if let Some(row) = rows.get_mut(&state.key)
            && row.begun_at.is_some()
        {
            there.insert(&state.key);
            row.see(state.clone(), now);
        }
    }
    rows.retain(|key, row| {
        if there.contains(key) || !seen.is_gone(key) {
            return true;
        }
        let over = row.miss(now);
        if over && row.told_level.is_some() {
            items.push(row.item(Event::Over));
        }
        !over
    });
    let recipients = recipients(config);
    if !recipients.is_empty() {
        // One message a day reminds of all there is.
        let reminded = rows.values().filter_map(|row| row.reminded_at).max();
        let may_remind = reminded.is_none_or(|last| now - last >= DAY);
        for row in rows.values_mut() {
            if let Some(event) = row.news(now) {
                items.push(row.item(event));
                row.told_at = Some(now);
                row.told_level = Some(row.state.level);
                row.worse_since = None;
            } else if may_remind && row.to_be_reminded_of(now) {
                items.push(row.item(Event::Reminder));
                row.reminded_at = Some(now);
            }
        }
        if !items.is_empty() {
            items.sort_by_key(|item| (item.event == Event::Over, item.level == Level::Warning));
            queue(&tx, &recipients, &items, now)?;
        }
    }
    store(&tx, &rows)?;
    tx.execute(
        "INSERT INTO alert_looks (singleton, at) VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET at = excluded.at",
        params![now],
    )?;
    tx.commit()?;
    Ok(())
}

/// Whom to tell: nobody while alerts are off.
pub(crate) fn recipients(config: &AlertsConfig) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let webhook = webhook_url(config).map(|_| WEBHOOK.to_string());
    addresses(config).into_iter().chain(webhook).collect()
}

/// The addresses in the settings, each once.
fn addresses(config: &AlertsConfig) -> Vec<String> {
    let mut found = Vec::new();
    for address in &config.email {
        if let Ok(address) = email_address(address)
            && !found.contains(&address)
        {
            found.push(address);
        }
    }
    found
}

fn webhook_url(config: &AlertsConfig) -> Option<&str> {
    let url = config.webhook_url.as_ref()?.expose().trim();
    (!url.is_empty()).then_some(url)
}

fn email_address(text: &str) -> Result<String> {
    let address = crate::domain::canonicalize_mailbox_address(text.trim())
        .ok()
        .filter(|address| address.len() <= 254 && address.is_ascii())
        // None of these belongs into a header as it is.
        .filter(|address| {
            !address.contains(|c: char| c.is_control() || "<>,;:\"()[]\\ ".contains(c))
        });
    address.with_context(|| {
        format!(
            "\"{}\" is not a mail address",
            crate::terminal::printable(&text.chars().take(80).collect::<String>())
        )
    })
}

/// Never quotes the webhook's address: what is wrong is shown to whoever
/// changes a setting, and may be logged.
fn parse_webhook(url: &str) -> Result<reqwest::Url> {
    if url.len() > MAX_URL {
        bail!("alerts.webhook_url: the address is too long");
    }
    let parsed = reqwest::Url::parse(url)
        .ok()
        .filter(reqwest::Url::has_host)
        .context("alerts.webhook_url: this is not a web address")?;
    if parsed.scheme() != "https" {
        bail!("alerts.webhook_url: the address must begin with https://");
    }
    Ok(parsed)
}

pub fn validate_config(config: &AlertsConfig) -> Result<()> {
    if config.email.len() > MAX_ADDRESSES {
        bail!("alerts.email: at most {MAX_ADDRESSES} addresses");
    }
    for address in &config.email {
        email_address(address).context("alerts.email")?;
    }
    if let Some(url) = webhook_url(config) {
        parse_webhook(url)?;
    }
    if config.enabled && recipients(config).is_empty() {
        bail!("alerts.enabled: enter a mail address or a webhook to send alerts to first");
    }
    Ok(())
}

fn open(db: &Path) -> Result<crate::sqlite_pool::SqliteConnection> {
    let conn = crate::sqlite_pool::connection(db)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

fn rows(conn: &Connection) -> Result<BTreeMap<String, Row>> {
    let mut statement = conn.prepare(
        "SELECT key, title, detail, level, remind, first_seen, seen, gone_since, worse_since,
                begun_at, told_level, told_at, reminded_at FROM alerts",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(Row {
            state: State {
                key: row.get(0)?,
                title: row.get(1)?,
                detail: row.get(2)?,
                level: Level::of(row.get(3)?),
                remind: row.get(4)?,
            },
            first_seen: row.get(5)?,
            seen: row.get(6)?,
            gone_since: row.get(7)?,
            worse_since: row.get(8)?,
            begun_at: row.get(9)?,
            told_level: row.get::<_, Option<i64>>(10)?.map(Level::of),
            told_at: row.get(11)?,
            reminded_at: row.get(12)?,
        })
    })?;
    rows.map(|row| row.map(|row| (row.state.key.clone(), row)))
        .collect::<rusqlite::Result<_>>()
        .map_err(Into::into)
}

fn store(tx: &Transaction, rows: &BTreeMap<String, Row>) -> Result<()> {
    tx.execute("DELETE FROM alerts", [])?;
    let mut insert = tx.prepare(
        "INSERT INTO alerts (key, title, detail, level, remind, first_seen, seen, gone_since,
                             worse_since, begun_at, told_level, told_at, reminded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    for row in rows.values() {
        insert.execute(params![
            row.state.key,
            row.state.title,
            row.state.detail,
            row.state.level.number(),
            row.state.remind,
            row.first_seen,
            row.seen,
            row.gone_since,
            row.worse_since,
            row.begun_at,
            row.told_level.map(Level::number),
            row.told_at,
            row.reminded_at,
        ])?;
    }
    Ok(())
}

fn queue(tx: &Transaction, recipients: &[String], items: &[Item], now: i64) -> Result<()> {
    let message = serde_json::to_string(items)?;
    for recipient in recipients {
        tx.execute(
            "INSERT INTO alert_messages (made_at, recipient, message, next_attempt)
             VALUES (?1, ?2, ?3, ?1)",
            params![now, recipient, message],
        )?;
    }
    // Not those that still wait to be sent, however many that are: they are
    // given up after a day.
    tx.execute(
        "DELETE FROM alert_messages WHERE next_attempt IS NULL
           AND id <= (SELECT MAX(id) FROM alert_messages) - ?1",
        params![KEPT_MESSAGES],
    )?;
    Ok(())
}

/// An alert that is open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Open {
    pub key: String,
    pub title: String,
    pub detail: String,
    pub level: Level,
    pub since: i64,
    /// Whether a message about it was sent, or waits to be.
    pub told: bool,
}

/// What became of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub made_at: i64,
    /// A mail address, or `webhook`.
    pub recipient: String,
    pub subject: String,
    pub sent_at: Option<i64>,
    /// Why the last attempt failed.
    pub error: Option<String>,
    /// When it is tried again.
    pub next_attempt: Option<i64>,
    /// Under which it is found in the history of messages.
    pub tracking_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    /// When the console last looked.
    pub looked_at: Option<i64>,
    /// The worst first, then the oldest.
    pub open: Vec<Open>,
    /// The newest first.
    pub messages: Vec<Message>,
}

impl Status {
    /// Whether the console has looked recently enough for this to be true.
    pub fn is_current(&self, now: i64) -> bool {
        self.looked_at
            .is_some_and(|at| now.saturating_sub(at) < OUTDATED_AFTER)
    }

    /// The exit status of `rmail_ctl alerts list`: that of `rmail_ctl
    /// doctor`, 3 included for when there is no telling.
    pub fn exit_code(&self, now: i64) -> u8 {
        if !self.is_current(now) {
            return 3;
        }
        match self.open.iter().map(|open| open.level).max() {
            Some(Level::Problem) => 2,
            Some(Level::Warning) => 1,
            None => 0,
        }
    }
}

pub fn status(db: &Path) -> Result<Status> {
    let conn = open(db)?;
    let looked_at = conn
        .query_row("SELECT at FROM alert_looks", [], |row| row.get(0))
        .optional()?;
    let mut open = rows(&conn)?
        .into_values()
        .filter(|row| row.begun_at.is_some())
        .map(|row| Open {
            key: row.state.key,
            title: row.state.title,
            detail: row.state.detail,
            level: row.state.level,
            since: row.first_seen,
            told: row.told_level.is_some(),
        })
        .collect::<Vec<_>>();
    open.sort_by_key(|open| (open.level == Level::Warning, open.since));
    let mut statement = conn.prepare(
        "SELECT made_at, recipient, message, sent_at, error, next_attempt, tracking_id
         FROM alert_messages ORDER BY id DESC LIMIT ?1",
    )?;
    let messages = statement
        .query_map(params![KEPT_MESSAGES], |row| {
            Ok(Message {
                made_at: row.get(0)?,
                recipient: row.get(1)?,
                subject: send::subject(&send::items(&row.get::<_, String>(2)?)),
                sent_at: row.get(3)?,
                error: row.get(4)?,
                next_attempt: row.get(5)?,
                tracking_id: row.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Status {
        looked_at,
        open,
        messages,
    })
}

/// The recipients whose latest message did not get out, and why, for the
/// security check.
pub(crate) fn undelivered(conn: &Connection) -> Result<Vec<(String, String)>> {
    let mut statement = conn.prepare(
        "SELECT recipient, error FROM alert_messages
         WHERE id IN (SELECT MAX(id) FROM alert_messages WHERE attempts > 0 GROUP BY recipient)
           AND sent_at IS NULL AND error IS NOT NULL
         ORDER BY recipient",
    )?;
    let found = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(found.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests;
