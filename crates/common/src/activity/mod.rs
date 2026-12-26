//! Activity: who changed what on this server, and when.
//!
//! Everything an administrator changes, in the console or with the command
//! line tools, leaves an entry. The caller says what it is about to do and
//! does it inside [`change`]; the functions that write to the accounts
//! database put the entry into their own transaction ([`write_in`]), so there
//! is neither a change without its entry nor an entry without its change.
//! What is changed elsewhere (files, the database of an account) is recorded
//! directly afterwards, and what takes long when it starts and when it ends
//! ([`start`]).
//!
//! The record never stops the administration: when an entry cannot be
//! written, that is logged with what it would have said, and the change
//! stands. No entry holds a password, key or token, nor anything from a
//! message. Whoever is root on the server can change the database, and so
//! the entries; the log gets a copy of each.
//!
//! A command on a machine that has no database yet leaves its entry in the
//! log alone: making one would be in the way of a restore.
//!
//! What users do with their own accounts is not recorded here.

pub mod entries;
mod read;
mod sign_in;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::settings::{SettingKind, SettingSpec};
use crate::terminal::printable;

pub use read::{CSV_HEADER, Filter, MAX_PAGE, Page, Stored, csv_row, list, people};
pub use sign_in::{FailedSignIns, Failure};

/// `at` is in Unix seconds. Entries that sum up failed sign-ins have when the
/// last one was and how many there were. `operation` is the same for the
/// start and the end of something that took long.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    last_at INTEGER,
    times INTEGER NOT NULL DEFAULT 1,
    who TEXT NOT NULL,
    note TEXT,
    via TEXT NOT NULL,
    address TEXT,
    kind TEXT NOT NULL,
    action TEXT NOT NULL,
    object TEXT,
    domain TEXT,
    summary TEXT NOT NULL,
    details TEXT,
    result TEXT NOT NULL,
    reason TEXT,
    operation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_who ON activity(who);
CREATE INDEX IF NOT EXISTS activity_kind ON activity(kind);
CREATE INDEX IF NOT EXISTS activity_object ON activity(object COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS activity_domain ON activity(domain);
";

/// The most characters of a name, an address or a value.
const MAX_TEXT: usize = 300;
/// The most details of one entry. A saved form can have a hundred settings.
const MAX_DETAILS: usize = 60;
/// Entries deleted in one transaction.
const PRUNE_STEP: usize = 500;
const PRUNE_PAUSE: Duration = Duration::from_millis(50);

pub(crate) fn ensure_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// `text` as it is kept: on one line, without what could steer a terminal,
/// and no longer than anybody reads.
fn clean(text: &str) -> String {
    let mut chars = printable(text.trim())
        .chars()
        .take(MAX_TEXT + 1)
        .collect::<Vec<_>>();
    if chars.len() > MAX_TEXT {
        chars.truncate(MAX_TEXT - 1);
        chars.push('…');
    }
    chars.into_iter().collect()
}

/// What an entry is about, to look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    SignIn,
    Administrator,
    Mailbox,
    Address,
    Domain,
    Setting,
    Message,
    Backup,
    Service,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::SignIn,
        Kind::Administrator,
        Kind::Mailbox,
        Kind::Address,
        Kind::Domain,
        Kind::Setting,
        Kind::Message,
        Kind::Backup,
        Kind::Service,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::SignIn => "sign_in",
            Kind::Administrator => "administrator",
            Kind::Mailbox => "mailbox",
            Kind::Address => "address",
            Kind::Domain => "domain",
            Kind::Setting => "setting",
            Kind::Message => "message",
            Kind::Backup => "backup",
            Kind::Service => "service",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::SignIn => "Sign-ins",
            Kind::Administrator => "Administrator account",
            Kind::Mailbox => "Mailboxes",
            Kind::Address => "Aliases and routes",
            Kind::Domain => "Domains",
            Kind::Setting => "Settings",
            Kind::Message => "Messages",
            Kind::Backup => "Backups",
            Kind::Service => "Services and certificates",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// How somebody reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Signed in to the console in a browser.
    Console,
    /// A program that sends the password, or an app password, with each request.
    Script,
    CommandLine,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Console => "console",
            Via::Script => "script",
            Via::CommandLine => "command_line",
        }
    }
}

/// Whoever is changing something: a name, so that there can be several
/// administrators.
#[derive(Debug, Clone)]
pub struct Actor {
    who: String,
    note: Option<String>,
    via: Via,
    address: Option<IpAddr>,
    /// Whether anything was recorded for them.
    noted: Arc<AtomicBool>,
}

impl Actor {
    pub fn new(who: &str, via: Via, address: Option<IpAddr>) -> Self {
        Self {
            who: clean(who),
            note: None,
            via,
            // One and the same, whichever socket it came in on.
            address: address.map(|address| address.to_canonical()),
            noted: Arc::default(),
        }
    }

    /// The system user who runs this program. With sudo that is root, and
    /// whose terminal it was is only what the environment says.
    pub fn system_user() -> Self {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let name = crate::privileges::user(uid).map(|(name, _)| name);
        let mut actor = Self::new(
            &name.unwrap_or_else(|| format!("user id {uid}")),
            Via::CommandLine,
            None,
        );
        actor.note = std::env::var("SUDO_USER")
            .ok()
            .filter(|name| !name.trim().is_empty())
            .map(|name| clean(&format!("sudo by {name}")));
        actor
    }

    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// Whether anything was recorded for them so far.
    pub fn is_noted(&self) -> bool {
        self.noted.load(Ordering::Relaxed)
    }
}

/// What was done, and the same for what was only begun or tried.
#[derive(Debug, Clone, Copy)]
pub struct Verb(pub &'static str, pub &'static str);

pub const CREATED: Verb = Verb("Created", "create");
pub const CHANGED: Verb = Verb("Changed", "change");
pub const DELETED: Verb = Verb("Deleted", "delete");
pub const TURNED_ON: Verb = Verb("Turned on", "turn on");
pub const TURNED_OFF: Verb = Verb("Turned off", "turn off");
pub const STOPPED: Verb = Verb("Stopped", "stop");
pub const RESTORED: Verb = Verb("Restored", "restore");
pub const ASKED: Verb = Verb("Asked", "ask");
pub const SIGNED_IN: Verb = Verb("Signed in", "sign in");

/// [`TURNED_ON`] or [`TURNED_OFF`].
pub fn turned(on: bool) -> Verb {
    if on { TURNED_ON } else { TURNED_OFF }
}

/// One thing that is different now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    pub name: String,
    /// The setting it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// What somebody is about to do.
#[derive(Debug, Clone)]
pub struct Entry {
    kind: Kind,
    action: &'static str,
    verb: Verb,
    what: String,
    object: Option<String>,
    domain: Option<String>,
    details: Vec<Detail>,
    left_out: usize,
    /// Reasons for a failure may quote what was typed, among it secrets.
    discreet: bool,
}

impl Entry {
    /// `what` goes on after the verb: "the mailbox ann@example.com".
    pub fn new(kind: Kind, action: &'static str, verb: Verb, what: impl Into<String>) -> Self {
        Self {
            kind,
            action,
            verb,
            what: what.into(),
            object: None,
            domain: None,
            details: Vec::new(),
            left_out: 0,
            discreet: false,
        }
    }

    /// The address or domain it is about; it can be found by it, and that of
    /// an address by its domain as well.
    pub fn about(mut self, object: &str) -> Self {
        self.set_object(object);
        self
    }

    fn set_object(&mut self, object: &str) {
        let object = clean(object);
        let of = object.rsplit_once('@').map(|(_, domain)| domain);
        let domain = crate::domain::canonicalize_domain(of.unwrap_or(&object)).ok();
        self.object = match &domain {
            // As the server has it, however it was typed.
            Some(domain) if self.kind == Kind::Domain && of.is_none() => Some(domain.clone()),
            _ => Some(object),
        };
        self.domain = domain.filter(|_| self.kind != Kind::Setting);
    }

    pub fn detail(mut self, name: &str, after: impl std::fmt::Display) -> Self {
        self.push(name, None, None, Some(after.to_string()));
        self
    }

    /// Say no more about a failure than that there was one.
    pub fn discreet(mut self) -> Self {
        self.discreet = true;
        self
    }

    fn push(
        &mut self,
        name: &str,
        key: Option<&str>,
        before: Option<String>,
        after: Option<String>,
    ) {
        if self.details.len() >= MAX_DETAILS {
            self.left_out += 1;
            return;
        }
        self.details.push(Detail {
            name: clean(name),
            key: key.map(clean),
            before: before.map(|text| clean(&text)),
            after: after.map(|text| clean(&text)),
        });
    }

    fn summary(&self, result: Outcome) -> String {
        let Verb(did, to_do) = self.verb;
        clean(&match result {
            Outcome::Done | Outcome::Partly => format!("{did} {}", self.what),
            Outcome::Started => format!("Began to {to_do} {}", self.what),
            Outcome::Failed => format!("Tried to {to_do} {}", self.what),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Started,
    Done,
    /// The change was made, and something that belongs to it failed.
    Partly,
    Failed,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Started => "started",
            Outcome::Done => "done",
            Outcome::Partly => "partly",
            Outcome::Failed => "failed",
        }
    }
}

// ---------------------------------------------------------------------------
// Who it is

/// For a program that works for one person from beginning to end.
static PROCESS: OnceLock<Actor> = OnceLock::new();

thread_local! {
    static ACTING: RefCell<Option<Actor>> = const { RefCell::new(None) };
    static PENDING: RefCell<Option<Pending>> = const { RefCell::new(None) };
}

/// All this program does is done by `actor`.
pub fn always_act_as(actor: Actor) {
    let _ = PROCESS.set(actor);
}

/// Until this is dropped, what this thread does is done by the actor.
pub struct Acting(Option<Actor>);

pub fn act_as(actor: Actor) -> Acting {
    Acting(ACTING.replace(Some(actor)))
}

impl Drop for Acting {
    fn drop(&mut self) {
        ACTING.set(self.0.take());
    }
}

/// Whether an administrator is at work here, and not the server by itself.
pub(crate) fn is_acting() -> bool {
    ACTING.with_borrow(Option::is_some) || PROCESS.get().is_some()
}

/// Whoever is at work here, to go on with on another thread.
pub fn acting() -> Actor {
    ACTING
        .with_borrow(Clone::clone)
        .or_else(|| PROCESS.get().cloned())
        .unwrap_or_else(|| Actor::new("unknown", Via::CommandLine, None))
}

// ---------------------------------------------------------------------------
// Recording

/// An entry that waits for its change to be made.
struct Pending {
    entry: Entry,
    actor: Actor,
    operation: String,
    /// The row, once some transaction has it. Whether that is committed, only
    /// the change itself can say.
    row: Option<i64>,
    failed: Option<String>,
    unchanged: bool,
}

fn new_operation() -> String {
    format!("{:016x}", rand::random::<u64>())
}

/// Make a change and record it as `entry`: with the change where that is made
/// in the accounts database, otherwise after it; and when it failed, that it
/// was tried.
pub fn change<T>(db: &Path, entry: Entry, work: impl FnOnce() -> Result<T>) -> Result<T> {
    /// Puts back what was pending, also when `work` panics.
    struct Before(Option<Pending>);
    impl Drop for Before {
        fn drop(&mut self) {
            PENDING.set(self.0.take());
        }
    }
    let pending = Pending {
        entry,
        actor: acting(),
        operation: new_operation(),
        row: None,
        failed: None,
        unchanged: false,
    };
    let before = Before(PENDING.replace(Some(pending)));
    let result = work();
    let pending = PENDING.take();
    drop(before);
    if let Some(mut pending) = pending {
        if let Err(error) = &result {
            pending.failed = Some(format!("{error:#}"));
        }
        pending.finish(db);
    }
    result
}

/// Change the entry that is waiting on this thread, if there is one.
fn with_pending(edit: impl FnOnce(&mut Pending)) {
    PENDING.with_borrow_mut(|pending| {
        if let Some(pending) = pending {
            edit(pending);
        }
    });
}

/// Whether somebody's change is under way here, so that it is worth finding
/// out what was there before.
pub(crate) fn is_pending() -> bool {
    PENDING.with_borrow(|pending| pending.as_ref().is_some_and(|it| it.row.is_none()))
}

/// Say what is different after the change that is under way.
pub fn note(name: &str, before: Option<String>, after: Option<String>) {
    with_pending(|pending| pending.entry.push(name, None, before, after));
}

/// The change under way is about this, as it turned out.
pub fn note_object(object: &str) {
    with_pending(|pending| pending.entry.set_object(object));
}

/// What was done, now that it is known better.
pub fn note_what(what: impl Into<String>) {
    with_pending(|pending| pending.entry.what = what.into());
}

/// There was none of it before.
pub(crate) fn note_new() {
    with_pending(|pending| pending.entry.verb = CREATED);
}

/// The change was refused, although the function that says so returns no error.
pub fn note_refused(reason: &str) {
    with_pending(|pending| pending.failed = Some(reason.to_string()));
}

/// All was as it should be already: there is nothing to record.
pub fn note_unchanged() {
    with_pending(|pending| pending.unchanged = true);
}

/// Write the entry of the change under way into the transaction that makes
/// it. Does nothing when no administrator is at work, or when an earlier
/// transaction of the same change has it.
///
/// Fails only when the transaction is lost anyway, as with a full disk.
pub(crate) fn write_in(tx: &Connection) -> Result<()> {
    PENDING.with_borrow_mut(|pending| {
        let Some(pending) = pending.as_mut().filter(|it| it.row.is_none()) else {
            return Ok(());
        };
        if pending.unchanged {
            return Ok(());
        }
        let insert = || -> rusqlite::Result<i64> {
            tx.execute_batch("SAVEPOINT activity")?;
            let row = pending.insert(tx, Outcome::Done, now())?;
            tx.execute_batch("RELEASE activity")?;
            Ok(row)
        };
        match insert() {
            Ok(row) => pending.row = Some(row),
            Err(error) => {
                let undone = tx.execute_batch("ROLLBACK TO activity; RELEASE activity");
                if tx.is_autocommit() || undone.is_err() {
                    return Err(error.into());
                }
                // Tried once more by itself when the change is made.
            }
        }
        Ok(())
    })
}

impl Pending {
    fn insert(&self, conn: &Connection, outcome: Outcome, at: i64) -> rusqlite::Result<i64> {
        ensure_schema(conn)?;
        insert(
            conn,
            &self.entry,
            &self.actor,
            outcome,
            self.reason(),
            &self.operation,
            at,
        )
    }

    fn reason(&self) -> Option<String> {
        self.failed
            .as_ref()
            .map(|reason| match self.entry.discreet {
                true => "It was refused or did not work.".to_string(),
                false => clean(reason),
            })
    }

    fn finish(&self, db: &Path) {
        self.actor.noted.store(true, Ordering::Relaxed);
        let outcome = match (&self.failed, self.row) {
            (None, _) if self.unchanged => return,
            (None, _) => Outcome::Done,
            (Some(_), _) => Outcome::Failed,
        };
        let written = match self.row {
            Some(_) if outcome == Outcome::Done => Ok(outcome),
            row => self.write_after(db, row, outcome),
        };
        match written {
            Ok(outcome) => self.announce(outcome, None),
            Err(error) => self.announce(outcome, Some(&error)),
        }
    }

    /// After the change, or what there was of it.
    fn write_after(&self, db: &Path, row: Option<i64>, outcome: Outcome) -> Result<Outcome> {
        if !db.is_file() {
            return Ok(outcome);
        }
        let mut conn = crate::sqlite_pool::connection(db)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The table may have gone with a transaction that was the first to
        // write to it.
        ensure_schema(&tx)?;
        // It is there if the change was made and something after it failed.
        // The number may be another entry's if it was not.
        if let Some(row) = row
            && tx.execute(
                "UPDATE activity SET result = ?3, reason = ?4 WHERE id = ?1 AND operation = ?2",
                params![row, self.operation, Outcome::Partly.as_str(), self.reason()],
            )? > 0
        {
            tx.commit()?;
            return Ok(Outcome::Partly);
        }
        self.insert(&tx, outcome, now())?;
        tx.commit()?;
        Ok(outcome)
    }

    fn announce(&self, outcome: Outcome, lost: Option<&anyhow::Error>) {
        announce(&self.entry, &self.actor, outcome, self.reason(), lost);
    }
}

fn insert(
    conn: &Connection,
    entry: &Entry,
    actor: &Actor,
    outcome: Outcome,
    reason: Option<String>,
    operation: &str,
    at: i64,
) -> rusqlite::Result<i64> {
    let mut details = entry.details.clone();
    if entry.left_out > 0 {
        details.push(Detail {
            name: format!("and {} more", entry.left_out),
            ..Default::default()
        });
    }
    let details = (!details.is_empty()).then(|| json!(details).to_string());
    conn.prepare_cached(
        "INSERT INTO activity (at, who, note, via, address, kind, action, object, domain, summary,
             details, result, reason, operation)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?
    .execute(params![
        at,
        actor.who,
        actor.note,
        actor.via.as_str(),
        actor.address.map(|address| address.to_string()),
        entry.kind.as_str(),
        entry.action,
        entry.object,
        entry.domain,
        entry.summary(outcome),
        details,
        outcome.as_str(),
        reason,
        operation,
    ])?;
    Ok(conn.last_insert_rowid())
}

/// Something that takes long, from its start to its end.
pub struct Running {
    entry: Entry,
    actor: Actor,
    operation: String,
}

/// Record that something begins that takes long. Its end is recorded with
/// [`Running::finish`], on whatever thread that is.
pub fn start(db: &Path, entry: Entry) -> Running {
    let running = Running {
        entry,
        actor: acting(),
        operation: new_operation(),
    };
    running.write(db, Outcome::Started, None);
    running
}

impl Running {
    /// More about it, to be said at its end.
    pub fn note(&mut self, name: &str, after: impl std::fmt::Display) {
        self.entry.push(name, None, None, Some(after.to_string()));
    }

    pub fn finish(self, db: &Path, result: Result<(), &anyhow::Error>) {
        match result {
            Ok(()) => self.write(db, Outcome::Done, None),
            Err(error) => self.write(db, Outcome::Failed, Some(clean(&format!("{error:#}")))),
        }
    }

    fn write(&self, db: &Path, outcome: Outcome, reason: Option<String>) {
        self.actor.noted.store(true, Ordering::Relaxed);
        let written = || -> Result<()> {
            if !db.is_file() {
                return Ok(());
            }
            let conn = crate::sqlite_pool::connection(db)?;
            ensure_schema(&conn)?;
            insert(
                &conn,
                &self.entry,
                &self.actor,
                outcome,
                reason.clone(),
                &self.operation,
                now(),
            )?;
            Ok(())
        };
        let lost = written().err();
        announce(&self.entry, &self.actor, outcome, reason, lost.as_ref());
    }
}

/// There was nothing to do for whoever is at work here.
pub fn nothing_to_record() {
    acting().noted.store(true, Ordering::Relaxed);
}

/// Record something that is over, and no change to wait for.
pub fn record(db: &Path, entry: Entry) {
    let _ = change(db, entry, || Ok(()));
}

// ---------------------------------------------------------------------------
// The copy in the log

/// Whether this program has no log of its own and writes to the system's.
static SYSTEM_LOG: AtomicBool = AtomicBool::new(false);

/// Send a copy of each entry to the log of the system, for a program that
/// prints for a person.
pub fn copy_to_system_log() {
    SYSTEM_LOG.store(true, Ordering::Relaxed);
}

fn announce(
    entry: &Entry,
    actor: &Actor,
    outcome: Outcome,
    reason: Option<String>,
    lost: Option<&anyhow::Error>,
) {
    let mut fields = json!({
        "who": actor.who,
        "note": actor.note,
        "via": actor.via.as_str(),
        "address": actor.address,
        "action": entry.action,
        "object": entry.object,
        "summary": entry.summary(outcome),
        "result": outcome.as_str(),
        "reason": reason,
    });
    let (level, event) = match lost {
        None => ("info", "activity"),
        Some(error) => {
            fields["error"] = json!(format!("{error:#}"));
            ("error", "activity_not_recorded")
        }
    };
    if actor.via != Via::CommandLine {
        crate::runtime::structured_log(level, "activity", event, fields);
        return;
    }
    if let Some(error) = lost {
        eprintln!(
            "Warning: this could not be recorded under Activity: {}",
            printable(&format!("{error:#}"))
        );
    }
    if SYSTEM_LOG.load(Ordering::Relaxed) {
        let line = crate::runtime::structured_log_value(level, "activity", event, fields);
        send_to_system_log(&line.to_string());
    }
}

/// One line for journald or syslogd. Without either there is no copy.
fn send_to_system_log(line: &str) {
    // Facility authpriv, severity info: what sudo logs with.
    const PRIORITY: u8 = 10 * 8 + 6;
    let line = crate::terminal::printable_json(line);
    if let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = socket.set_nonblocking(true);
        let _ = socket.send_to(
            format!("<{PRIORITY}>rmail_ctl: {line}").as_bytes(),
            "/dev/log",
        );
    }
}

// ---------------------------------------------------------------------------
// Settings

/// A value as a person reads it. Of an address only where it leads: the rest
/// can hold a password, and with some services all of it is one.
fn shown(value: &Value) -> String {
    match value {
        Value::Null => "not set".to_string(),
        Value::Bool(on) => if *on { "on" } else { "off" }.to_string(),
        Value::String(text) => shown_text(text),
        Value::Array(items) if items.is_empty() => "none".to_string(),
        Value::Array(items) => items.iter().map(shown).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn shown_text(text: &str) -> String {
    let Some((scheme, rest)) = text.split_once("://") else {
        return text.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let more = if path.len() > 1 { "/…" } else { "" };
    format!("{scheme}://{host}{more}")
}

/// Say which settings `writes` change, for the change under way. `stored` is
/// what there was before, and `default` what applies to a setting without a
/// value.
pub(crate) fn note_settings(
    stored: &BTreeMap<String, Value>,
    writes: &BTreeMap<String, Option<Value>>,
    default: impl Fn(&str) -> Option<Value>,
) {
    let changed: Vec<(&SettingSpec, Option<&Value>, Option<&Value>)> = writes
        .iter()
        .map(|(key, value)| (key, stored.get(key), value.as_ref()))
        .filter(|(_, before, after)| before != after)
        .filter_map(|(key, before, after)| Some((crate::settings::spec_for(key)?, before, after)))
        .collect();
    if changed.is_empty() {
        return note_unchanged();
    }
    let name = |spec: &SettingSpec| {
        let group = crate::settings::GROUPS
            .iter()
            .find(|it| it.id == spec.group);
        match group {
            Some(group) => format!("{}: {}", group.label, spec.label),
            None => spec.label.to_string(),
        }
    };
    with_pending(|pending| {
        let entry = &mut pending.entry;
        entry.what = match &changed[..] {
            [(spec, ..)] => {
                entry.set_object(spec.key);
                format!("the setting “{}”", name(spec))
            }
            several => format!("{} settings", several.len()),
        };
        for (spec, before, after) in &changed {
            let (before, after) = if matches!(spec.kind, SettingKind::Secret) {
                // That it is another one, and nothing about either.
                let said = match (before, after) {
                    (None, _) => "set",
                    (_, None) => "removed",
                    _ => "changed",
                };
                (None, said.to_string())
            } else {
                let or_default = |value: &Option<&Value>| match value {
                    Some(value) => shown(value),
                    None => match default(spec.key) {
                        Some(value) => format!("{} (as delivered)", shown(&value)),
                        None => "not set".to_string(),
                    },
                };
                let (before, mut after) = (or_default(before), or_default(after));
                if before == after {
                    after.push_str(" (in a part that is not shown)");
                }
                (Some(before), after)
            };
            entry.push(&name(spec), Some(spec.key), before, Some(after));
        }
    });
}

// ---------------------------------------------------------------------------
// How much is kept

/// Delete what is older or more than the settings say, in small steps, so
/// that nothing waits for it. Returns how many entries went.
pub fn prune(db: &Path) -> Result<usize> {
    let limits = crate::settings::activity(&crate::settings::open(db)?)?;
    let mut deleted = 0;
    loop {
        let step = prune_step(db, &limits, now())?;
        deleted += step;
        if step < PRUNE_STEP {
            return Ok(deleted);
        }
        std::thread::sleep(PRUNE_PAUSE);
    }
}

fn prune_step(db: &Path, limits: &crate::config::ActivityConfig, now: i64) -> Result<usize> {
    let conn = crate::sqlite_pool::connection(db)?;
    ensure_schema(&conn)?;
    let newest: Option<i64> = conn
        .query_row("SELECT max(id) FROM activity", [], |row| row.get(0))
        .optional()?
        .flatten();
    // Only the oldest are looked at: they are in the order of their numbers.
    Ok(conn.execute(
        "DELETE FROM activity
         WHERE id IN (SELECT id FROM activity ORDER BY id LIMIT ?1)
             AND (id <= ?2 OR coalesce(last_at, at) < ?3)",
        params![
            PRUNE_STEP as i64,
            newest.unwrap_or(0) - i64::from(limits.max_entries),
            now - i64::from(limits.keep_days) * 24 * 60 * 60
        ],
    )?)
}

#[cfg(test)]
mod tests;
