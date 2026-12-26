//! What the server itself can tell: settings, database, files, processes.
//!
//! Everything is read as it is. A part that cannot be read keeps the
//! reason ([`Fact`]), so its check can say so and the others still work.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::acme::cert::CertificateInfo;
use crate::backup_state;
use crate::config::{Config, Global, StoragePaths};
use crate::discovery::DnsRecord;
use crate::dmarc_reports::DomainSummary;
use crate::feedback::Unrecorded;
use crate::heartbeat;
use crate::transport::RouteAction;

use super::SHOWN;
use super::access::{Entry, Found, MAX_HANDED_OVER, Patience, ServiceUser};
use super::chain::Chain;
use super::deadline::{Deadline, TOO_LONG, is_only_time, is_too_long, reason};
use super::dismissed::Extent;
use super::outbound::Observed;

/// Something looked up, or why it could not be.
pub type Fact<T> = std::result::Result<T, String>;

/// The stretch of DMARC reports a recommendation is based on.
pub(super) const DMARC_DAYS: i64 = 14;
pub(super) const FEEDBACK_DAYS: i64 = 30;
/// An app password nobody used for this long is probably forgotten.
pub(super) const UNUSED_DAYS: i64 = 180;
/// How far back a connection from outside shows that port 25 is reachable.
pub(super) const INBOUND_DAYS: i64 = 7;
/// How far back a message that another server took shows that mail leaves.
pub(super) const DELIVERED_DAYS: i64 = 30;
/// Failed messages from before this are history.
pub(super) const FAILED_DAYS: i64 = 7;
/// Share of its quota at which a mailbox counts as nearly full.
pub const QUOTA_WARNING_PERCENT: u64 = 90;
const DAY: i64 = 86_400;

/// How long all of it may take: whoever asked is waiting, and so is everybody
/// who asks the console meanwhile. What follows are the shares of the parts
/// that grow with the server, in the order they are looked at. The first is
/// for all of the main database, and the settings may take longer: without
/// them nothing can be checked.
const ALL_TIME: Duration = Duration::from_secs(9);
const DATABASE_TIME: Duration = Duration::from_secs(2);
const FILES_TIME: Duration = Duration::from_secs(3);
const COMMANDS_TIME: Duration = Duration::from_secs(1);
const LINKS_TIME: Duration = Duration::from_millis(500);
const QUEUE_TIME: Duration = Duration::from_secs(1);
const HISTORY_TIME: Duration = Duration::from_millis(1500);
const QUOTAS_TIME: Duration = Duration::from_millis(1500);
/// One account may be locked, as while a backup of it is put in its place.
const ACCOUNT_TIME: Duration = Duration::from_millis(250);
/// How long to look again at accounts something was wrong with, and at how
/// many. The others are to have their turn as well.
const AGAIN_TIME: Duration = Duration::from_millis(500);
pub(super) const MAX_AGAIN: usize = 100;
/// Bounds on what is looked at, so a check stays quick on a large server.
const MAX_QUEUE_FILES: usize = 20_000;
const MAX_CONTROL_BYTES: u64 = 256 * 1024;
/// This one is for the memory it takes; the time is limited as well.
const MAX_ENTRIES: usize = 100_000;
/// Where the packaged backup timer puts its archives.
pub const PACKAGED_BACKUPS: &str = "/var/backups/rmail";
/// Where systemd notes that the timer is enabled.
const NIGHTLY_TIMER: &str = "/etc/systemd/system/timers.target.wants/rmail_backup.timer";

pub(super) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[derive(Clone)]
pub struct Domain {
    pub name: String,
    pub records: Vec<DnsRecord>,
    pub dkim_keys: usize,
}

#[derive(Debug, Clone)]
pub struct Service {
    pub name: &'static str,
    pub state: heartbeat::State,
    pub last_seen: Option<i64>,
    /// The settings ask for it.
    pub required: bool,
    /// It has run on this server.
    pub started: bool,
    /// Changed settings it has yet to read.
    pub pending: Vec<String>,
    /// Its program was replaced after it started.
    pub outdated: bool,
    /// Of the data directories, those it may only read. `None` when there is
    /// no telling.
    pub read_only: Option<Vec<PathBuf>>,
}

#[derive(Debug, Clone, Default)]
pub enum CertificateFile {
    Installed(CertificateInfo),
    Unreadable(String),
    #[default]
    None,
}

#[derive(Debug, Clone, Default)]
pub struct Certificate {
    pub file: CertificateFile,
    /// The first certificate itself, to compare with the one in use.
    pub der: Vec<u8>,
    /// Why the services cannot use the certificate and its key.
    pub key_error: Option<String>,
    pub key_path: PathBuf,
    /// Anyone on the machine can read the key.
    pub key_exposed: bool,
    /// The owners and permissions of the key and the way to it.
    pub key_files: Found,
    /// Both files can be read, but there is no key to this certificate.
    pub key_defect: Option<String>,
    /// Whether others can follow it back to an authority they know.
    pub chain: Chain,
}

#[derive(Debug, Clone, Default)]
pub struct Renewal {
    pub last_success: Option<i64>,
    pub failures: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Accounts {
    /// Mailboxes and aliases, in lowercase.
    pub addresses: BTreeSet<String>,
    /// `(domain, target)`.
    pub catchalls: Vec<(String, String)>,
    /// Accounts whose password is stored in a way that is easy to guess at.
    pub weak: Vec<String>,
    /// Accounts whose stored password no program can check.
    pub unusable: Vec<String>,
    /// `(account, name)` of app passwords that are not used.
    pub unused_app_passwords: Vec<(String, String)>,
    pub quotas: Vec<Quota>,
    /// `(account, percent)` of those nearly out of space.
    pub near_quota: Vec<(String, u64)>,
    /// Accounts whose own database cannot be read, and why.
    pub unreadable: Vec<(String, String)>,
    /// How many with a quota there was no time for, now or before.
    pub not_measured: usize,
    /// When those of `near_quota` and `unreadable` were looked at that there
    /// was no time for now.
    pub earlier: BTreeMap<String, i64>,
}

/// An account that may only hold so much.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Quota {
    pub address: String,
    pub bytes: i64,
    /// When the account was made: its address may be somebody else's by now.
    pub created: Option<i64>,
}

/// Why not all of something was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// Time was up.
    Time,
    /// There is more than this many, and the check never looks at more.
    Many(usize),
    /// This many were found that are not as they should be.
    Enough(usize),
}

#[derive(Debug, Clone, Default)]
pub struct Refusal {
    /// A domain, or `*`.
    pub domain: String,
    pub host: String,
    pub since: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Backups {
    pub local: Option<backup_state::Outcome>,
    pub offsite: Option<backup_state::Outcome>,
    /// The packaged timer that makes one every night is on.
    pub nightly: bool,
}

#[derive(Debug, Clone)]
pub struct Disk {
    /// What is on it.
    pub holds: Vec<&'static str>,
    pub path: PathBuf,
    pub free: u64,
    pub total: u64,
    /// Percent of the file entries still free, where there is a limit.
    pub free_inodes: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Queue {
    pub waiting: usize,
    /// When the message that waits longest was queued.
    pub oldest: Option<i64>,
    /// Those tried at least once.
    pub retrying: usize,
    /// What the server it is for said about the one that waits longest.
    pub last_error: Option<String>,
    /// Given up on in the last [`FAILED_DAYS`] days.
    pub failed: usize,
    /// Why there may be more, or each was not looked at.
    pub partly: Option<Cut>,
}

#[derive(Debug, Clone, Default)]
pub struct Files {
    /// What other users of the machine can read.
    pub exposed: Vec<PathBuf>,
    /// What belongs to another user than the services run as, or, where it is
    /// not certain who that is, than the database.
    pub foreign: Vec<PathBuf>,
    /// The mail folder and that of the database, where the services cannot
    /// make files in it.
    pub closed: Vec<PathBuf>,
    /// For those of `exposed` and `foreign` that are reached through a link in
    /// the mail folder: that link, and where it leads. Following one can take
    /// long, so that is only known of the first few, which are named.
    pub links: BTreeMap<PathBuf, (PathBuf, Option<PathBuf>)>,
    /// The owners and permissions of all of them, and of the way to them.
    pub found: Found,
    /// Why some of the folders were not looked into.
    pub partly: Option<Cut>,
}

/// How far the tables of the database were looked through.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Looked {
    /// How many to their end.
    pub through: usize,
    /// Large ones, of which only the beginning was.
    pub begun: Vec<String>,
    /// Those whose turn never came.
    pub left: usize,
}

/// What a program that looks again and again keeps in between.
#[derive(Default)]
pub struct Memory {
    sizes: Mutex<Sizes>,
}

/// How much is in the mailboxes that have a quota. There may be too many to
/// open the databases of all at once.
#[derive(Default)]
pub(super) struct Sizes {
    /// The account to go on with. Without one it is any, so that it is not
    /// always the same ones that there is no time for.
    pub(super) next: Option<String>,
    /// What was found when each was last opened.
    known: BTreeMap<String, Size>,
}

/// What was found of one account, and when.
struct Size {
    /// See [`Quota::created`].
    created: Option<i64>,
    at: i64,
    used: Fact<Option<i64>>,
}

impl Size {
    /// How much of `quota` that is.
    fn percent(&self, quota: i64) -> Result<u64, &String> {
        let used = self.used.as_ref()?.unwrap_or(0).max(0);
        let percent = i128::from(used) * 100 / i128::from(quota.max(1));
        Ok(u64::try_from(percent).unwrap_or(u64::MAX))
    }
}

/// When something last happened, as far as was looked back for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Last {
    pub at: Option<i64>,
    /// Where time was up before it was found: what came before this was not
    /// looked at.
    pub from: Option<i64>,
    /// When the record begins, where that is later than would be looked at.
    pub begins: Option<i64>,
}

/// When mail is known to have passed. A busy server may push that so far back
/// in the record that there is no time to get there, and what is old is removed
/// from it. That it did happen stays true, for as long as the server has the
/// same name: with another, others may well turn its mail away.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passed {
    host: String,
    received: Option<i64>,
    delivered: Option<i64>,
}

/// How much later mail has to have passed to be written down again.
const PASSED_AGAIN: i64 = 3600;

impl Passed {
    const NAME: &str = "mail";

    /// Without what a clock that was wrong made of it.
    pub(super) fn load(mail_root: &Path, global: &Global, now: i64) -> Self {
        let host = super::probe::server_name(global);
        let kept = super::kept::load(mail_root, Self::NAME)
            .filter(|kept: &Self| kept.host == host)
            .unwrap_or_default();
        let past = |at: Option<i64>| at.filter(|at| (1..=now).contains(at));
        Self {
            host,
            received: past(kept.received),
            delivered: past(kept.delivered),
        }
    }
}

/// What was found, or else what is known from before. Damage is not hidden by
/// that, only that there was too little time.
pub(super) fn or_earlier(found: Fact<Last>, earlier: Option<i64>) -> Fact<Last> {
    match found {
        Ok(last) => Ok(Last {
            at: last.at.max(earlier),
            ..last
        }),
        Err(error) if earlier.is_some() && is_only_time(&error) => Ok(Last {
            at: earlier,
            ..Last::default()
        }),
        Err(error) => Err(error),
    }
}

/// Everything the rules need that is not asked over the network.
#[derive(Clone)]
pub struct Local {
    /// Unix seconds.
    pub now: i64,
    pub config: Config,
    /// Whether the settings are really in the database, as opposed to all
    /// being at their defaults because they could not be found.
    pub settings: Fact<()>,
    /// What each dismissed advice was about when it was dismissed.
    pub dismissed: Fact<BTreeMap<String, Extent>>,
    /// How far the database was looked through, or what is damaged.
    pub database: Fact<Looked>,
    /// Who the services run as, or why that is not certain.
    pub user: Fact<ServiceUser>,
    /// The machine speaks IPv6.
    pub ipv6: bool,
    /// Where other programs than rMail take connections on this machine.
    pub others_listening: Vec<SocketAddr>,
    /// Where rMail still does, though its settings no longer say so.
    pub still_listening: Vec<SocketAddr>,
    /// The most messages that mail apps handed in on one of the last days.
    pub busiest_day: u64,
    /// Since when that and `inbound` are known, where the last week was too
    /// much to look through.
    pub history_from: Option<i64>,
    /// When the record of that begins, where it does not go back a week.
    pub history_begins: Option<i64>,
    pub domains: Fact<Vec<Domain>>,
    pub services: Fact<Vec<Service>>,
    pub certificate: Certificate,
    pub renewal: Fact<Renewal>,
    pub accounts: Fact<Accounts>,
    pub admin_two_factor: Fact<bool>,
    /// The relay all outgoing mail goes through.
    pub smarthost: Fact<Option<String>>,
    pub refusals: Fact<Vec<Refusal>>,
    pub dmarc_reports: Fact<Vec<DomainSummary>>,
    pub unrecorded_feedback: Fact<Vec<Unrecorded>>,
    pub backups: Fact<Backups>,
    /// Where alerts did not arrive, and why.
    pub undelivered_alerts: Fact<Vec<(String, String)>>,
    pub disks: Vec<Fact<Disk>>,
    pub files: Fact<Files>,
    pub queue: Fact<Queue>,
    /// When a server on the internet last connected to port 25.
    pub inbound: Fact<Option<i64>>,
    /// When a message from one was last taken there.
    pub received: Fact<Last>,
    /// When another server last took a message from this one.
    pub delivered: Fact<Last>,
    /// What was noted about the setup guide.
    pub guide: Fact<super::guide::Noted>,
    pub outbound: Option<Observed>,
    /// What outgoing mail is encrypted with.
    pub sending: Option<super::sending::Library>,
}

/// Open a database that exists, so that nothing can be written through it.
/// Not read-only, which could not look past the log of a service that was
/// killed.
fn open_existing(path: &Path, deadline: &Deadline) -> Result<Connection> {
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    deadline.watch(&mut conn)?;
    conn.pragma_update(None, "query_only", true)?;
    Ok(conn)
}

/// A table that is not there holds nothing: it is made when it is first
/// written to, or the database is from an earlier version.
fn known<T: Default>(result: Result<T>) -> Fact<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) if format!("{error:#}").contains("no such table") => Ok(T::default()),
        Err(error) => Err(reason(&error)),
    }
}

/// A table that every service makes sure of when it starts. Without it the
/// database is damaged, or no service of this version has started yet.
fn required<T>(result: Result<T>) -> Fact<T> {
    result.map_err(|error| reason(&error))
}

impl Local {
    /// Read the state of the server that `config_path` describes. Fails when
    /// it has no database or its settings do not make sense; then no service
    /// runs either.
    pub fn gather(config_path: &str) -> Result<Self> {
        Self::gather_until(config_path, &Arc::default(), &Memory::default())
    }

    /// The same, for a program that may have to end before this is done: as
    /// soon as `stopped` is set, no more is read and this fails. Where there
    /// was no time to look, it goes by what `memory` has from before.
    pub fn gather_until(
        config_path: &str,
        stopped: &Arc<AtomicBool>,
        memory: &Memory,
    ) -> Result<Self> {
        let deadline = Deadline::after(ALL_TIME, stopped.clone());
        let found = Self::gather_by(config_path, &deadline, memory);
        // Whatever is missing now is not the server's fault.
        anyhow::ensure!(!deadline.is_stopped(), "the check was stopped");
        found
    }

    pub(super) fn gather_by(
        config_path: &str,
        deadline: &Deadline,
        memory: &Memory,
    ) -> Result<Self> {
        let paths = StoragePaths::read(config_path)?;
        let db = Path::new(&paths.db_path);
        let mail_root = Path::new(&paths.mail_root);
        let mut conn = open_existing(db, deadline).map_err(|error| {
            if is_too_long(&error) {
                anyhow::Error::msg(reason(&error)).context("opening the database")
            } else {
                error
            }
        })?;
        let settings = known(crate::settings::load_all(&conn))
            .map_err(anyhow::Error::msg)
            .context("reading the settings")?;
        let of_database = deadline.part(DATABASE_TIME);
        of_database.watch(&mut conn)?;
        let config = config_from(&paths, &settings)?;
        let now = unix_now();

        let running = crate::settings::SERVICES
            .iter()
            .map(|name| (*name, heartbeat::status(mail_root, name)))
            .filter(|(_, status)| status.state == heartbeat::State::Running)
            .map(|(name, status)| (name, status.pid))
            .collect::<Vec<_>>();
        let user = super::access::service_user(&running, mail_root, db);
        let (still_listening, others_listening) =
            not_configured(&config, &running, user.as_ref().ok());
        // Waiting for somebody who has it locked counts as well, each time.
        macro_rules! ask {
            ($read:expr) => {{
                of_database.watch(&mut conn)?;
                $read
            }};
        }
        let settings = ask!(required(settings_are_there(&conn)));
        let dismissed = ask!(known(super::dismissed::list(&conn)));
        // Little to read, and all of the guide hangs on it.
        let guide = ask!(known(super::guide::noted(&conn)));
        let domains = ask!(required(domains(&conn, &config)));
        let starts = ask!(known(crate::settings::service_states(&conn)));
        let renewal = ask!(known(renewal(&conn)));
        let accounts = ask!(required(accounts(&conn, now)));
        let admin_two_factor = ask!(known(
            crate::two_factor::enabled_secret(&conn, crate::two_factor::ADMIN_KEY)
                .map(|secret| secret.is_some()),
        ));
        let smarthost = ask!(required(smarthost(&conn)));
        // Made when a relay first refuses.
        let refusals = ask!(known(refusals(&conn)));
        let backups = ask!(backups(&conn, &of_database));
        let undelivered_alerts = ask!(known(crate::alerts::undelivered(&conn)));
        let unrecorded_feedback = ask!(required(crate::feedback::unrecorded_in(
            &conn,
            now - FEEDBACK_DAYS * DAY,
        )));
        let dmarc_reports = ask!(required(crate::dmarc_reports::summary_in(
            &conn,
            now - DMARC_DAYS * DAY,
        )));
        let database = ask!(database(db, &mut conn, &of_database));
        drop(conn);

        let files = files(mail_root, db, user.as_ref().ok(), deadline);
        let files = files.map_err(|error| format!("{error:#}"));
        let services = starts.map(|starts| {
            let written = written_directories(mail_root, db, &deadline.part(LINKS_TIME));
            services(&starts, &config, &written, now)
        });
        let queue = queue(mail_root, now, &deadline.part(QUEUE_TIME));
        let passed = Passed::load(mail_root, &config.global, now);
        let deadline_of_history = deadline.part(HISTORY_TIME);
        let history = history(mail_root, &config, now, &passed, &deadline_of_history);
        let accounts = accounts.map(|mut accounts| {
            let mut sizes = memory.sizes.lock().unwrap_or_else(PoisonError::into_inner);
            accounts.measure(mail_root, &mut sizes, now, &deadline.part(QUOTAS_TIME));
            accounts
        });
        let read = history.as_ref().ok();
        Ok(Self {
            now,
            settings,
            database,
            dismissed,
            ipv6: speaks_ipv6(),
            others_listening,
            still_listening,
            busiest_day: read.map_or(0, |history| history.busiest_day),
            history_from: read.and_then(|history| history.from),
            history_begins: read.and_then(|history| history.begins),
            domains,
            services,
            renewal,
            accounts,
            admin_two_factor,
            smarthost,
            refusals,
            dmarc_reports,
            unrecorded_feedback,
            backups,
            undelivered_alerts,
            disks: disks(mail_root, db),
            files,
            queue: queue.map_err(|error| format!("{error:#}")),
            received: or_earlier(
                history.clone().map(|history| history.received),
                passed.received,
            ),
            delivered: or_earlier(
                history.clone().map(|history| history.delivered),
                passed.delivered,
            ),
            inbound: history.map(|history| history.inbound),
            guide,
            outbound: Observed::load(mail_root),
            sending: super::sending::Library::load(mail_root),
            certificate: certificate(&config, now),
            user,
            config,
        })
    }
}

impl Local {
    /// Write down that mail passed, for when that can no longer be read. For
    /// the console, which runs as the user this belongs to.
    pub fn keep(&self) -> Result<()> {
        let mail_root = Path::new(&self.config.global.mail_root);
        let kept = Passed::load(mail_root, &self.config.global, self.now);
        let at = |last: &Fact<Last>| last.as_ref().ok().and_then(|last| last.at);
        let found = Passed {
            host: kept.host.clone(),
            received: at(&self.received).max(kept.received),
            delivered: at(&self.delivered).max(kept.delivered),
        };
        let news = |new: Option<i64>, old: Option<i64>| {
            new.is_some_and(|new| old.is_none_or(|old| new.saturating_sub(old) >= PASSED_AGAIN))
        };
        if news(found.received, kept.received) || news(found.delivered, kept.delivered) {
            super::kept::save(mail_root, Passed::NAME, &found)?;
        }
        Ok(())
    }

    /// The configuration of this server with other `settings`.
    pub(super) fn config_with(
        &self,
        settings: &BTreeMap<String, serde_json::Value>,
    ) -> Result<Config> {
        let paths = StoragePaths {
            mail_root: self.config.global.mail_root.clone(),
            db_path: self.config.global.db_path.clone(),
        };
        config_from(&paths, settings)
    }
}

fn settings_are_there(conn: &Connection) -> Result<()> {
    conn.prepare("SELECT key, value FROM settings LIMIT 1")?;
    Ok(())
}

/// How long a table and all of them together may take to look through.
const TABLE_TIME: Duration = Duration::from_millis(50);
const TABLES_TIME: Duration = Duration::from_millis(400);
/// How long a database that was found to be in order is taken to be.
const DATABASE_FRESH: Duration = Duration::from_secs(600);

/// Look through the database for damage, and say which tables that was too
/// much for. The settings and accounts can be fine while mail is refused
/// because a list next to them cannot be read.
///
/// The beginning of every table is always read. The rest is too much on a
/// large server, and the console asks often, so that has a time limit and is
/// not repeated for a while. Writers are not kept waiting: nothing is locked
/// for longer than one table takes, and then only against being cleaned up.
fn database(path: &Path, conn: &mut Connection, deadline: &Deadline) -> Fact<Looked> {
    type Seen = (PathBuf, u64, u64, Instant, Looked);
    static LAST: Mutex<Option<Seen>> = Mutex::new(None);
    let tables = tables(conn).map_err(|error| reason(&error))?;
    let (device, inode) = std::fs::metadata(path).map_or((0, 0), |meta| (meta.dev(), meta.ino()));
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((of, on, number, at, looked)) = &*last
        && (of.as_path(), *on, *number) == (path, device, inode)
        && at.elapsed() < DATABASE_FRESH
    {
        return Ok(looked.clone());
    }
    let looked = look_through(conn, &tables, TABLE_TIME, &deadline.part(TABLES_TIME))
        .map_err(|error| reason(&error))?;
    // What had to be left out is worth another try: by then it may be in
    // memory.
    if looked.is_enough() {
        *last = Some((
            path.to_path_buf(),
            device,
            inode,
            Instant::now(),
            looked.clone(),
        ));
    }
    Ok(looked)
}

impl Looked {
    /// Whether it says anything about damage: every table had its turn, and
    /// not all of them were too large.
    pub(super) fn is_enough(&self) -> bool {
        self.left == 0 && (self.through > 0 || self.begun.is_empty())
    }
}

fn quoted_name(table: &str) -> String {
    format!("\"{}\"", table.replace('"', "\"\""))
}

/// The tables of a database, the beginning of each of which can be read.
pub(super) fn tables(conn: &Connection) -> Result<Vec<String>> {
    let tables = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND rootpage > 0")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    for table in &tables {
        conn.query_row(
            &format!("SELECT * FROM {} LIMIT 1", quoted_name(table)),
            [],
            |_| Ok(()),
        )
        .optional()
        .with_context(|| format!("the table {table}"))?;
    }
    Ok(tables)
}

/// Have SQLite check each of `tables`, for no longer than `each`, until `all`
/// is over. That is what `conn` is held to afterwards.
pub(super) fn look_through(
    conn: &mut Connection,
    tables: &[String],
    each: Duration,
    all: &Deadline,
) -> Result<Looked> {
    let mut looked = Looked::default();
    for table in tables {
        if all.is_over() {
            looked.left += 1;
            continue;
        }
        all.part(each).watch(conn)?;
        let found = conn
            .prepare(&format!("PRAGMA quick_check({})", quoted_name(table)))
            .and_then(|mut check| {
                check
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            });
        all.watch(conn)?;
        match found {
            Ok(lines) => {
                // A value that a rule of the table does not allow is not
                // damage: the rule may be newer than the value.
                let damage = lines.iter().find(|line| {
                    *line != "ok" && !line.contains(" value in ") && !line.starts_with("CHECK ")
                });
                if let Some(line) = damage {
                    anyhow::bail!("the table {table}: {line}");
                }
                looked.through += 1;
            }
            Err(error)
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) =>
            {
                if all.is_over() {
                    looked.left += 1;
                } else {
                    looked.begun.push(table.clone());
                }
            }
            Err(error) => return Err(error).with_context(|| format!("the table {table}")),
        }
    }
    Ok(looked)
}

fn config_from(
    paths: &StoragePaths,
    settings: &BTreeMap<String, serde_json::Value>,
) -> Result<Config> {
    let bootstrap = BTreeMap::from([
        (
            "global.mail_root".to_string(),
            serde_json::Value::from(paths.mail_root.clone()),
        ),
        (
            "global.db_path".to_string(),
            serde_json::Value::from(paths.db_path.clone()),
        ),
    ]);
    crate::settings::build_config(&bootstrap, settings).context("the stored settings are invalid")
}

fn domains(conn: &Connection, config: &Config) -> Result<Vec<Domain>> {
    Ok(crate::discovery::suggested_records(config, conn)?
        .into_iter()
        .map(|entry| Domain {
            name: entry.domain,
            records: entry.records,
            dkim_keys: entry.dkim.len(),
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Services

fn services(
    starts: &[crate::settings::ServiceState],
    config: &Config,
    written: &Written,
    now: i64,
) -> Vec<Service> {
    let mail_root = Path::new(&config.global.mail_root);
    let programs = std::env::current_exe()
        .ok()
        .and_then(|program| program.parent().map(Path::to_path_buf));
    crate::settings::SERVICES
        .iter()
        .copied()
        .map(|name| {
            let start = starts.iter().find(|start| start.service == name);
            let status = heartbeat::status(mail_root, name);
            let running = status.state == heartbeat::State::Running;
            Service {
                name,
                state: status.state,
                last_seen: status.last_seen,
                required: name == "web"
                    || config.global.expected_services.iter().any(|it| it == name)
                    || (name == "classifier" && config.classifier.enabled),
                started: start.is_some(),
                pending: start
                    .map(|start| start.pending_changes.clone())
                    .unwrap_or_default(),
                outdated: running
                    && programs
                        .as_deref()
                        .zip(start)
                        .is_some_and(|(programs, start)| {
                            replaced_since(
                                &programs.join(format!("rmail_{name}")),
                                start.started_at,
                                now,
                            )
                        }),
                read_only: status
                    .pid
                    .filter(|_| running)
                    .and_then(|pid| read_only(pid, &written.directories))
                    // One that was not looked at may be such a one.
                    .filter(|found| written.all || !found.is_empty()),
            }
        })
        .collect()
}

/// Whether `program` was put there after `started`. The change time is that
/// of the installation, while the modification time is the build's.
fn replaced_since(program: &Path, started: i64, now: i64) -> bool {
    std::fs::metadata(program).is_ok_and(|meta| meta.ctime() > started && meta.ctime() <= now)
}

/// Where the services write.
pub(super) struct Written {
    pub(super) directories: Vec<PathBuf>,
    /// There was time to look for all of them.
    pub(super) all: bool,
}

/// The mail root, the database's directory (SQLite makes files beside it) and
/// domains moved elsewhere and linked to.
pub(super) fn written_directories(mail_root: &Path, db: &Path, deadline: &Deadline) -> Written {
    let mut directories = [Some(mail_root), db.parent()]
        .into_iter()
        .flatten()
        .filter_map(|directory| directory.canonicalize().ok())
        .collect::<Vec<_>>();
    let mut all = true;
    for entry in std::fs::read_dir(mail_root).into_iter().flatten().flatten() {
        if deadline.is_over() {
            all = false;
            break;
        }
        if entry.file_type().is_ok_and(|kind| kind.is_symlink())
            && let Ok(directory) = entry.path().canonicalize()
            && directory.is_dir()
        {
            directories.push(directory);
        }
    }
    directories.sort();
    directories.dedup();
    Written { directories, all }
}

/// Those of `directories` that are read-only for the process `pid`. systemd
/// gives each service its own view of the file system, which the kernel
/// shows in `mountinfo`. `None` when it cannot be read or `pid` is not a
/// program of rMail (one on another machine, say, that shares the mail root).
fn read_only(pid: u32, directories: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    if !name.starts_with("rmail_") {
        return None;
    }
    let mounts = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).ok()?;
    Some(
        directories
            .iter()
            .filter(|directory| mounted_read_only(&mounts, directory))
            .cloned()
            .collect(),
    )
}

/// Whether the mount `path` is on, going by a `mountinfo` table, is
/// read-only.
pub(super) fn mounted_read_only(mounts: &str, path: &Path) -> bool {
    mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let point = unescape_mount(fields.nth(4)?);
            let options = fields.next()?;
            path.starts_with(&point).then(|| {
                (
                    point.components().count(),
                    options.split(',').any(|option| option == "ro"),
                )
            })
        })
        // The deepest one, and of several at one place the last.
        .max_by_key(|(depth, _)| *depth)
        .is_some_and(|(_, read_only)| read_only)
}

/// `mountinfo` writes spaces and the like as three octal digits.
fn unescape_mount(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'\\')
            .then(|| bytes.get(at + 1..at + 4))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                at += 4;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    PathBuf::from(std::ffi::OsStr::from_bytes(&out))
}

// ---------------------------------------------------------------------------
// Network

/// Whether a socket for IPv6 can be made, which is all that a listener on
/// `[::]` needs.
fn speaks_ipv6() -> bool {
    socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).is_ok()
}

/// The addresses of this machine's network interfaces.
fn own_addresses() -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is written on success; every entry is valid until it is
    // freed, and its address has the type its family says.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return found;
        }
        let mut entry = list;
        while let Some(interface) = entry.as_ref() {
            entry = interface.ifa_next;
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            match i32::from(address.sa_family) {
                libc::AF_INET => {
                    let address = interface.ifa_addr.cast::<libc::sockaddr_in>();
                    let bits = u32::from_be((*address).sin_addr.s_addr);
                    found.push(IpAddr::V4(bits.into()));
                }
                libc::AF_INET6 => {
                    let address = interface.ifa_addr.cast::<libc::sockaddr_in6>();
                    found.push(IpAddr::V6((*address).sin6_addr.s6_addr.into()));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
    }
    found
}

/// A socket that takes connections.
pub(super) struct Listening {
    pub address: SocketAddr,
    /// The user of the program that made it.
    pub uid: u32,
    pub inode: u64,
}

/// Those in a table such as `/proc/net/tcp`.
pub(super) fn listening(table: &str) -> Vec<Listening> {
    const LISTEN: &str = "0A";
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (address, port) = fields.nth(1)?.split_once(':')?;
            if fields.nth(1)? != LISTEN {
                return None;
            }
            // Groups of 32 bits, each in the byte order of the machine.
            let words = address
                .as_bytes()
                .chunks(8)
                .map(|word| {
                    let word = std::str::from_utf8(word).ok().filter(|it| it.len() == 8)?;
                    Some(u32::from_str_radix(word, 16).ok()?.to_ne_bytes())
                })
                .collect::<Option<Vec<_>>>()?
                .concat();
            let ip = if let Ok(v4) = <[u8; 4]>::try_from(words.as_slice()) {
                IpAddr::from(v4)
            } else {
                IpAddr::from(<[u8; 16]>::try_from(words.as_slice()).ok()?)
            };
            Some(Listening {
                address: SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?),
                uid: fields.nth(3)?.parse().ok()?,
                inode: fields.nth(1)?.parse().ok()?,
            })
        })
        .collect()
}

/// The sockets of the process `pid`, where it can be looked into.
fn sockets(pid: u32) -> impl Iterator<Item = u64> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|file| {
            let target = std::fs::read_link(file.path()).ok()?;
            let inode = target.to_str()?.strip_prefix("socket:[")?;
            inode.strip_suffix(']')?.parse().ok()
        })
}

/// Where connections are taken that the settings say nothing of: by rMail,
/// whose services keep their ports until they are started again, and by
/// others.
fn not_configured(
    config: &Config,
    running: &[(&'static str, Option<u32>)],
    user: Option<&ServiceUser>,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let configured = super::probe::listeners(&config.global)
        .into_iter()
        .map(|listener| listener.address)
        .collect::<Vec<_>>();
    let own = running
        .iter()
        .filter_map(|(name, pid)| pid.filter(|pid| super::access::is_service(*pid, name)))
        .flat_map(sockets)
        .collect::<BTreeSet<_>>();
    let (still, others): (Vec<_>, Vec<_>) = ["/proc/net/tcp", "/proc/net/tcp6"]
        .into_iter()
        .filter_map(|table| std::fs::read_to_string(table).ok())
        .flat_map(|table| listening(&table))
        .filter(|socket| !configured.contains(&socket.address))
        // Nobody else has that user, unless it is root.
        .partition(|socket| {
            own.contains(&socket.inode)
                || user.is_some_and(|user| user.uid != 0 && user.uid == socket.uid)
        });
    let addresses = |sockets: Vec<Listening>| sockets.iter().map(|it| it.address).collect();
    (addresses(still), addresses(others))
}

// ---------------------------------------------------------------------------
// Certificate

fn certificate(config: &Config, now: i64) -> Certificate {
    let (path, key_path, _) = crate::acme::certificate_paths(config);
    let configured = config.global.tls_cert.is_some();
    let pem = match std::fs::read(&path) {
        Ok(pem) => pem,
        Err(error) => {
            let missing = error.kind() == std::io::ErrorKind::NotFound;
            return Certificate {
                file: if missing && !configured {
                    CertificateFile::None
                } else {
                    CertificateFile::Unreadable(format!("{}: {error}", path.display()))
                },
                ..Certificate::default()
            };
        }
    };
    // As the services send them: they put their own first and leave the key
    // that belongs to it, wherever the two are in the files.
    let chain = crate::tls::load_server_tls_material(
        &path.to_string_lossy(),
        &key_path.to_string_lossy(),
        None,
    )
    .map_or_else(
        |_| super::chain::certificates(&pem),
        |pair| pair.certificates,
    );
    let der = chain.first().map(|own| own.to_vec()).unwrap_or_default();
    let read = if der.is_empty() {
        crate::acme::cert::inspect_pem(&pem)
    } else {
        crate::acme::cert::inspect_der(&der)
    };
    let file = match read {
        Ok(info) => CertificateFile::Installed(info),
        Err(error) => CertificateFile::Unreadable(format!("{}: {error:#}", path.display())),
    };
    // Loaded as the services do it, which also tells whether the key belongs
    // to the certificate.
    let key_error = crate::tls::load_server_tls_context(
        &path.to_string_lossy(),
        &key_path.to_string_lossy(),
        &config.global.tls,
    )
    .err()
    .map(|error| format!("{error:#}"));
    let chain = match &file {
        // Those have nothing to follow, and are judged by themselves.
        CertificateFile::Installed(info) if !info.self_signed && info.not_after > now => {
            let host = config.global.server_hostname();
            let name = info.names.first().unwrap_or(&host);
            super::chain::judge(&chain, &super::chain::authorities(), name, now)
        }
        _ => Chain::Complete,
    };
    Certificate {
        chain,
        key_defect: crate::tls::key_defect(&path, &key_path),
        key_files: {
            let mut found = Found::among(&[]);
            found.add(&key_path);
            // One file may be both.
            found.add(&path);
            found.know_names(&[&key_path, &path]);
            found
        },
        file,
        der,
        key_error,
        key_exposed: others_can_read(&key_path),
        key_path,
    }
}

fn renewal(conn: &Connection) -> Result<Renewal> {
    let status = crate::acme::load_status_in(conn)?;
    Ok(Renewal {
        last_success: status.last_success_at,
        failures: status.consecutive_failures,
        error: status
            .last_run
            .filter(|run| !run.dry_run)
            .and_then(|run| run.error),
    })
}

// ---------------------------------------------------------------------------
// Accounts

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Hash {
    Good,
    Weak,
    Unusable,
}

/// What the oldest version of rMail spent on a password: 4 MiB, three times.
const LEAST_WORK: u64 = 4096 * 3;

/// Judge a stored password by its format alone.
pub(super) fn judge_hash(hash: &str) -> Hash {
    let Ok(parsed) = password_hash::PasswordHash::new(hash) else {
        return Hash::Unusable;
    };
    if !matches!(
        parsed.algorithm.as_str(),
        "argon2id" | "argon2i" | "argon2d"
    ) {
        return Hash::Unusable;
    }
    let number = |name| parsed.params.get_decimal(name).map_or(0, u64::from);
    if parsed.algorithm.as_str() != "argon2id" || number("m") * number("t") < LEAST_WORK {
        Hash::Weak
    } else {
        Hash::Good
    }
}

fn accounts(conn: &Connection, now: i64) -> Result<Accounts> {
    let mut found = Accounts::default();
    let mut statement = conn.prepare(
        "SELECT address, password_hash, quota_bytes, created_at FROM mailboxes ORDER BY address",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let address: String = row.get(0)?;
        if let Some(hash) = row.get::<_, Option<String>>(1)? {
            match judge_hash(&hash) {
                Hash::Good => {}
                Hash::Weak => found.weak.push(address.clone()),
                Hash::Unusable => found.unusable.push(address.clone()),
            }
        }
        let quota = row.get::<_, Option<i64>>(2)?.filter(|quota| *quota > 0);
        found.addresses.insert(address.to_lowercase());
        if let Some(bytes) = quota {
            found.quotas.push(Quota {
                address,
                bytes,
                // Anything but a number tells no time, and is no damage: SQLite
                // keeps what it is given.
                created: row.get_ref(3)?.as_i64().ok(),
            });
        }
    }
    let mut statement = conn.prepare("SELECT address FROM aliases")?;
    for address in statement.query_map([], |row| row.get::<_, String>(0))? {
        found.addresses.insert(address?.to_lowercase());
    }
    let mut statement = conn.prepare(
        "SELECT domain, target FROM catchalls WHERE COALESCE(target, '') <> '' ORDER BY domain",
    )?;
    for entry in statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
        found.catchalls.push(entry?);
    }
    found.unused_app_passwords =
        known(unused_app_passwords(conn, now)).map_err(|error| anyhow::anyhow!(error))?;
    Ok(found)
}

impl Accounts {
    /// Find out how full those with a quota are. Each has a database of its
    /// own, so the main one is not kept open for this. Where there is no time
    /// for one, what `sizes` has of it still counts.
    pub(super) fn measure(
        &mut self,
        mail_root: &Path,
        sizes: &mut Sizes,
        now: i64,
        deadline: &Deadline,
    ) {
        self.quotas.sort();
        let quotas = &self.quotas;
        let place = |address: &String| quotas.binary_search_by_key(&address, |it| &it.address);
        let known = &mut sizes.known;
        known.retain(|address, size| {
            place(address).is_ok_and(|place| quotas[place].created == size.created)
        });
        // What is shown as wrong may have been put right. There may be too
        // many of those as well, so the one that waits longest comes first.
        let mut wrong = quotas
            .iter()
            .filter_map(|quota| Some((known.get(&quota.address)?, quota)))
            .filter(|(size, quota)| {
                size.percent(quota.bytes)
                    .map_or(true, |percent| percent >= QUOTA_WARNING_PERCENT)
            })
            .map(|(size, quota)| (size.at, quota))
            .collect::<Vec<_>>();
        wrong.sort_by_key(|(at, _)| *at);
        let mut tried = BTreeSet::new();
        let mut look = |quota: &Quota| {
            if !tried.insert(quota.address.clone()) {
                return;
            }
            let deadline = deadline.part(ACCOUNT_TIME);
            let used = match used_bytes(mail_root, &quota.address, &deadline) {
                Err(error) if is_too_long(&error) => return,
                used => used.map_err(|error| format!("{error:#}")),
            };
            let size = Size {
                created: quota.created,
                at: now,
                used,
            };
            known.insert(quota.address.clone(), size);
        };
        let again = deadline.part(AGAIN_TIME);
        for (_, quota) in wrong.into_iter().take(MAX_AGAIN) {
            if again.is_over() {
                break;
            }
            look(quota);
        }
        let first = match &sizes.next {
            Some(next) => place(next).unwrap_or_else(|after| after),
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.subsec_micros() as usize),
        };
        let first = first % quotas.len().max(1);
        for quota in quotas[first..].iter().chain(&quotas[..first]) {
            sizes.next = Some(quota.address.clone());
            if deadline.is_over() {
                break;
            }
            look(quota);
        }
        for Quota { address, bytes, .. } in quotas {
            let Some(size) = sizes.known.get(address) else {
                self.not_measured += 1;
                continue;
            };
            match size.percent(*bytes) {
                Err(error) => self.unreadable.push((address.clone(), error.clone())),
                Ok(percent) if percent >= QUOTA_WARNING_PERCENT => {
                    self.near_quota.push((address.clone(), percent));
                }
                Ok(_) => continue,
            }
            if size.at < now {
                self.earlier.insert(address.clone(), size.at);
            }
        }
        self.near_quota
            .sort_by_key(|(_, percent)| std::cmp::Reverse(*percent));
    }
}

fn unused_app_passwords(conn: &Connection, now: i64) -> Result<Vec<(String, String)>> {
    let mut statement = conn.prepare(
        "SELECT account, name FROM app_passwords
         WHERE MAX(created_at, COALESCE(last_used_at, 0)) < ?1 ORDER BY account, name",
    )?;
    let rows = statement.query_map([now - UNUSED_DAYS * DAY], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// How much is in an account, by the count its own database keeps. `None` for
/// one that has none yet.
fn used_bytes(mail_root: &Path, address: &str, deadline: &Deadline) -> Result<Option<i64>> {
    use rusqlite::OptionalExtension;
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Ok(None);
    };
    let path = crate::imap_state::state_db_path(mail_root, domain, local);
    if !path.exists() {
        return Ok(None);
    }
    let used = open_existing(&path, deadline)?
        .query_row(
            "SELECT used_bytes FROM account_settings WHERE singleton = 1",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional();
    let used = match used {
        // One from an earlier version, which is brought up to date when the
        // account is next used.
        Err(error)
            if ["no such table", "no such column"]
                .iter()
                .any(|missing| error.to_string().contains(missing)) =>
        {
            None
        }
        used => used?,
    };
    Ok(used.flatten())
}

// ---------------------------------------------------------------------------
// Routing

/// Read by itself, as the table of refusals next to it may not be there.
fn smarthost(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT host FROM transport_routes WHERE domain = '*' AND kind = 'relay'",
            [],
            |row| row.get(0),
        )
        .optional()?)
}

fn refusals(conn: &Connection) -> Result<Vec<Refusal>> {
    Ok(crate::transport::list_routes_in(conn)?
        .into_iter()
        .filter_map(|route| match (route.action, route.auth_failure) {
            (RouteAction::Relay { host, .. }, Some(failure)) => Some(Refusal {
                domain: route.domain,
                host,
                since: failure.since,
            }),
            _ => None,
        })
        .collect())
}

fn ports(listeners: &[String]) -> Vec<u16> {
    listeners
        .iter()
        .filter_map(|address| Some(address.parse::<SocketAddr>().ok()?.port()))
        .collect()
}

/// What the record of connections tells of the last [`INBOUND_DAYS`] days, and
/// for `delivered` of the last [`DELIVERED_DAYS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct History {
    /// When a public address last connected to the SMTP service. Mail that
    /// comes in is the only proof this server has that it can.
    pub(super) inbound: Option<i64>,
    /// The most messages that mail apps handed in within a day, so that a
    /// limit can be suggested that nobody runs into. 0 when it is not known,
    /// or there is a limit.
    pub(super) busiest_day: u64,
    /// Where time was up before all of it was read: what came before this was
    /// not.
    pub(super) from: Option<i64>,
    /// When the record itself begins, if it does not go back that far: it may
    /// be new, or only so many entries are kept.
    pub(super) begins: Option<i64>,
    /// When a message from a public address was last taken: a connection only
    /// shows that the port is open.
    pub(super) received: Last,
    /// When another server last took a message.
    pub(super) delivered: Last,
}

/// How much of the record is read at once. In between, the database can be
/// cleaned up: it cannot go on without that, and its log would grow. Every few
/// of them are a wait for the disk.
const PIECE: i64 = 100;

/// Read the record from its end, as far as `deadline` allows. It can have
/// millions of entries, and there is an index only for when they were made.
pub(super) fn history(
    mail_root: &Path,
    config: &Config,
    now: i64,
    passed: &Passed,
    deadline: &Deadline,
) -> Fact<History> {
    let global = &config.global;
    let incoming = ports(&global.smtp_listeners());
    let mut submission = ports(&global.submission_listeners());
    submission.extend(ports(&global.smtps_listeners()));
    let limits = &config.security;
    let counting = !submission.is_empty()
        && limits.submission_max_messages_per_user_per_day == 0
        && limits.submission_max_messages_per_domain_per_hour == 0;
    let path = crate::tracking::tracking_db_path(mail_root);
    let mut found = History::default();
    if !path.exists() {
        found.begins = Some(now);
        found.received.begins = found.begins;
        found.delivered.begins = found.begins;
        return Ok(found);
    }
    // A server that connects to its own public address, as this check does,
    // has not been on the internet to get there.
    let mut own = own_addresses();
    own.extend(
        Observed::load(mail_root)
            .into_iter()
            .flat_map(|seen| seen.addresses),
    );
    let first = (now - INBOUND_DAYS * DAY) * 1000;
    let earliest = (now - DELIVERED_DAYS * DAY) * 1000;
    // Before what is known already there is nothing to look for.
    let after = |start: i64, known: Option<i64>| start.max(known.unwrap_or(0).saturating_mul(1000));
    let received_after = after(first, passed.received);
    let delivered_after = after(earliest, passed.delivered);
    // What is dated later is from when the clock was wrong, and tells nothing
    // of when it was. There may be many of those.
    let end = (now + 1) * 1000;
    // The limit counts any 24 hours, so two halves of neighbouring days may
    // fall into one: days are taken together in pairs.
    let mut days = [0_u64; INBOUND_DAYS as usize + 2];
    let mut last = (end, i64::MIN);
    // Which of the questions are answered: those about connections and limits,
    // about mail that came, and about mail that went.
    let answered = |found: &History, last: i64| {
        (
            last < first || (found.inbound.is_some() && !counting),
            last <= received_after || found.received.at.is_some(),
            last <= delivered_after || found.delivered.at.is_some(),
        )
    };
    // Whether that was all that is wanted.
    let mut read = || -> Result<bool> {
        let conn = open_existing(&path, deadline)?;
        let oldest = conn.query_row("SELECT MIN(timestamp_ms) FROM events", [], |row| {
            row.get::<_, Option<i64>>(0)
        })?;
        let begins = |start: i64| match oldest {
            Some(at) => (at > start).then_some((at / 1000).min(now)),
            None => Some(now),
        };
        found.begins = begins(first);
        found.received.begins = found.begins;
        found.delivered.begins = begins(earliest);
        let mut statement = conn.prepare(
            "SELECT timestamp_ms, id, service IS 'smtpd' AND direction IS 'inbound',
                    service IS 'smtpd' AND kind IS 'message' AND phase IS 'accepted',
                    peer_addr, local_addr,
                    service IS 'outbound' AND kind IS 'delivery' AND phase IS 'delivered'
             FROM events WHERE timestamp_ms >= ?1 AND (timestamp_ms, id) < (?2, ?3)
             ORDER BY timestamp_ms DESC, id DESC LIMIT ?4",
        )?;
        loop {
            if answered(&found, last.0) == (true, true, true) {
                return Ok(true);
            }
            if deadline.is_over() {
                return Ok(false);
            }
            let mut rows = statement.query(rusqlite::params![earliest, last.0, last.1, PIECE])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                count += 1;
                last = (row.get(0)?, row.get(1)?);
                let at = last.0 / 1000;
                if found.delivered.at.is_none() && row.get(6)? {
                    found.delivered.at = Some(at);
                }
                if last.0 < first {
                    continue;
                }
                let address = |column| -> rusqlite::Result<Option<SocketAddr>> {
                    let text = row.get::<_, Option<String>>(column)?;
                    Ok(text.and_then(|text| text.parse().ok()))
                };
                let (inbound, accepted) = (row.get::<_, bool>(2)?, row.get::<_, bool>(3)?);
                if ((inbound && found.inbound.is_none())
                    || (accepted && found.received.at.is_none()))
                    && let (Some(peer), Some(local)) = (address(4)?, address(5)?)
                    && let ip = peer.ip().to_canonical()
                    && incoming.contains(&local.port())
                    && crate::deliverability::is_public(ip)
                    && ip != local.ip().to_canonical()
                    && !own.contains(&ip)
                {
                    if inbound {
                        found.inbound = found.inbound.or(Some(at));
                    }
                    if accepted {
                        found.received.at = Some(at);
                    }
                }
                if accepted
                    && counting
                    && let Some(local) = address(5)?
                    && submission.contains(&local.port())
                    && let Ok(day) = usize::try_from((now - at).max(0) / DAY)
                    && let Some(count) = days.get_mut(day)
                {
                    *count += 1;
                }
            }
            if count < PIECE {
                return Ok(true);
            }
        }
    };
    let all = read();
    let begun = last.0 != end;
    let cut = match all {
        Ok(true) => false,
        // Of what was read, it is true.
        Ok(false) if begun => true,
        Err(error) if begun && is_too_long(&error) => true,
        Ok(false) => return Err(TOO_LONG.to_string()),
        Err(error) => return known(Err(error)),
    };
    if cut {
        // Only for what was still looked for.
        let from = |done: bool| (!done).then_some(last.0 / 1000);
        let (week, received, delivered) = answered(&found, last.0);
        found.from = from(week);
        found.received.from = from(received);
        found.delivered.from = from(delivered);
    }
    let pairs = days.windows(2).map(|pair| pair[0] + pair[1]);
    found.busiest_day = pairs.max().unwrap_or(0);
    Ok(found)
}

// ---------------------------------------------------------------------------
// Data

fn backups(conn: &Connection, deadline: &Deadline) -> Fact<Backups> {
    let load = |kind| known(backup_state::load(conn, kind));
    let mut found = Backups {
        local: load(backup_state::Kind::Local)?,
        offsite: load(backup_state::Kind::Offsite)?,
        nightly: Path::new(NIGHTLY_TIMER).symlink_metadata().is_ok(),
    };
    // Backups from before outcomes were noted.
    if found.local.is_none() {
        found.local =
            newest_backup(Path::new(PACKAGED_BACKUPS), deadline)?.map(|at| backup_state::Outcome {
                place: PACKAGED_BACKUPS.to_string(),
                last_success: Some(at),
                ..Default::default()
            });
    }
    Ok(found)
}

/// The same for the console's page about them.
pub fn known_backups(db: &Path) -> Result<Backups> {
    let conn = crate::sqlite_pool::connection(db)?;
    backups(&conn, &Deadline::after(DATABASE_TIME, Arc::default())).map_err(anyhow::Error::msg)
}

/// How many bytes the services may still write on the disk of `path`.
pub fn free_space(path: &Path) -> Result<u64> {
    disk(path, "")
        .map(|disk| disk.free)
        .map_err(anyhow::Error::msg)
}

pub(super) fn newest_backup(dir: &Path, deadline: &Deadline) -> Fact<Option<i64>> {
    let mut newest = None;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        // The newest may be among those not seen yet.
        if deadline.is_over() {
            return Err(TOO_LONG.to_string());
        }
        let name = entry.file_name();
        if name.to_str().is_some_and(crate::offsite::is_backup_name)
            && let Ok(meta) = entry.metadata()
        {
            newest = newest.max(Some(meta.mtime()));
        }
    }
    Ok(newest)
}

pub(super) fn disks(mail_root: &Path, db: &Path) -> Vec<Fact<Disk>> {
    let mut found: Vec<(Option<u64>, Fact<Disk>)> = Vec::new();
    for (holds, path) in [("mail", Some(mail_root)), ("the database", db.parent())] {
        let Some(path) = path else { continue };
        // A database named without a directory is in the current one.
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        let device = std::fs::metadata(path).ok().map(|meta| meta.dev());
        if device.is_some()
            && let Some((_, Ok(disk))) = found.iter_mut().find(|(have, _)| *have == device)
        {
            disk.holds.push(holds);
            continue;
        }
        found.push((device, disk(path, holds)));
    }
    found.into_iter().map(|(_, disk)| disk).collect()
}

fn disk(path: &Path, holds: &'static str) -> Fact<Disk> {
    let fail = |error: std::io::Error| format!("{}: {error}", path.display());
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{} is not a path", path.display()))?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `name` ends in NUL and `stat` is a writable statvfs.
    if unsafe { libc::statvfs(name.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(fail(std::io::Error::last_os_error()));
    }
    // SAFETY: zeroed above, and filled in by the call.
    let stat = unsafe { stat.assume_init() };
    Ok(Disk {
        holds: vec![holds],
        path: path.to_path_buf(),
        free: stat.f_bavail.saturating_mul(stat.f_frsize),
        total: stat.f_blocks.saturating_mul(stat.f_frsize),
        // Some file systems make them as needed and say 0.
        free_inodes: (stat.f_files > 0).then(|| stat.f_favail.saturating_mul(100) / stat.f_files),
    })
}

/// Whether any user of the machine can read `path`: it lets them, and so does
/// every directory on the way.
pub(super) fn others_can_read(path: &Path) -> bool {
    let Ok(path) = path.canonicalize() else {
        return false;
    };
    let mode = |path: &Path| std::fs::metadata(path).map_or(0, |meta| meta.mode());
    let wanted = if path.is_dir() { 0o005 } else { 0o004 };
    mode(&path) & wanted == wanted
        && path
            .ancestors()
            .skip(1)
            .all(|directory| mode(directory) & 0o001 != 0)
}

/// What a file system or a tool for snapshots keeps for itself, and root
/// owns: none of rMail's own names look like this.
pub(super) fn is_foreign_by_nature(name: &std::ffi::OsStr) -> bool {
    name == "lost+found" || name.as_bytes().starts_with(b".")
}

/// Directories of the mail root that are not mail domains.
fn is_domain_directory(name: &str) -> bool {
    name.contains('.') && !name.starts_with('.') && !name.starts_with('_')
}

/// When this many paths are somebody else's, no more are looked for in the
/// mailboxes. Far fewer are too many for a command.
const MAX_FOREIGN: usize = 2_000;
/// How many messages of each folder of the inbox are looked at.
const FEW_MESSAGES: usize = 3;
/// What every folder of a mailbox has.
const PARTS: [&str; 3] = ["new", "cur", "tmp"];

/// The link in the mail folder that something is reached through.
type Through = Option<PathBuf>;

/// Look with `visit` at what is in each of `mailboxes`, which may be somebody
/// else's when the folder itself is the services', as after giving them only
/// that. It takes what a path was reached through, and says so for what is in
/// there, or `None` if that is not to be looked at. Whether there was time for
/// all.
pub(super) fn look_into(
    mailboxes: Vec<(PathBuf, Through)>,
    deadline: &Deadline,
    mut visit: impl FnMut(&Path, &Through) -> Option<Through>,
) -> bool {
    let state =
        ["", "-wal", "-shm"].map(|end| format!("{}{end}", crate::imap_state::STATE_DB_FILENAME));
    let entries = |path: &Path| std::fs::read_dir(path).into_iter().flatten().flatten();
    // What no mail can be delivered or read without comes first, for all.
    let mut inboxes = Vec::new();
    for (mailbox, through) in &mailboxes {
        if deadline.is_over() {
            return false;
        }
        let maildir = mailbox.join("Maildir");
        let Some(through) = visit(&maildir, through) else {
            continue;
        };
        let mut parts = Vec::new();
        for part in PARTS {
            let part = maildir.join(part);
            if let Some(through) = visit(&part, &through) {
                parts.push((part, through));
            }
        }
        for name in &state {
            visit(&maildir.join(name), &through);
        }
        inboxes.push((maildir, through, parts));
    }
    for (maildir, through, parts) in inboxes {
        for (part, through) in parts {
            for message in entries(&part).take(FEW_MESSAGES) {
                visit(&message.path(), &through);
            }
        }
        for entry in entries(&maildir) {
            if deadline.is_over() {
                return false;
            }
            let (name, path) = (entry.file_name(), entry.path());
            let known = |it: &str| name == it;
            if PARTS.into_iter().any(known) || state.iter().any(|it| known(it)) {
                continue;
            }
            // The other folders begin with a dot, as does what is not rMail's.
            let missing = |part| {
                let part = std::fs::symlink_metadata(path.join(part));
                part.is_err_and(|error| {
                    use std::io::ErrorKind::{NotADirectory, NotFound};
                    matches!(error.kind(), NotFound | NotADirectory)
                })
            };
            if is_foreign_by_nature(&name) && PARTS.into_iter().all(missing) {
                continue;
            }
            if let Some(through) = visit(&path, &through) {
                for part in PARTS {
                    visit(&path.join(part), &through);
                }
            }
        }
    }
    for (mailbox, through) in &mailboxes {
        for entry in entries(mailbox) {
            if deadline.is_over() {
                return false;
            }
            let name = entry.file_name();
            if name != "Maildir" && !is_foreign_by_nature(&name) {
                visit(&entry.path(), through);
            }
        }
    }
    true
}

/// Something in the mail folder to look at.
struct Place {
    path: PathBuf,
    through: Through,
    /// 1 for what is in the mail folder itself, 2 for what is in there.
    depth: u8,
    of_domain: bool,
}

/// Put `entry` of `above` with the `places` to look at, or with those to look
/// at in the end if it is a link.
fn take_in(
    entry: std::fs::DirEntry,
    above: &Place,
    places: &mut VecDeque<Place>,
    linked: &mut VecDeque<Place>,
) {
    if is_foreign_by_nature(&entry.file_name()) {
        return;
    }
    let path = entry.path();
    let is_link = entry.file_type().is_ok_and(|kind| kind.is_symlink());
    let list = if is_link && above.through.is_none() {
        linked
    } else {
        places
    };
    list.push_back(Place {
        through: is_link
            .then(|| path.clone())
            .or_else(|| above.through.clone()),
        path,
        depth: above.depth + 1,
        of_domain: above.of_domain,
    });
}

/// Why there is an end to it when either `most` were looked at or time is up.
pub(super) fn cut(time: &Deadline, most: usize) -> Cut {
    if time.is_over() {
        Cut::Time
    } else {
        Cut::Many(most)
    }
}

fn mailbox_of(mail_root: &Path, path: &Path) -> Option<PathBuf> {
    let mut parts = path.strip_prefix(mail_root).ok()?.components();
    Some(mail_root.join(parts.next()?).join(parts.next()?))
}

pub(super) fn files(
    mail_root: &Path,
    db: &Path,
    user: Option<&ServiceUser>,
    deadline: &Deadline,
) -> Result<Files> {
    let time = deadline.part(FILES_TIME);
    let read = |path: &Path| {
        std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))
    };
    let owner = match user {
        // Root's services can use what is anybody's.
        Some(user) => Some(user.uid).filter(|uid| *uid != 0),
        None => std::fs::metadata(db).ok().map(|meta| meta.uid()),
    };
    let folders = [Some(mail_root), db.parent()];
    let folders = folders.into_iter().flatten().collect::<Vec<_>>();
    let mut found = Files {
        found: Found::among(&folders),
        ..Files::default()
    };
    let strangers = std::cell::Cell::new(0);
    // Whether it can be gone into: what is behind a link to something that is
    // not the services' is not rMail's.
    let mut look = |path: &Path, private: bool, link: Option<&PathBuf>| {
        // The services go by what a link leads to, whoever made it.
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        let foreign = owner.is_some_and(|owner| meta.uid() != owner);
        let elsewhere = foreign && link.is_some();
        let exposed = private && !elsewhere && others_can_read(path);
        if let Some(link) = link.filter(|_| exposed || foreign) {
            let link = (link.clone(), None);
            found.links.insert(path.to_path_buf(), link);
        }
        if exposed {
            found.exposed.push(path.to_path_buf());
        }
        if foreign {
            found.foreign.push(path.to_path_buf());
            strangers.set(strangers.get() + 1);
        }
        meta.is_dir() && !elsewhere
    };
    let link = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_ok_and(|meta| meta.is_symlink())
            .then(|| path.to_path_buf())
    };
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        let path = PathBuf::from(name);
        look(&path, true, link(&path).as_ref());
    }
    let mut partly = None;
    // What is reached through a link comes last: anybody who can write in the
    // mail folder can make thousands, each of which takes long to follow.
    let mut places = VecDeque::new();
    let mut linked = VecDeque::new();
    let top = Place {
        path: mail_root.to_path_buf(),
        through: None,
        depth: 0,
        of_domain: false,
    };
    for (number, entry) in read(mail_root)?.flatten().enumerate() {
        if number >= MAX_ENTRIES || time.is_over() {
            partly = Some(cut(&time, MAX_ENTRIES));
            break;
        }
        take_in(entry, &top, &mut places, &mut linked);
    }
    let mut seen = 0;
    // Mailboxes in which there is a link.
    let mut again = BTreeSet::new();
    for links in [false, true] {
        let mut mailboxes = Vec::new();
        if links {
            places = std::mem::take(&mut linked);
            mailboxes.extend(again.iter().map(|path: &PathBuf| (path.clone(), None)));
        }
        while let Some(mut place) = places.pop_front() {
            if time.is_over() {
                partly.get_or_insert(Cut::Time);
                break;
            }
            if place.depth > 1 {
                let private = place.of_domain && place.path.is_dir();
                if look(&place.path, private, place.through.as_ref()) && place.of_domain {
                    mailboxes.push((place.path, place.through));
                }
                continue;
            }
            let go_in = look(&place.path, false, place.through.as_ref());
            let name = place.path.file_name().and_then(|name| name.to_str());
            place.of_domain = name.is_some_and(is_domain_directory);
            let ours = matches!(name, Some("run" | "outbound" | "_tracking"));
            if !go_in || !(place.of_domain || ours) {
                continue;
            }
            for entry in std::fs::read_dir(&place.path)
                .into_iter()
                .flatten()
                .flatten()
            {
                seen += 1;
                if seen > MAX_ENTRIES || time.is_over() {
                    partly.get_or_insert(cut(&time, MAX_ENTRIES));
                    break;
                }
                take_in(entry, &place, &mut places, &mut linked);
            }
        }
        // Root's services can use all of it.
        if owner.is_none() {
            continue;
        }
        let all = look_into(mailboxes, &time, |path, through| {
            // Nearly all are as they should be, and there are many.
            let meta = std::fs::symlink_metadata(path).ok()?;
            let is_link = meta.is_symlink();
            if !is_link && through.is_none() {
                let mailbox = mailbox_of(mail_root, path);
                let known = links && mailbox.is_some_and(|mailbox| again.contains(&mailbox));
                if known || owner == Some(meta.uid()) {
                    return meta.is_dir().then_some(None);
                }
            }
            if strangers.get() >= MAX_FOREIGN {
                return None;
            }
            if is_link && !links {
                again.extend(mailbox_of(mail_root, path));
                return None;
            }
            let through = is_link
                .then(|| path.to_path_buf())
                .or_else(|| through.clone());
            look(path, false, through.as_ref()).then_some(through)
        });
        if !all {
            partly.get_or_insert(Cut::Time);
        }
    }
    if strangers.get() >= MAX_FOREIGN {
        partly = Some(Cut::Enough(MAX_FOREIGN));
    }
    found.partly = partly;
    // New domains are made in the one, and SQLite makes files beside the
    // database. The folders may be root's and open to a group.
    for folder in folders {
        let Ok(meta) = std::fs::metadata(folder) else {
            continue;
        };
        match user {
            Some(user) if user.uid == 0 => {}
            Some(user) => {
                if !Entry::of(folder, &meta).lets(user.uid, &user.groups, 0o7) {
                    found.closed.push(folder.to_path_buf());
                }
            }
            None => {
                if owner.is_some_and(|owner| meta.uid() != owner) {
                    found.foreign.push(folder.to_path_buf());
                }
            }
        }
        found.found.add(folder);
    }
    // Where the database is in the mail folder, it was seen twice.
    for paths in [&mut found.exposed, &mut found.foreign, &mut found.closed] {
        paths.sort();
        paths.dedup();
    }
    // Now for the commands, and only as far as there can be one: there may be
    // thousands. A folder can be given with all that is in it when all of that
    // is root's. The mail folder may hold more than that, and what is in it is
    // then looked at one by one.
    let time = deadline.part(COMMANDS_TIME);
    follow_first(&mut found.links, &time);
    let mut patience = Patience::until(time);
    let mut whole = BTreeSet::new();
    if found.closed.iter().any(|path| path == mail_root) && found.found.settled(mail_root).is_ok() {
        if found.found.look_through(mail_root, &mut patience) {
            whole.insert(mail_root.to_path_buf());
        }
        found.found.unsure.clear();
    }
    let mut room = MAX_HANDED_OVER + 1;
    for path in &found.foreign {
        if found.links.contains_key(path)
            || path.ancestors().skip(1).any(|above| whole.contains(above))
            || matches!(found.found.mounted(path), Ok(Some(_)))
        {
            continue;
        }
        room = match room.checked_sub(1) {
            Some(room) => room,
            None => break,
        };
        found.found.add(path);
        if found.found.settled(path).is_ok() && found.found.look_through(path, &mut patience) {
            whole.insert(path.clone());
        }
    }
    found.found.look_at_mounts_again();
    Ok(found)
}

/// Find out where the links lead that are going to be named. Each may lead
/// through others, and those through long ways of their own.
fn follow_first(links: &mut BTreeMap<PathBuf, (PathBuf, Option<PathBuf>)>, deadline: &Deadline) {
    let first = links.values().map(|(link, _)| link.clone());
    let first = first.collect::<BTreeSet<_>>().into_iter().take(SHOWN);
    let targets = first
        .take_while(|_| !deadline.is_over())
        .filter_map(|link| link.canonicalize().ok().map(|target| (link, target)))
        .collect::<BTreeMap<_, _>>();
    for (link, target) in links.values_mut() {
        *target = targets.get(link).cloned();
    }
}

pub(super) fn queue(mail_root: &Path, now: i64, deadline: &Deadline) -> Result<Queue> {
    let mut found = Queue::default();
    let outbound = mail_root.join("outbound");
    let partly = std::cell::Cell::new(None);
    let cut_short = |why| partly.set(partly.get().or(Some(why)));
    let messages = |directory: PathBuf| -> Result<Vec<PathBuf>> {
        match std::fs::read_dir(&directory) {
            Ok(entries) => {
                let mut messages = Vec::new();
                for entry in entries.flatten() {
                    if messages.len() == MAX_QUEUE_FILES || deadline.is_over() {
                        cut_short(cut(deadline, MAX_QUEUE_FILES));
                        break;
                    }
                    let path = entry.path();
                    if path.extension().is_some_and(|ext| ext == "eml") {
                        messages.push(path);
                    }
                }
                Ok(messages)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error).with_context(|| format!("reading {}", directory.display())),
        }
    };
    let modified = |path: &Path| std::fs::metadata(path).map(|meta| meta.mtime()).ok();
    for directory in ["maildrop/queue", "maildrop/inflight"] {
        for message in messages(outbound.join(directory))? {
            found.waiting += 1;
            // They are counted all the same.
            if deadline.is_over() {
                cut_short(Cut::Time);
                continue;
            }
            let control = read_control(&message);
            let since = control
                .as_ref()
                .map(|control| control.queued_since())
                .or_else(|| modified(&message));
            let tried = control.filter(|control| control.attempts > 0);
            found.retrying += usize::from(tried.is_some());
            if since.is_some() && (found.oldest.is_none() || since < found.oldest) {
                found.oldest = since;
                found.last_error = tried.and_then(|control| control.last_error);
            }
        }
    }
    found.failed = messages(outbound.join("failed"))?
        .iter()
        .take_while(|_| {
            let over = deadline.is_over();
            if over {
                cut_short(Cut::Time);
            }
            !over
        })
        .filter_map(|path| std::fs::metadata(path).ok())
        // The change time is when it was moved there.
        .filter(|meta| meta.ctime() >= now - FAILED_DAYS * DAY)
        .count();
    found.partly = partly.get();
    Ok(found)
}

fn read_control(message: &Path) -> Option<crate::outbound::QueueControl> {
    use std::io::Read;
    let mut text = Vec::new();
    std::fs::File::open(crate::outbound::control_path_for_eml(message))
        .ok()?
        .take(MAX_CONTROL_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    serde_json::from_slice(&text).ok()
}
