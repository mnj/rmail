//! What the server itself can tell: settings, database, files, processes.
//!
//! Everything is read as it is. A part that cannot be read keeps the
//! reason ([`Fact`]), so its check can say so and the others still work.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::acme::cert::CertificateInfo;
use crate::backup_state;
use crate::config::{Config, StoragePaths};
use crate::discovery::DnsRecord;
use crate::dmarc_reports::DomainSummary;
use crate::feedback::Unrecorded;
use crate::heartbeat;
use crate::transport::RouteAction;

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
/// Failed messages from before this are history.
pub(super) const FAILED_DAYS: i64 = 7;
/// Share of its quota at which a mailbox counts as nearly full.
pub const QUOTA_WARNING_PERCENT: u64 = 90;
const DAY: i64 = 86_400;

/// Bounds on what is looked at, so a check stays quick on a large server.
const MAX_QUEUE_FILES: usize = 20_000;
const MAX_CONTROL_BYTES: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 20_000;
/// Where the packaged backup timer puts its archives.
const PACKAGED_BACKUPS: &str = "/var/backups/rmail";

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
    /// `(account, percent)` of those nearly out of space.
    pub near_quota: Vec<(String, u64)>,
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
    pub last_error: Option<String>,
    /// Given up on in the last [`FAILED_DAYS`] days.
    pub failed: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Files {
    /// What other users of the machine can read.
    pub exposed: Vec<PathBuf>,
    /// What belongs to another user than the mail root.
    pub foreign: Vec<PathBuf>,
}

/// Everything the rules need that is not asked over the network.
#[derive(Clone)]
pub struct Local {
    /// Unix seconds.
    pub now: i64,
    pub config: Config,
    pub dismissed: BTreeSet<String>,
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
    pub disks: Vec<Fact<Disk>>,
    pub files: Fact<Files>,
    pub queue: Fact<Queue>,
    /// When a server on the internet last connected to port 25.
    pub inbound: Fact<Option<i64>>,
    pub outbound: Option<Observed>,
}

/// Open a database that exists, so that nothing can be written through it.
/// Not read-only, which could not look past the log of a service that was
/// killed.
fn open_existing(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "query_only", true)?;
    Ok(conn)
}

/// A table that is not there holds nothing: it is made when it is first
/// written to, or the database is from an earlier version.
fn known<T: Default>(result: Result<T>) -> Fact<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) if format!("{error:#}").contains("no such table") => Ok(T::default()),
        Err(error) => Err(format!("{error:#}")),
    }
}

impl Local {
    /// Read the state of the server that `config_path` describes. Fails when
    /// it has no database or its settings do not make sense; then no service
    /// runs either.
    pub fn gather(config_path: &str) -> Result<Self> {
        let paths = StoragePaths::read(config_path)?;
        let db = Path::new(&paths.db_path);
        let mail_root = Path::new(&paths.mail_root);
        let conn = open_existing(db)?;
        let settings = known(crate::settings::load_all(&conn)).map_err(anyhow::Error::msg)?;
        let config = config_from(&paths, &settings)?;
        let now = unix_now();

        let certificate = certificate(&config);
        let services = known(services(&conn, &config, now));
        Ok(Self {
            now,
            dismissed: known(super::dismissed::list(&conn)).unwrap_or_default(),
            domains: known(domains(&conn, &config)),
            services,
            renewal: known(renewal(&conn)),
            accounts: known(accounts(&conn, mail_root, now)),
            admin_two_factor: known(
                crate::two_factor::enabled_secret(&conn, crate::two_factor::ADMIN_KEY)
                    .map(|secret| secret.is_some()),
            ),
            smarthost: known(smarthost(&conn)),
            refusals: known(refusals(&conn)),
            dmarc_reports: known(crate::dmarc_reports::summary_in(
                &conn,
                now - DMARC_DAYS * DAY,
            )),
            unrecorded_feedback: known(crate::feedback::unrecorded_in(
                &conn,
                now - FEEDBACK_DAYS * DAY,
            )),
            backups: backups(&conn),
            disks: disks(mail_root, db),
            files: files(mail_root, db).map_err(|e| format!("{e:#}")),
            queue: queue(mail_root, now).map_err(|error| format!("{error:#}")),
            inbound: inbound(mail_root, &config.global.smtp_listeners(), now),
            outbound: Observed::load(mail_root),
            certificate,
            config,
        })
    }
}

fn config_from(
    paths: &StoragePaths,
    settings: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<Config> {
    let bootstrap = std::collections::BTreeMap::from([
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

fn services(conn: &Connection, config: &Config, now: i64) -> Result<Vec<Service>> {
    let starts = crate::settings::service_states(conn)?;
    let mail_root = Path::new(&config.global.mail_root);
    let written = written_directories(mail_root, Path::new(&config.global.db_path));
    let programs = std::env::current_exe()
        .ok()
        .and_then(|program| program.parent().map(Path::to_path_buf));
    Ok(crate::settings::SERVICES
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
                    .and_then(|pid| read_only(pid, &written)),
            }
        })
        .collect())
}

/// Whether `program` was put there after `started`. The change time is that
/// of the installation, while the modification time is the build's.
fn replaced_since(program: &Path, started: i64, now: i64) -> bool {
    std::fs::metadata(program).is_ok_and(|meta| meta.ctime() > started && meta.ctime() <= now)
}

/// Where the services write: the mail root, the database's directory (SQLite
/// makes files beside it) and domains moved elsewhere and linked to.
fn written_directories(mail_root: &Path, db: &Path) -> Vec<PathBuf> {
    let mut directories = vec![mail_root.to_path_buf()];
    directories.extend(db.parent().map(Path::to_path_buf));
    for entry in std::fs::read_dir(mail_root)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_ENTRIES)
    {
        if entry.file_type().is_ok_and(|kind| kind.is_symlink()) && entry.path().is_dir() {
            directories.push(entry.path());
        }
    }
    let mut directories = directories
        .iter()
        .filter_map(|directory| directory.canonicalize().ok())
        .collect::<Vec<_>>();
    directories.sort();
    directories.dedup();
    directories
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
// Certificate

fn certificate(config: &Config) -> Certificate {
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
    let file = match crate::acme::cert::inspect_pem(&pem) {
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
    Certificate {
        file,
        der: crate::acme::cert::leaf_der(&pem).unwrap_or_default(),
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

fn accounts(conn: &Connection, mail_root: &Path, now: i64) -> Result<Accounts> {
    let mut found = Accounts::default();
    let mut statement =
        conn.prepare("SELECT address, password_hash, quota_bytes FROM mailboxes ORDER BY address")?;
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
        if let Some(quota) = quota
            && let Some(percent) = used_percent(mail_root, &address, quota)
            && percent >= QUOTA_WARNING_PERCENT
        {
            found.near_quota.push((address.clone(), percent));
        }
        found.addresses.insert(address.to_lowercase());
    }
    found
        .near_quota
        .sort_by_key(|(_, percent)| std::cmp::Reverse(*percent));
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

/// How full an account is, from the count its own database keeps.
fn used_percent(mail_root: &Path, address: &str, quota: i64) -> Option<u64> {
    let (local, domain) = address.rsplit_once('@')?;
    let path = crate::imap_state::state_db_path(mail_root, domain, local);
    let used: i64 = open_existing(&path)
        .ok()?
        .query_row(
            "SELECT used_bytes FROM account_settings WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .ok()?;
    u64::try_from(i128::from(used.max(0)) * 100 / i128::from(quota)).ok()
}

// ---------------------------------------------------------------------------
// Routing

fn smarthost(conn: &Connection) -> Result<Option<String>> {
    Ok(crate::transport::list_routes_in(conn)?
        .into_iter()
        .find_map(|route| match route.action {
            RouteAction::Relay { host, .. } if route.domain == "*" => Some(host),
            _ => None,
        }))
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

/// When a public address last connected to the SMTP service. Mail that comes
/// in is the only proof this server has that it can.
fn inbound(mail_root: &Path, listeners: &[String], now: i64) -> Fact<Option<i64>> {
    let ports = listeners
        .iter()
        .filter_map(|address| Some(address.parse::<std::net::SocketAddr>().ok()?.port()))
        .collect::<Vec<_>>();
    let path = crate::tracking::tracking_db_path(mail_root);
    if !path.exists() {
        return Ok(None);
    }
    let find = || -> Result<Option<i64>> {
        let conn = open_existing(&path)?;
        // Newest first, and not without end: a server nobody outside reaches
        // may have a long list of local connections.
        let mut statement = conn.prepare(
            "SELECT timestamp_ms, peer_addr, local_addr FROM events
             WHERE timestamp_ms >= ?1 AND service = 'smtpd' AND direction = 'inbound'
             ORDER BY timestamp_ms DESC LIMIT 200000",
        )?;
        let mut rows = statement.query([(now - INBOUND_DAYS * DAY) * 1000])?;
        while let Some(row) = rows.next()? {
            let (Some(peer), Some(local)) = (
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ) else {
                continue;
            };
            let parse = |text: &str| text.parse::<std::net::SocketAddr>().ok();
            if let (Some(peer), Some(local)) = (parse(&peer), parse(&local))
                && ports.contains(&local.port())
                && crate::deliverability::is_public(peer.ip().to_canonical())
            {
                return Ok(Some(row.get::<_, i64>(0)? / 1000));
            }
        }
        Ok(None)
    };
    known(find())
}

// ---------------------------------------------------------------------------
// Data

fn backups(conn: &Connection) -> Fact<Backups> {
    let load = |kind| known(backup_state::load(conn, kind));
    let mut found = Backups {
        local: load(backup_state::Kind::Local)?,
        offsite: load(backup_state::Kind::Offsite)?,
    };
    // Backups from before outcomes were noted.
    if found.local.is_none() {
        found.local = newest_backup(Path::new(PACKAGED_BACKUPS)).map(|at| backup_state::Outcome {
            place: PACKAGED_BACKUPS.to_string(),
            last_success: Some(at),
            last_failure: None,
        });
    }
    Ok(found)
}

pub(super) fn newest_backup(dir: &Path) -> Option<i64> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(crate::offsite::is_backup_name)
        })
        .filter_map(|entry| Some(entry.metadata().ok()?.mtime()))
        .max()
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

/// Directories of the mail root that are not mail domains.
fn is_domain_directory(name: &str) -> bool {
    name.contains('.') && !name.starts_with('.') && !name.starts_with('_')
}

fn files(mail_root: &Path, db: &Path) -> Result<Files> {
    let read = |path: &Path| {
        std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))
    };
    let owner = std::fs::metadata(mail_root)
        .with_context(|| format!("reading {}", mail_root.display()))?
        .uid();
    let mut found = Files::default();
    let mut look = |path: PathBuf, private: bool| {
        // The link's own owner does not matter.
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        if private && others_can_read(&path) {
            found.exposed.push(path.clone());
        }
        if meta.uid() != owner {
            found.foreign.push(path);
        }
    };
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        look(PathBuf::from(name), true);
    }
    let mut seen = 0;
    for entry in read(mail_root)?.flatten().take(MAX_ENTRIES) {
        let path = entry.path();
        let name = entry.file_name();
        let domain = name.to_str().is_some_and(is_domain_directory) && path.is_dir();
        look(path.clone(), false);
        let inside = domain || matches!(name.to_str(), Some("run" | "outbound" | "_tracking"));
        if !inside || !path.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&path).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return Ok(found);
            }
            look(entry.path(), domain && entry.path().is_dir());
        }
    }
    Ok(found)
}

fn queue(mail_root: &Path, now: i64) -> Result<Queue> {
    let mut found = Queue::default();
    let outbound = mail_root.join("outbound");
    let messages = |directory: PathBuf| -> Result<Vec<PathBuf>> {
        match std::fs::read_dir(&directory) {
            Ok(entries) => Ok(entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
                .take(MAX_QUEUE_FILES)
                .collect()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error).with_context(|| format!("reading {}", directory.display())),
        }
    };
    let modified = |path: &Path| std::fs::metadata(path).map(|meta| meta.mtime()).ok();
    for directory in ["maildrop/queue", "maildrop/inflight"] {
        for message in messages(outbound.join(directory))? {
            found.waiting += 1;
            let control = read_control(&message);
            let since = control
                .as_ref()
                .map(|control| control.queued_since())
                .or_else(|| modified(&message));
            if let Some(control) = control.filter(|control| control.attempts > 0) {
                found.retrying += 1;
                if since.is_some() && (found.oldest.is_none() || since < found.oldest) {
                    found.last_error = control.last_error;
                }
            }
            found.oldest = match (found.oldest, since) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    found.failed = messages(outbound.join("failed"))?
        .iter()
        .filter_map(|path| std::fs::metadata(path).ok())
        // The change time is when it was moved there.
        .filter(|meta| meta.ctime() >= now - FAILED_DAYS * DAY)
        .count();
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
