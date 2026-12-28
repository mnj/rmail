//! How a service starts.
//!
//! After a boot or an update all services start at the same moment, and each
//! needs the accounts database: to read its settings, and to make or update
//! the tables when it is the first. On a slow disk, or while another program
//! writes to the database, that can take longer than one request may wait. A
//! service that gave up then would be down until systemd starts it again, so
//! here it waits for up to [`DATABASE_WAIT`], and says so in the log. Only
//! for that: a database that is damaged or cannot be opened, or an address
//! that is taken, ends the start at once.
//!
//! The units have `Type=notify`: systemd takes a service as started when it
//! calls [`Startup::ready`]. Only then does it send the SIGHUP of a reload.

use std::cell::Cell;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::{Config, StoragePaths};
use crate::sqlite_pool::is_busy;

/// How long a start waits for a busy database, all its steps together. The
/// units allow more (`TimeoutStartSec`).
pub const DATABASE_WAIT: Duration = Duration::from_secs(60);
/// Between two attempts. Each also waits by itself, unless SQLite sees that it
/// would be in vain.
const PAUSE: Duration = Duration::from_millis(200);

pub struct Startup {
    service: &'static str,
    config_path: String,
    paths: StoragePaths,
    /// What is left of [`DATABASE_WAIT`]. Only waiting counts, not the work
    /// of a slow disk.
    left: Cell<Duration>,
}

impl Startup {
    /// `service` is its name in the settings and the log.
    pub fn new(service: &'static str, config_path: &str) -> Result<Self> {
        STARTING.store(true, Ordering::Relaxed);
        Ok(Self {
            service,
            config_path: config_path.to_string(),
            paths: StoragePaths::read(config_path)?,
            left: Cell::new(DATABASE_WAIT),
        })
    }

    /// [`Startup::new`] with the configuration file of the environment. Also
    /// opens the service's log, where the admin console shows what follows.
    pub fn from_environment(service: &'static str) -> Result<Self> {
        let config_path =
            std::env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
        let startup = Self::new(service, &config_path)?;
        crate::logfile::open(Path::new(&startup.paths.mail_root), service)?;
        Ok(startup)
    }

    /// Read the settings, and make or update the tables all services share.
    pub fn load_config(&self) -> Result<Config> {
        let config = self
            .with_database(|_| Config::load(&self.config_path))
            .with_context(|| format!("loading {}", self.config_path))?;
        crate::runtime::set_log_level(config.global.log_level.as_deref());
        self.with_database(|db| crate::db::init_db(db))
            .context("preparing the database")?;
        crate::settings::note_service_start(&config, self.service);
        Ok(config)
    }

    pub fn config_path(&self) -> &str {
        &self.config_path
    }

    /// The internal secret `name`, made when there is none.
    pub fn secret(&self, name: &str) -> Result<String> {
        self.with_database(|db| {
            crate::settings::internal_secret(&mut crate::settings::open(db)?, name)
        })
        .with_context(|| format!("reading {name}"))
    }

    /// Run a step of the start that needs the database, again and again while
    /// the database is busy. `step` is given its path.
    pub fn with_database<T>(&self, mut step: impl FnMut(&Path) -> Result<T>) -> Result<T> {
        let db = Path::new(&self.paths.db_path);
        let mut waiting_since: Option<Instant> = None;
        loop {
            let attempt = Instant::now();
            let error = match step(db) {
                Ok(done) => {
                    if let Some(since) = waiting_since {
                        let waited = since.elapsed();
                        crate::structured_log!("info", self.service, "database_free", {
                            "path": self.paths.db_path,
                            "waited_seconds": waited.as_secs(),
                        });
                    }
                    return Ok(done);
                }
                Err(error) if is_busy(&error) => error,
                Err(error) => return Err(self.explained(error)),
            };
            if waiting_since.is_none() {
                waiting_since = Some(attempt);
                crate::structured_log!("warn", self.service, "database_busy", {
                    "path": self.paths.db_path,
                    "error": format!("{error:#}"),
                    "effect": "the service starts as soon as the database is free",
                    "waits_up_to_seconds": self.left.get().as_secs(),
                });
            }
            std::thread::sleep(PAUSE.min(self.left.get()));
            let left = self.left.get().saturating_sub(attempt.elapsed());
            self.left.set(left);
            if left.is_zero() {
                return Err(error.context(format!(
                    "the database {db} is in use by another program and did not become free. \
                     Close that program, a database browser or a copy of the file being made for \
                     example; `sudo fuser -v {db}` lists those that have it open. The rMail \
                     services are meant to be among them. systemd starts this service again by itself",
                    db = self.paths.db_path
                )));
            }
        }
    }

    /// `error` with what to do about it, where SQLite's words do not say.
    fn explained(&self, error: anyhow::Error) -> anyhow::Error {
        use rusqlite::ErrorCode::*;
        let db = &self.paths.db_path;
        let code = error.chain().find_map(|cause| {
            cause
                .downcast_ref::<rusqlite::Error>()
                .and_then(rusqlite::Error::sqlite_error_code)
        });
        let advice = match code {
            Some(CannotOpen) => format!(
                "the database {db} cannot be opened. Look whether db_path in {} is right, and \
                 whether the user of the rMail services can read and write that file and its \
                 directory",
                self.config_path
            ),
            Some(PermissionDenied | ReadOnly | AuthorizationForStatementDenied) => format!(
                "the database {db} cannot be written to. The file, those beside it that begin \
                 with its name, and their directory have to belong to the user of the rMail services"
            ),
            Some(DatabaseCorrupt | NotADatabase) => format!(
                "the database {db} is damaged, or is not a database. Stop the rMail services and \
                 put back a backup (\"Backup and restore\" in the deployment guide); keep the \
                 damaged file until that worked"
            ),
            Some(DiskFull) => format!("there is no room on the disk of the database {db}"),
            Some(SystemIoFailure) => {
                format!(
                    "the database {db} cannot be read or written: its disk is full, or reports \
                     errors. `df -h` and `sudo dmesg` show which"
                )
            }
            _ => return error,
        };
        error.context(advice)
    }

    /// [`notify_ready`] for this service.
    pub fn ready(&self) {
        notify_ready(self.service);
    }
}

/// Whether this process is a service that is not ready yet.
static STARTING: AtomicBool = AtomicBool::new(false);
/// How often systemd hears that an update of the tables goes on, and how long
/// it then waits for the next word.
const WORKING_EVERY: Duration = Duration::from_secs(30);
const WORKING_FOR: Duration = Duration::from_secs(5 * 60);

/// Do `work`. While this service starts, tell systemd as long as `conn` gets
/// on with it. Without that, an update of large tables that takes longer than
/// `TimeoutStartSec` would be ended, and begin again, without end.
pub(crate) fn report_work<T>(
    conn: &mut rusqlite::Connection,
    work: impl FnOnce(&rusqlite::Connection) -> Result<T>,
) -> Result<T> {
    if STARTING.load(Ordering::Relaxed) {
        let message = format!("EXTEND_TIMEOUT_USEC={}", WORKING_FOR.as_micros());
        // One that is lost is followed by another.
        let tell = move || drop(notify(&message));
        conn.progress_handler(10_000, Some(at_intervals(WORKING_EVERY, tell)))?;
    }
    let done = work(conn);
    conn.progress_handler(0, None::<fn() -> bool>)?;
    done
}

/// For SQLite, which calls it again and again while it works: `tell` each time
/// that `every` has passed.
fn at_intervals(every: Duration, tell: impl Fn()) -> impl FnMut() -> bool {
    let mut told = Instant::now();
    move || {
        if told.elapsed() >= every {
            told = Instant::now();
            tell();
        }
        // Do not stop.
        false
    }
}

/// Tell systemd that `service` has started: its listeners are open, and a
/// reload or a stop is handled in order.
pub fn notify_ready(service: &'static str) {
    STARTING.store(false, Ordering::Relaxed);
    if let Err(error) = notify("READY=1") {
        crate::structured_log!("warn", service, "systemd_not_notified", {
            "error": format!("{error:#}"),
            "effect": "systemd takes the service as not started, and starts it again after a while",
        });
    }
}

/// Send `state` to the service manager (sd_notify(3)), if there is one that
/// wants to know.
#[cfg(target_os = "linux")]
fn notify(state: &str) -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match address.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&address),
    }
    .context("reading NOTIFY_SOCKET")?;
    UnixDatagram::unbound()?
        .send_to_addr(state.as_bytes(), &address)
        .context("writing to NOTIFY_SOCKET")?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn notify(_state: &str) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn startup(root: &Path, left: Duration) -> Startup {
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            format!(
                "[global]\nmail_root = {:?}\ndb_path = {:?}\n",
                root.join("mail"),
                root.join("rmail.db")
            ),
        )
        .unwrap();
        let startup = Startup::new("smtpd", config.to_str().unwrap()).unwrap();
        startup.left.set(left);
        startup
    }

    /// What SQLite says when another program has the database.
    fn locked(db: &Path) -> Result<()> {
        let conn = Connection::open(db)?;
        conn.busy_timeout(Duration::ZERO)?;
        Ok(conn.execute_batch("BEGIN IMMEDIATE; COMMIT")?)
    }

    #[test]
    fn a_start_gives_up_in_the_end_and_names_the_database() {
        let root = tempfile::tempdir().unwrap();
        let startup = startup(root.path(), Duration::from_millis(700));
        let db = root.path().join("rmail.db");
        let other = Connection::open(&db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = Instant::now();
        let mut attempts = 0;
        let error = startup
            .with_database(|db| {
                attempts += 1;
                locked(db)
            })
            .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(700));
        assert!(attempts > 1);
        assert!(is_busy(&error));
        let said = format!("{error:#}");
        assert!(said.contains(&format!("sudo fuser -v {}", db.display())));
        // The next step gets one attempt, not another wait.
        attempts = 0;
        startup
            .with_database(|db| {
                attempts += 1;
                locked(db)
            })
            .unwrap_err();
        assert_eq!(attempts, 1);
        // Work does not use up the wait.
        other.execute_batch("COMMIT").unwrap();
        startup.with_database(locked).unwrap();
    }

    #[test]
    fn only_a_busy_database_is_waited_for() {
        let root = tempfile::tempdir().unwrap();
        let startup = startup(root.path(), DATABASE_WAIT);
        let failure = |code| {
            let mut attempts = 0;
            let error = startup
                .with_database(|_| -> Result<()> {
                    attempts += 1;
                    let error = rusqlite::ffi::Error::new(code);
                    Err(rusqlite::Error::SqliteFailure(error, None).into())
                })
                .unwrap_err();
            assert_eq!(attempts, 1);
            format!("{error:#}")
        };
        use rusqlite::ffi;
        for (code, advice) in [
            (ffi::SQLITE_CORRUPT, "put back a backup"),
            (ffi::SQLITE_NOTADB, "put back a backup"),
            (ffi::SQLITE_CANTOPEN, "db_path"),
            (ffi::SQLITE_READONLY, "have to belong to the user"),
            (ffi::SQLITE_FULL, "no room"),
            (ffi::SQLITE_IOERR, "dmesg"),
            // Seen when the disk was full: there was no room for the -shm file.
            (ffi::SQLITE_IOERR_SHMSIZE, "disk is full"),
        ] {
            let said = failure(code);
            assert!(said.contains(advice), "{said}");
        }
        assert_eq!(startup.left.get(), DATABASE_WAIT);
    }

    #[test]
    fn the_log_being_kept_busy_counts_as_busy() {
        let error = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_PROTOCOL);
        let error = rusqlite::Error::SqliteFailure(error, Some("locking protocol".into()));
        assert!(is_busy(&error.into()));
    }

    #[test]
    fn systemd_hears_of_long_work() {
        let mut conn = Connection::open_in_memory().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let work = |conn: &Connection| -> i64 {
            conn.query_row(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
                 SELECT COUNT(*) FROM n",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        for (every, heard) in [(DATABASE_WAIT, false), (Duration::ZERO, true)] {
            let counter = count.clone();
            let tell = move || {
                counter.fetch_add(1, Ordering::Relaxed);
            };
            conn.progress_handler(1000, Some(at_intervals(every, tell)))
                .unwrap();
            // The work is not disturbed by it.
            assert_eq!(work(&conn), 100_000);
            assert_eq!(count.load(Ordering::Relaxed) > 0, heard);
        }
    }

    #[test]
    fn a_secret_stays_the_same() {
        let root = tempfile::tempdir().unwrap();
        let startup = startup(root.path(), DATABASE_WAIT);
        startup.load_config().unwrap();
        let secret = startup.secret("srs_key").unwrap();
        assert_eq!(startup.secret("srs_key").unwrap(), secret);
    }
}
