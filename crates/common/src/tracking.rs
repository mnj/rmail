use crate::config::TrackingConfig;
use crate::message_trace::{self, Facts};
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gate::{Batch, Gate};
use retention::{Pruned, Pruner};

mod gate;
mod retention;

const EVENT_QUEUE_CAPACITY: usize = 8_192;
const MAX_EVENT_DETAIL_BYTES: usize = 2_048;
const MAX_DATAGRAM_BYTES: usize = 16 * 1024;
/// Events written in one transaction. A burst costs one commit instead of
/// one for each event, and other writers never wait long.
const MAX_BATCH: usize = 256;
/// How long one attempt waits when the database is locked. Services try again
/// until it is not; more events wait in the queue meanwhile.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the first attempt waits, which the live view waits for.
const START_TIMEOUT: Duration = Duration::from_millis(100);
/// How long to wait for a look at the queue of events and at new watchers.
const TURN: Duration = Duration::from_millis(100);
/// How long to leave a database alone that cannot be opened or written, such
/// as one on a full disk.
const RETRY_PAUSE: Duration = Duration::from_secs(5);
/// How long the same trouble with the history is not logged again.
const LOG_AGAIN: Duration = Duration::from_secs(60 * 60);
/// Trouble is over after this time without an error: of a database with one
/// damaged page, most can still be written.
const TROUBLE_OVER: Duration = Duration::from_secs(60);
/// How long an administrator's command waits to write what it did.
const RECORD_TIMEOUT: Duration = Duration::from_secs(30);
/// The shortest pause between two steps of removing old events. After a long
/// step it is as long as that.
const PRUNE_PAUSE: Duration = Duration::from_millis(100);
/// How long to leave the removing to another service that is at it, or to
/// others that write.
const PRUNE_LATER: Duration = Duration::from_secs(60);
/// What [`migrate`] makes, as the database's `user_version`.
const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackingEvent {
    pub timestamp_ms: i64,
    pub service: String,
    pub connection_id: String,
    pub message_id: Option<String>,
    pub direction: String,
    pub kind: String,
    pub phase: String,
    pub peer_addr: Option<String>,
    pub local_addr: Option<String>,
    pub detail: Option<String>,
    pub smtp_code: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Who and what the event is about, for the history of a message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<Box<Facts>>,
}

impl TrackingEvent {
    pub fn new(
        service: impl Into<String>,
        connection_id: impl Into<String>,
        direction: impl Into<String>,
        kind: impl Into<String>,
        phase: impl Into<String>,
    ) -> Self {
        Self {
            timestamp_ms: now_millis(),
            service: service.into(),
            connection_id: connection_id.into(),
            message_id: None,
            direction: direction.into(),
            kind: kind.into(),
            phase: phase.into(),
            peer_addr: None,
            local_addr: None,
            detail: None,
            smtp_code: None,
            bytes_in: 0,
            bytes_out: 0,
            facts: None,
        }
    }

    /// An event in the history of the message `message_id`.
    pub fn about(
        service: impl Into<String>,
        message_id: impl Into<String>,
        kind: impl Into<String>,
        phase: impl Into<String>,
        facts: Facts,
    ) -> Self {
        let message_id = message_id.into();
        let mut event = Self::new(service, message_id.clone(), "local", kind, phase);
        event.message_id = Some(message_id);
        event.facts = Some(Box::new(facts));
        event
    }

    pub fn sanitize(mut self) -> Self {
        if let Some(detail) = self.detail.as_mut() {
            *detail = detail.replace(['\r', '\n', '\0'], " ");
            truncate(detail, MAX_EVENT_DETAIL_BYTES);
        }
        if let Some(facts) = self.facts.as_mut() {
            facts.sanitize();
        }
        self
    }
}

/// Cut `text` to at most `limit` bytes, between characters.
pub(crate) fn truncate(text: &mut String, limit: usize) {
    if text.len() > limit {
        let mut end = limit;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
}

pub fn new_tracking_id(prefix: &str) -> String {
    format!(
        "{prefix}-{:x}-{:x}-{:x}",
        now_millis(),
        std::process::id(),
        rand::random::<u64>()
    )
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

pub fn tracking_db_path(mail_root: &Path) -> PathBuf {
    mail_root.join("_tracking").join("events.sqlite")
}

/// Longest socket path that fits in `sockaddr_un.sun_path` (108 bytes on Linux,
/// including the trailing NUL; macOS allows fewer, but the fallback is short).
#[cfg(unix)]
const MAX_SOCKET_PATH_BYTES: usize = 107;
/// Room reserved for socket file names: service sockets such as
/// `outbound.sock` and watcher sockets `watch-<pid>-<u32 hex>.sock`.
#[cfg(unix)]
const MAX_SOCKET_NAME_BYTES: usize = 32;
/// Short, fixed base used when `mail_root` is too long for socket paths. It is
/// deliberately not `$TMPDIR` or `$XDG_RUNTIME_DIR`, which can differ between
/// daemons that must all agree on where the sockets live.
#[cfg(unix)]
const SHORT_SOCKET_BASE: &str = "/tmp";

/// Directory holding the tracking sockets (`events/` and `watch/`).
///
/// This is `<mail_root>/_runtime` unless socket paths below it would exceed
/// the `sun_path` limit, in which case it is `/tmp/rmail-<hash>` where the hash
/// is derived from the canonical `mail_root`. Every component that binds or
/// connects to a tracking socket derives its path through here, so they agree.
#[cfg(unix)]
pub fn socket_runtime_directory(mail_root: &Path) -> PathBuf {
    resolve_socket_runtime_directory(mail_root).0
}

#[cfg(unix)]
fn resolve_socket_runtime_directory(mail_root: &Path) -> (PathBuf, bool) {
    let preferred = mail_root.join("_runtime");
    // Decide on the absolute form so relative and absolute spellings of the
    // same mail_root pick the same directory.
    let absolute = std::path::absolute(&preferred).unwrap_or_else(|_| preferred.clone());
    let longest_directory = absolute.join("events").as_os_str().len();
    if longest_directory + 1 + MAX_SOCKET_NAME_BYTES <= MAX_SOCKET_PATH_BYTES {
        return (preferred, false);
    }
    (fallback_socket_runtime_directory(mail_root), true)
}

#[cfg(unix)]
fn fallback_socket_runtime_directory(mail_root: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    use std::os::unix::ffi::OsStrExt;

    let identity = std::fs::canonicalize(mail_root)
        .or_else(|_| std::path::absolute(mail_root))
        .unwrap_or_else(|_| mail_root.to_path_buf());
    let digest = Sha256::digest(identity.as_os_str().as_bytes());
    let mut name = String::from("rmail-");
    for byte in &digest[..8] {
        let _ = write!(name, "{byte:02x}");
    }
    Path::new(SHORT_SOCKET_BASE).join(name)
}

/// Create the socket runtime directory and its `events/` and `watch/`
/// subdirectories, returning the runtime directory.
#[cfg(unix)]
pub fn prepare_socket_runtime_directory(mail_root: &Path) -> Result<PathBuf> {
    Ok(ensure_socket_runtime_directory(mail_root)?.0)
}

#[cfg(unix)]
fn ensure_socket_runtime_directory(mail_root: &Path) -> Result<(PathBuf, bool)> {
    // The fallback name hashes the canonical mail_root, so it must exist first.
    std::fs::create_dir_all(mail_root)
        .with_context(|| format!("creating mail root {}", mail_root.display()))?;
    let (directory, fallback) = resolve_socket_runtime_directory(mail_root);
    if fallback {
        create_fallback_directory(mail_root, &directory)?;
    }
    for child in ["events", "watch"] {
        let path = directory.join(child);
        std::fs::create_dir_all(&path)
            .with_context(|| format!("creating socket directory {}", path.display()))?;
    }
    Ok((directory, fallback))
}

/// The fallback lives in a shared, world-writable base, so refuse a directory
/// that someone other than us or the mail_root owner planted there.
#[cfg(unix)]
fn create_fallback_directory(mail_root: &Path, directory: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let root_metadata = std::fs::metadata(mail_root)
        .with_context(|| format!("reading mail root {}", mail_root.display()))?;
    match std::fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {
            // Share with the same group as mail_root, never with everyone.
            let mode = (root_metadata.mode() & 0o770) | 0o700;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("securing socket directory {}", directory.display()))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("creating socket directory {}", directory.display()));
        }
    }
    let metadata = std::fs::symlink_metadata(directory)
        .with_context(|| format!("inspecting socket directory {}", directory.display()))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let effective_uid = unsafe { libc::geteuid() };
    let trusted_owner = metadata.uid() == effective_uid || metadata.uid() == root_metadata.uid();
    if !metadata.is_dir() || !trusted_owner || metadata.mode() & 0o002 != 0 {
        anyhow::bail!(
            "refusing untrusted socket directory {} (must be a directory owned by uid {} or {} and not world-writable)",
            directory.display(),
            effective_uid,
            root_metadata.uid()
        );
    }
    Ok(())
}

#[cfg(unix)]
pub fn service_socket_path(mail_root: &Path, service: &str) -> PathBuf {
    socket_runtime_directory(mail_root)
        .join("events")
        .join(format!("{service}.sock"))
}

#[cfg(unix)]
pub fn watcher_directory(mail_root: &Path) -> PathBuf {
    socket_runtime_directory(mail_root).join("watch")
}

/// Where a service leaves its events. A thread of its own writes them down and
/// passes them to those who watch. Whatever is wrong with the history, mail
/// does not wait for it and does not fail with it.
pub struct TrackingHub {
    service: String,
    sender: SyncSender<TrackingEvent>,
    progress: Arc<Progress>,
}

/// How far the thread that writes is.
#[derive(Default)]
struct Progress {
    /// Events that were accepted and are neither written nor given up.
    left: AtomicUsize,
    /// Accepted events that could not be written.
    lost: AtomicUsize,
    /// The service is about to end, or the hub is gone.
    ending: AtomicBool,
    /// Since then, there was nothing left to do at some moment.
    ended: AtomicBool,
}

impl Progress {
    fn is_ending(&self) -> bool {
        self.ending.load(Ordering::SeqCst)
    }
}

impl TrackingHub {
    /// A hub with the default settings whose history is ready, or locked, but
    /// not out of order. Services use [`Self::start_with_config`].
    #[cfg(unix)]
    pub fn start(mail_root: &Path, service: &str) -> Result<Self> {
        let (hub, ready) = Self::run(mail_root, service, TrackingConfig::default());
        ready
            .recv()
            .context("waiting for event publisher startup")?
            .map_err(anyhow::Error::msg)?;
        Ok(hub)
    }

    /// Cannot fail and does not wait: the thread opens the history when that
    /// is possible, and events wait in the queue until then.
    #[cfg(unix)]
    pub fn start_with_config(mail_root: &Path, service: &str, config: TrackingConfig) -> Self {
        Self::run(mail_root, service, config).0
    }

    /// With the hub comes what the thread says after its first attempt.
    #[cfg(unix)]
    fn run(
        mail_root: &Path,
        service: &str,
        config: TrackingConfig,
    ) -> (Self, mpsc::Receiver<Result<(), String>>) {
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let progress = Arc::new(Progress::default());
        let store = Store::new(service, tracking_db_path(mail_root));
        let live = Live::new(mail_root, service);
        let thread = std::thread::Builder::new()
            .name(format!("rmail-events-{service}"))
            .spawn({
                let progress = Arc::clone(&progress);
                move || run_event_loop(store, live, &receiver, &ready_sender, &progress, config)
            });
        if let Err(error) = thread {
            crate::structured_log!("error", "tracking", "history_unavailable", { "service": service, "error": error.to_string() });
        }
        let hub = Self {
            service: service.to_string(),
            sender,
            progress,
        };
        (hub, ready_receiver)
    }

    pub fn emit(&self, event: TrackingEvent) -> bool {
        self.progress.left.fetch_add(1, Ordering::SeqCst);
        let accepted = self.sender.try_send(event.sanitize()).is_ok();
        if !accepted {
            self.progress.left.fetch_sub(1, Ordering::SeqCst);
            crate::metrics::inc_tracking_events_dropped();
        }
        accepted
    }

    /// For a service that is about to end: wait up to `wait` until what it
    /// did is written, [notes](note) too, and log how much is not.
    pub fn finish(&self, wait: Duration) {
        let started = Instant::now();
        let mut lost = self.write_all(wait);
        if !finish_notes(wait.saturating_sub(started.elapsed())) {
            lost += NOTES_LEFT.load(Ordering::SeqCst);
        }
        if lost > 0 {
            crate::structured_log!("warn", "tracking", "history_not_written", { "service": self.service, "events": lost });
        }
    }

    /// Returns how many events could not be written in the time.
    fn write_all(&self, wait: Duration) -> usize {
        let started = Instant::now();
        let progress = &self.progress;
        let lost_before = progress.lost.load(Ordering::SeqCst);
        let is_done =
            || progress.ended.load(Ordering::SeqCst) && progress.left.load(Ordering::SeqCst) == 0;
        progress.ended.store(false, Ordering::SeqCst);
        progress.ending.store(true, Ordering::SeqCst);
        while !is_done() && started.elapsed() < wait {
            std::thread::sleep(Duration::from_millis(5));
        }
        progress.left.load(Ordering::SeqCst) + progress.lost.load(Ordering::SeqCst) - lost_before
    }
}

impl Drop for TrackingHub {
    fn drop(&mut self) {
        self.progress.ending.store(true, Ordering::SeqCst);
    }
}

/// The database of a service. It is opened, brought up to date and marked by
/// the thread that writes, whenever that is possible.
struct Store {
    service: String,
    path: PathBuf,
    connection: Option<Connection>,
    /// Set for the service that receives mail: from when on messages are
    /// recorded for searches.
    receives_since: Option<i64>,
}

impl Store {
    fn new(service: &str, path: PathBuf) -> Self {
        Self {
            service: service.to_string(),
            path,
            connection: None,
            receives_since: (service == "smtpd").then(now_millis),
        }
    }

    /// Waits up to `wait` when the database is not ready yet, and does not
    /// write to one that is.
    fn connection(&mut self, wait: Duration) -> Result<&Connection> {
        let connection = match self.connection.take() {
            Some(connection) => connection,
            None => {
                // Not the mail root: a service that lost it must not put
                // another one in its place.
                if let Some(parent) = self.path.parent().filter(|parent| !parent.is_dir()) {
                    std::fs::create_dir(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                let connection = open_to_write(&self.path, wait)?;
                if let Some(since) = self.receives_since {
                    message_trace::searchable_from(&connection, since)?;
                }
                connection.busy_timeout(BUSY_TIMEOUT)?;
                connection
            }
        };
        Ok(self.connection.insert(connection))
    }

    /// Do something with the database. After an error it is opened anew: the
    /// file may have been replaced by one that works.
    fn with<T>(
        &mut self,
        wait: Duration,
        action: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, Failure> {
        let connection = self.connection(wait).map_err(|error| {
            if is_busy(&error) {
                Failure::Busy
            } else {
                Failure::Unavailable(format!("{error:#}"))
            }
        })?;
        action(connection).map_err(|error| {
            if is_locked(&error) {
                return Failure::Busy;
            }
            self.connection = None;
            match error.sqlite_error_code() {
                Some(
                    rusqlite::ErrorCode::DiskFull
                    | rusqlite::ErrorCode::ReadOnly
                    | rusqlite::ErrorCode::CannotOpen
                    | rusqlite::ErrorCode::NotADatabase,
                ) => Failure::Unavailable(error.to_string()),
                _ => Failure::Failed(error.to_string()),
            }
        })
    }
}

/// Why something could not be done with the database.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// It is locked; try again.
    Busy,
    /// It cannot be opened or written at all; try again later.
    Unavailable(String),
    /// Something else, which another attempt would only meet again: a
    /// damaged page stays damaged, and must not hold up what comes after.
    Failed(String),
}

/// What is wrong with the history, so that it is logged once and not again
/// with every event.
struct Trouble {
    service: String,
    last: Option<Instant>,
    logged: Option<Instant>,
    /// Events lost since that was logged.
    lost: usize,
}

impl Trouble {
    fn new(service: &str) -> Self {
        Self {
            service: service.to_string(),
            last: None,
            logged: None,
            lost: 0,
        }
    }

    fn add(&mut self, error: &str, lost: usize) {
        self.last = Some(Instant::now());
        self.lost += lost;
        if self.logged.is_none_or(|at| at.elapsed() >= LOG_AGAIN) {
            crate::structured_log!("error", "tracking", "history_unavailable", { "service": self.service, "error": error, "events_lost": self.lost });
            self.logged = self.last;
            self.lost = 0;
        }
    }

    /// Something was written.
    fn eases(&mut self) {
        if self.last.is_some_and(|at| at.elapsed() >= TROUBLE_OVER) {
            crate::structured_log!("info", "tracking", "history_available", { "service": self.service, "events_lost": self.lost });
            *self = Self::new(&self.service);
        }
    }
}

/// The socket for those who watch, and who they are.
#[cfg(unix)]
struct Live {
    service: String,
    mail_root: PathBuf,
    socket: Option<BoundSocket>,
    subscribers: HashSet<PathBuf>,
    next_try: Instant,
    logged: bool,
}

#[cfg(unix)]
struct BoundSocket {
    socket: std::os::unix::net::UnixDatagram,
    path: PathBuf,
    watch_dir: PathBuf,
}

#[cfg(unix)]
impl Live {
    fn new(mail_root: &Path, service: &str) -> Self {
        Self {
            service: service.to_string(),
            mail_root: mail_root.to_path_buf(),
            socket: None,
            subscribers: HashSet::new(),
            next_try: Instant::now(),
            logged: false,
        }
    }

    /// Make the socket unless there is one. A full disk can prevent that,
    /// and is no reason to stop.
    fn open(&mut self) -> Result<(), String> {
        if self.socket.is_some() || Instant::now() < self.next_try {
            return Ok(());
        }
        match self.bind() {
            Ok(socket) => {
                self.socket = Some(socket);
                self.logged = false;
                Ok(())
            }
            Err(error) => {
                let error = format!("{error:#}");
                if !self.logged {
                    crate::structured_log!("error", "tracking", "live_view_unavailable", { "service": self.service, "error": error });
                    self.logged = true;
                }
                self.next_try = Instant::now() + RETRY_PAUSE;
                Err(error)
            }
        }
    }

    fn bind(&self) -> Result<BoundSocket> {
        let (runtime_dir, fallback) = ensure_socket_runtime_directory(&self.mail_root)?;
        if fallback {
            crate::structured_log!("info", "tracking", "socket_path_fallback", {
                "service": self.service,
                "mail_root": self.mail_root.display().to_string(),
                "preferred": self.mail_root.join("_runtime").display().to_string(),
                "socket_dir": runtime_dir.display().to_string(),
                "max_socket_path_bytes": MAX_SOCKET_PATH_BYTES,
            });
        }
        let path = runtime_dir
            .join("events")
            .join(format!("{}.sock", self.service));
        let _ = std::fs::remove_file(&path);
        let socket = std::os::unix::net::UnixDatagram::bind(&path)
            .with_context(|| format!("binding event socket {}", path.display()))?;
        socket.set_nonblocking(true)?;
        Ok(BoundSocket {
            socket,
            path,
            watch_dir: runtime_dir.join("watch"),
        })
    }

    fn admit(&mut self) {
        let Some(BoundSocket {
            socket, watch_dir, ..
        }) = &self.socket
        else {
            return;
        };
        let mut buffer = [0_u8; 4096];
        while let Ok(length) = socket.recv(&mut buffer) {
            if let Ok(path) = std::str::from_utf8(&buffer[..length]) {
                let path = PathBuf::from(path);
                if valid_watcher_path(&path, watch_dir) {
                    self.subscribers.insert(path.clone());
                    let _ = socket.send_to(b"{\"subscribed\":true}", path);
                }
            }
        }
    }

    fn publish(&mut self, event: &TrackingEvent) {
        let Some(BoundSocket { socket, .. }) = &self.socket else {
            return;
        };
        if self.subscribers.is_empty() {
            return;
        }
        let Ok(serialized) = serde_json::to_vec(event) else {
            return;
        };
        if serialized.len() > MAX_DATAGRAM_BYTES {
            return;
        }
        self.subscribers
            .retain(|subscriber| socket.send_to(&serialized, subscriber).is_ok());
    }
}

#[cfg(unix)]
impl Drop for Live {
    fn drop(&mut self) {
        if let Some(bound) = &self.socket {
            let _ = std::fs::remove_file(&bound.path);
        }
    }
}

/// Whether the database is only locked, so that it is worth another try.
fn is_busy(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<rusqlite::Error>()
            .is_some_and(is_locked)
    })
}

fn is_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// Events that are not written yet.
struct Waiting {
    batch: Batch,
    /// What was accepted for it, which those who watch get once it is written.
    accepted: Vec<TrackingEvent>,
}

#[cfg(unix)]
fn run_event_loop(
    mut store: Store,
    mut live: Live,
    receiver: &mpsc::Receiver<TrackingEvent>,
    ready: &SyncSender<Result<(), String>>,
    progress: &Progress,
    config: TrackingConfig,
) {
    let service = store.service.clone();
    let prune_interval = Duration::from_secs(config.prune_interval_seconds.max(60));
    let mut pruner = Pruner::new(&service);
    let mut gate = Gate::default();
    let mut trouble = Trouble::new(&service);
    let mut waiting: Option<Waiting> = None;
    let mut next_try = Instant::now();
    let mut next_prune = Instant::now();

    let mut first = live.open();
    match store.with(START_TIMEOUT, |_| Ok(())) {
        Ok(()) => {}
        Err(Failure::Busy) => {
            crate::structured_log!("warn", "tracking", "database_busy", { "service": service });
        }
        Err(Failure::Unavailable(error) | Failure::Failed(error)) => {
            trouble.add(&error, 0);
            next_try = Instant::now() + RETRY_PAUSE;
            next_prune = Instant::now() + PRUNE_LATER;
            first = Err(error);
        }
    }
    let _ = ready.send(first);

    loop {
        let _ = live.open();
        live.admit();

        if waiting.is_none() {
            match receiver.recv_timeout(TURN) {
                Ok(first) => {
                    let accepted = batch_from(first, receiver);
                    let mut batch = Batch::default();
                    for event in accepted.iter().cloned() {
                        gate.add(event, &mut batch);
                    }
                    waiting = Some(Waiting { batch, accepted });
                }
                Err(error) => {
                    let gone = error == mpsc::RecvTimeoutError::Disconnected;
                    if gone || progress.is_ending() {
                        // What was held back is decided now or never.
                        let mut batch = Batch::default();
                        gate.finish(&mut batch);
                        if !batch.is_empty() {
                            waiting = Some(Waiting {
                                batch,
                                accepted: Vec::new(),
                            });
                        } else if gone {
                            break;
                        } else {
                            progress.ended.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
        }
        if let Some(work) = waiting.take() {
            // The last attempt is made at once.
            if Instant::now() < next_try && !progress.is_ending() {
                waiting = Some(work);
                std::thread::sleep(TURN);
                continue;
            }
            match store.with(BUSY_TIMEOUT, |connection| {
                write_batch(connection, &work.batch)
            }) {
                Ok(()) => {
                    trouble.eases();
                    for event in &work.accepted {
                        live.publish(event);
                    }
                }
                Err(Failure::Busy) => {
                    waiting = Some(work);
                    continue;
                }
                Err(Failure::Unavailable(error)) if !progress.is_ending() => {
                    trouble.add(&error, 0);
                    next_try = Instant::now() + RETRY_PAUSE;
                    waiting = Some(work);
                    continue;
                }
                Err(Failure::Unavailable(error) | Failure::Failed(error)) => {
                    let events = work.batch.events.len();
                    count_dropped(events);
                    progress.lost.fetch_add(events, Ordering::SeqCst);
                    trouble.add(&error, events);
                }
            }
            progress
                .left
                .fetch_sub(work.accepted.len(), Ordering::SeqCst);
        }
        if Instant::now() < next_prune || progress.is_ending() {
            continue;
        }
        // One step at a time: events that arrive meanwhile are written
        // between two of them, and other services get their turn.
        let started = Instant::now();
        let pause = match store.with(BUSY_TIMEOUT, |connection| pruner.step(connection, config)) {
            Ok(Pruned::Some(_)) => started.elapsed().max(PRUNE_PAUSE),
            Ok(Pruned::Done) => prune_interval,
            Ok(Pruned::Elsewhere) | Err(Failure::Busy) => PRUNE_LATER,
            Err(Failure::Unavailable(error)) => {
                trouble.add(&error, 0);
                PRUNE_LATER
            }
            Err(Failure::Failed(error)) => {
                crate::structured_log!("warn", "tracking", "prune_failed", { "error": error });
                prune_interval
            }
        };
        next_prune = Instant::now() + pause;
    }
}

/// `first` and what else is waiting, as far as it fits in one transaction.
fn batch_from(
    first: TrackingEvent,
    receiver: &mpsc::Receiver<TrackingEvent>,
) -> Vec<TrackingEvent> {
    let mut batch = vec![first];
    batch.extend(receiver.try_iter().take(MAX_BATCH - 1));
    batch
}

#[cfg(unix)]
fn valid_watcher_path(path: &Path, watch_dir: &Path) -> bool {
    path.parent() == Some(watch_dir)
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("watch-") && name.ends_with(".sock"))
}

/// Open the history to add to it, and make or update it when it is not as
/// this version needs it. Nothing is written otherwise.
pub(crate) fn open_to_write(path: &Path, wait: Duration) -> Result<Connection> {
    let connection = Connection::open(path)?;
    crate::db::restrict_permissions_or_warn(path);
    connection.busy_timeout(wait)?;
    if !is_current(&connection)? {
        migrate(&connection)?;
    }
    connection.execute_batch("PRAGMA synchronous=NORMAL;")?;
    Ok(connection)
}

/// The history, if this server has one. Reading neither makes nor changes
/// it, so it may be as an earlier version left it: see [`is_current`].
pub(crate) fn open_to_read(mail_root: &Path) -> Result<Option<Connection>> {
    let path = tracking_db_path(mail_root);
    if !exists(&path)? {
        return Ok(None);
    }
    let connection = Connection::open(&path)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    let has_events: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'events')",
        [],
        |row| row.get(0),
    )?;
    Ok(has_events.then_some(connection))
}

fn exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .with_context(|| format!("opening {}", path.display()))
}

/// Whether the database is as [`migrate`] of this version leaves it.
pub(crate) fn is_current(connection: &Connection) -> rusqlite::Result<bool> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(version >= SCHEMA_VERSION)
}

/// Make the tables, or add what an earlier version did not have. No step
/// reads or rewrites the events that are there, which would take minutes
/// with millions of them.
fn migrate(connection: &Connection) -> Result<()> {
    connection.execute_batch("PRAGMA journal_mode=WAL;")?;
    let transaction = immediate(connection)?;
    // Another service may have been quicker.
    if is_current(&transaction)? {
        return Ok(());
    }
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS events (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           timestamp_ms INTEGER NOT NULL,
           service TEXT NOT NULL,
           connection_id TEXT NOT NULL,
           message_id TEXT,
           direction TEXT NOT NULL,
           kind TEXT NOT NULL,
           phase TEXT NOT NULL,
           peer_addr TEXT,
           local_addr TEXT,
           detail TEXT,
           smtp_code INTEGER,
           bytes_in INTEGER NOT NULL,
           bytes_out INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS events_message_id ON events(message_id, id);
         CREATE INDEX IF NOT EXISTS events_connection_id ON events(connection_id, id);
         CREATE INDEX IF NOT EXISTS events_timestamp ON events(timestamp_ms, id);",
    )?;
    message_trace::migrate(&transaction)?;
    transaction.execute_batch(retention::SCHEMA)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

fn immediate(connection: &Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)
}

fn count_dropped(events: usize) {
    for _ in 0..events {
        crate::metrics::inc_tracking_events_dropped();
    }
}

/// Write everything in `batch` in one transaction.
fn write_batch(connection: &Connection, batch: &Batch) -> rusqlite::Result<()> {
    let transaction = immediate(connection)?;
    let mut insert = transaction.prepare_cached(
        "INSERT INTO events(timestamp_ms, service, connection_id, message_id, direction, kind, phase, peer_addr, local_addr, detail, smtp_code, bytes_in, bytes_out, facts)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    for event in &batch.events {
        insert.execute(params![
            event.timestamp_ms,
            event.service,
            event.connection_id,
            event.message_id,
            event.direction,
            event.kind,
            event.phase,
            event.peer_addr,
            event.local_addr,
            event.detail,
            event.smtp_code,
            event.bytes_in as i64,
            event.bytes_out as i64,
            // Never NULL, which is how an earlier version is recognized.
            event
                .facts
                .as_ref()
                .and_then(|facts| serde_json::to_string(facts).ok())
                .unwrap_or_default(),
        ])?;
        message_trace::apply(&transaction, event)?;
    }
    drop(insert);
    for part in &batch.untaken {
        retention::add_untaken(&transaction, part)?;
    }
    for part in &batch.taken {
        retention::remove_untaken(&transaction, part)?;
    }
    for ((address, from_ms), counted) in &batch.counted {
        retention::add_counted(&transaction, address, *from_ms, counted)?;
    }
    transaction.commit()
}

/// Add events to the history of `mail_root` and wait until they are written:
/// for the commands of an administrator, never on the way of a message.
/// Without a history there is nothing to add to.
pub fn record(mail_root: &Path, events: Vec<TrackingEvent>) -> Result<()> {
    record_within(mail_root, events, RECORD_TIMEOUT)
}

fn record_within(mail_root: &Path, events: Vec<TrackingEvent>, wait: Duration) -> Result<()> {
    let path = tracking_db_path(mail_root);
    if events.is_empty() || !exists(&path)? {
        return Ok(());
    }
    let batch = Batch {
        events: events.into_iter().map(TrackingEvent::sanitize).collect(),
        ..Default::default()
    };
    open_to_write(&path, wait)
        .and_then(|connection| {
            // Bringing the database file up to date can take a slow disk
            // seconds. The services do that.
            connection.pragma_update(None, "wal_autocheckpoint", 0)?;
            Ok(write_batch(&connection, &batch)?)
        })
        .context("writing the message history")
}

/// Events given to [`note`] that are not written yet.
static NOTES_LEFT: AtomicUsize = AtomicUsize::new(0);

/// Like [`TrackingHub::emit`] for code without a hub at hand. A thread of its
/// own writes the event, and tries until the database is not locked any more,
/// so this never waits. When too many are waiting, the event is dropped and
/// counted.
pub fn note(mail_root: &Path, event: TrackingEvent) {
    static NOTES: OnceLock<Option<SyncSender<Note>>> = OnceLock::new();
    let sender = NOTES.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel::<Note>(EVENT_QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("rmail-notes".to_string())
            .spawn(move || write_notes(&receiver))
            .ok()
            .map(|_| sender)
    });
    NOTES_LEFT.fetch_add(1, Ordering::SeqCst);
    let accepted = sender.as_ref().is_some_and(|sender| {
        sender
            .try_send((mail_root.to_path_buf(), event.sanitize()))
            .is_ok()
    });
    if !accepted {
        NOTES_LEFT.fetch_sub(1, Ordering::SeqCst);
        crate::metrics::inc_tracking_events_dropped();
    }
}

type Note = (PathBuf, TrackingEvent);

fn write_notes(receiver: &mpsc::Receiver<Note>) {
    while let Ok(first) = receiver.recv() {
        let mut by_root = HashMap::<PathBuf, Batch>::new();
        for (root, event) in std::iter::once(first).chain(receiver.try_iter().take(MAX_BATCH - 1)) {
            by_root.entry(root).or_default().events.push(event);
        }
        for (root, batch) in by_root {
            let mut store = Store::new("notes", tracking_db_path(&root));
            // Asked each time: a mail root can go away meanwhile.
            while exists(&store.path).unwrap_or(false) {
                match store.with(BUSY_TIMEOUT, |connection| write_batch(connection, &batch)) {
                    Ok(()) => break,
                    Err(Failure::Busy) => std::thread::sleep(Duration::from_millis(20)),
                    Err(Failure::Unavailable(error) | Failure::Failed(error)) => {
                        count_dropped(batch.events.len());
                        crate::structured_log!("warn", "tracking", "event_dropped", { "events": batch.events.len(), "error": error });
                        break;
                    }
                }
            }
            NOTES_LEFT.fetch_sub(batch.events.len(), Ordering::SeqCst);
        }
    }
}

/// Wait until everything given to [`note`] is written, for a program that is
/// about to end. False when that took longer than `wait`.
pub fn finish_notes(wait: Duration) -> bool {
    let started = Instant::now();
    while NOTES_LEFT.load(Ordering::SeqCst) > 0 {
        if started.elapsed() >= wait {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// The columns [`event_from_row`] reads.
pub(crate) fn event_columns(connection: &Connection) -> rusqlite::Result<String> {
    let facts = if is_current(connection)? {
        "facts"
    } else {
        "NULL"
    };
    Ok(format!(
        "timestamp_ms, service, connection_id, message_id, direction, kind, phase, peer_addr, local_addr, detail, smtp_code, bytes_in, bytes_out, {facts}"
    ))
}

pub(crate) fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrackingEvent> {
    Ok(TrackingEvent {
        timestamp_ms: row.get(0)?,
        service: row.get(1)?,
        connection_id: row.get(2)?,
        message_id: row.get(3)?,
        direction: row.get(4)?,
        kind: row.get(5)?,
        phase: row.get(6)?,
        peer_addr: row.get(7)?,
        local_addr: row.get(8)?,
        detail: row.get(9)?,
        smtp_code: row.get(10)?,
        bytes_in: row.get::<_, i64>(11)?.max(0) as u64,
        bytes_out: row.get::<_, i64>(12)?.max(0) as u64,
        facts: row
            .get::<_, Option<String>>(13)?
            .and_then(|facts| serde_json::from_str(&facts).ok()),
    })
}

pub fn recent_events(
    mail_root: &Path,
    limit: usize,
    message_id: Option<&str>,
) -> Result<Vec<TrackingEvent>> {
    let Some(connection) = open_to_read(mail_root)? else {
        return Ok(Vec::new());
    };
    let columns = event_columns(&connection)?;
    let limit = i64::try_from(limit.min(10_000)).unwrap_or(10_000);
    let filter = if message_id.is_some() {
        "WHERE message_id = ?1"
    } else {
        ""
    };
    let mut statement = connection.prepare(&format!(
        "SELECT {columns} FROM events {filter} ORDER BY id DESC LIMIT ?2"
    ))?;
    let rows = statement.query_map(params![message_id, limit], event_from_row)?;
    let mut events = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    events.reverse();
    Ok(events)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn events_are_persisted_and_published_over_unix_datagrams() {
        let temporary = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(temporary.path(), "smtpd").unwrap();
        let watch_dir = watcher_directory(temporary.path());
        let watcher_path = watch_dir.join("watch-test.sock");
        let watcher = UnixDatagram::bind(&watcher_path).unwrap();
        watcher
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        watcher
            .send_to(
                watcher_path.to_string_lossy().as_bytes(),
                service_socket_path(temporary.path(), "smtpd"),
            )
            .unwrap();
        let mut buffer = [0_u8; MAX_DATAGRAM_BYTES];
        let length = watcher.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], b"{\"subscribed\":true}");

        let mut event = TrackingEvent::new("smtpd", "conn-1", "inbound", "command", "mail");
        event.message_id = Some("msg-1".to_string());
        event.peer_addr = Some("192.0.2.1:25".to_string());
        event.detail = Some("MAIL FROM:<sender@example.test>\r\ninjected".to_string());
        event.bytes_in = 42;
        assert!(hub.emit(event.clone()));

        let length = watcher.recv(&mut buffer).unwrap();
        let live: TrackingEvent = serde_json::from_slice(&buffer[..length]).unwrap();
        assert_eq!(live.message_id.as_deref(), Some("msg-1"));
        assert_eq!(
            live.detail.as_deref(),
            Some("MAIL FROM:<sender@example.test>  injected")
        );

        let persisted = recent_events(temporary.path(), 10, Some("msg-1")).unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0], live);
    }

    #[test]
    fn long_mail_root_falls_back_to_short_socket_directory() {
        let temporary = tempfile::tempdir().unwrap();
        let mail_root = temporary
            .path()
            .join("a-rather-long-scratch-directory-name-used-by-e2e-runs")
            .join("another-deeply-nested-component-to-exceed-sun-path")
            .join("mail");
        assert!(
            mail_root
                .join("_runtime/events/smtpd.sock")
                .as_os_str()
                .len()
                > 108
        );

        let hub = TrackingHub::start(&mail_root, "smtpd").unwrap();
        let socket_dir = socket_runtime_directory(&mail_root);
        let service_path = service_socket_path(&mail_root, "smtpd");
        assert!(!socket_dir.starts_with(&mail_root));
        assert!(service_path.starts_with(&socket_dir));
        assert!(service_path.as_os_str().len() <= MAX_SOCKET_PATH_BYTES);
        // Another spelling of the same root resolves to the same sockets.
        let respelled = mail_root.join("..").join("mail");
        assert_eq!(service_socket_path(&respelled, "smtpd"), service_path);

        let watcher_path =
            watcher_directory(&mail_root).join(format!("watch-{}-{:x}.sock", u32::MAX, u32::MAX));
        assert!(watcher_path.as_os_str().len() <= MAX_SOCKET_PATH_BYTES);
        let watcher = UnixDatagram::bind(&watcher_path).unwrap();
        watcher
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        watcher
            .send_to(watcher_path.to_string_lossy().as_bytes(), &service_path)
            .unwrap();
        let mut buffer = [0_u8; MAX_DATAGRAM_BYTES];
        let length = watcher.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], b"{\"subscribed\":true}");

        assert!(hub.emit(TrackingEvent::new(
            "smtpd",
            "conn-long",
            "inbound",
            "command",
            "helo"
        )));
        let length = watcher.recv(&mut buffer).unwrap();
        let live: TrackingEvent = serde_json::from_slice(&buffer[..length]).unwrap();
        assert_eq!(live.connection_id, "conn-long");

        drop(watcher);
        drop(hub);
        let _ = std::fs::remove_dir_all(socket_dir);
    }

    #[test]
    fn short_mail_root_keeps_sockets_under_runtime() {
        let temporary = tempfile::tempdir().unwrap();
        assert_eq!(
            socket_runtime_directory(temporary.path()),
            temporary.path().join("_runtime")
        );
    }

    #[test]
    fn event_details_are_utf8_safely_bounded() {
        let mut event = TrackingEvent::new("smtpd", "conn", "inbound", "reply", "data");
        event.detail = Some("€".repeat(MAX_EVENT_DETAIL_BYTES));
        let event = event.sanitize();

        assert!(event.detail.unwrap().len() <= MAX_EVENT_DETAIL_BYTES);
    }

    /// A hub for `service` whose database somebody else keeps locked.
    fn locked(root: &Path) -> Connection {
        std::fs::create_dir_all(root.join("_tracking")).unwrap();
        let other = Connection::open(tracking_db_path(root)).unwrap();
        other
            .execute_batch("PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;")
            .unwrap();
        other
    }

    fn until(what: &str, mut is_so: impl FnMut() -> bool) {
        let started = Instant::now();
        while !is_so() {
            assert!(started.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_service_starts_and_keeps_events_while_the_history_is_locked() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let other = locked(root);
        let started = Instant::now();
        let smtpd = TrackingHub::start(root, "smtpd").unwrap();
        let outbound = TrackingHub::start(root, "outbound").unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        for number in 0..500 {
            let id = format!("m{number}");
            assert!(smtpd.emit(TrackingEvent::about(
                "smtpd",
                id,
                "message",
                "stored",
                Facts::of("a@example.com", message_trace::Outcome::Delivered),
            )));
        }
        // Longer than one attempt takes.
        std::thread::sleep(BUSY_TIMEOUT + Duration::from_millis(500));
        assert!(recent_events(root, 10, None).unwrap().is_empty());
        other.execute_batch("COMMIT").unwrap();
        until("all are written", || {
            recent_events(root, 1_000, None).unwrap().len() == 500
        });
        let coverage = message_trace::coverage(root).unwrap();
        // They were searchable from the start, not from the end of the lock.
        assert!(coverage.searchable_since_ms <= coverage.oldest_ms);
        drop((smtpd, outbound));
    }

    #[test]
    fn a_start_writes_nothing_to_a_history_that_is_ready() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        drop(TrackingHub::start(root, "smtpd").unwrap());
        let path = tracking_db_path(root);
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut store = Store::new("smtpd", path);
        store.connection(Duration::ZERO).unwrap();
        other.execute_batch("COMMIT").unwrap();
    }

    fn taken(number: usize) -> TrackingEvent {
        let facts = Facts::of("a@example.com", message_trace::Outcome::Delivered);
        TrackingEvent::about("smtpd", format!("m{number}"), "message", "stored", facts)
    }

    /// Overwrite the first page of a table, as a bad disk does.
    fn damage(root: &Path, table: &str) {
        use std::io::{Seek, SeekFrom, Write};
        let path = tracking_db_path(root);
        let connection = Connection::open(&path).unwrap();
        let (page, size): (u64, u64) = connection
            .query_row(
                "SELECT rootpage, (SELECT page_size FROM pragma_page_size) FROM sqlite_master WHERE name = ?1",
                [table],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )
            .unwrap();
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        drop(connection);
        let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.seek(SeekFrom::Start((page - 1) * size)).unwrap();
        file.write_all(&vec![0xa5; size as usize]).unwrap();
    }

    #[test]
    fn a_service_starts_whatever_is_wrong_with_the_history() {
        use std::os::unix::fs::PermissionsExt;
        let ready = |root: &Path| {
            let hub = TrackingHub::start(root, "smtpd").unwrap();
            assert!(hub.emit(taken(0)));
            assert_eq!(hub.write_all(Duration::from_secs(20)), 0);
        };
        let set_mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        type Step<'a> = &'a (dyn Fn(&Path) + Sync);
        let set_aside = |root: &Path| {
            std::fs::rename(root.join("_tracking"), root.join("aside")).unwrap();
        };
        let cases: [(&str, Step<'_>, Step<'_>); 6] = [
            (
                "damaged before the update",
                &|root| {
                    ready(root);
                    damage(root, "events");
                    let connection = Connection::open(tracking_db_path(root)).unwrap();
                    connection.pragma_update(None, "user_version", 0).unwrap();
                },
                &set_aside,
            ),
            (
                "damaged events",
                &|root| {
                    ready(root);
                    damage(root, "events");
                },
                &set_aside,
            ),
            (
                "damaged marker",
                &|root| {
                    ready(root);
                    damage(root, "message_search");
                },
                &set_aside,
            ),
            (
                "no database",
                &|root| {
                    std::fs::create_dir(root.join("_tracking")).unwrap();
                    std::fs::write(tracking_db_path(root), "x".repeat(10_000)).unwrap();
                },
                &set_aside,
            ),
            (
                "a file in the place of the directory",
                &|root| std::fs::write(root.join("_tracking"), "").unwrap(),
                &set_aside,
            ),
            (
                "read-only",
                &|root| {
                    std::fs::create_dir(root.join("_tracking")).unwrap();
                    set_mode(&root.join("_tracking"), 0o555);
                },
                &|root| set_mode(&root.join("_tracking"), 0o755),
            ),
        ];
        std::thread::scope(|scope| {
            for (name, break_it, repair) in &cases {
                scope.spawn(move || {
                    let temporary = tempfile::tempdir().unwrap();
                    let root = temporary.path();
                    break_it(root);
                    let started = Instant::now();
                    let hub =
                        TrackingHub::start_with_config(root, "smtpd", TrackingConfig::default());
                    assert!(started.elapsed() < Duration::from_secs(1), "{name}");
                    assert!(hub.emit(taken(1)));
                    std::thread::sleep(Duration::from_millis(500));
                    repair(root);
                    until(name, || {
                        hub.emit(taken(2));
                        std::thread::sleep(Duration::from_millis(200));
                        recent_events(root, 5, Some("m2")).is_ok_and(|events| !events.is_empty())
                    });
                    assert_eq!(hub.write_all(Duration::from_secs(20)), 0, "{name}");
                });
            }
        });
    }

    #[test]
    fn a_service_starts_without_a_place_for_its_socket() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(root.join("_runtime"), "").unwrap();
        assert!(TrackingHub::start(root, "outbound").is_err());
        let hub = TrackingHub::start_with_config(root, "smtpd", TrackingConfig::default());
        assert!(hub.emit(taken(1)));
        assert_eq!(hub.write_all(Duration::from_secs(20)), 0);
        assert_eq!(recent_events(root, 5, None).unwrap().len(), 1);
    }

    #[test]
    fn a_service_that_ends_writes_what_is_waiting_or_says_how_much_is_lost() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let hub = TrackingHub::start(root, "smtpd").unwrap();
        let other = locked(root);
        for number in 0..40 {
            assert!(hub.emit(taken(number)));
        }
        assert_eq!(hub.write_all(Duration::from_millis(300)), 40);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            other.execute_batch("COMMIT").unwrap();
        });
        assert_eq!(hub.write_all(Duration::from_secs(20)), 0);
        assert_eq!(recent_events(root, 100, None).unwrap().len(), 40);
        release.join().unwrap();

        // What was held back of a flood is counted by then.
        for number in 0..60 {
            let mut event = TrackingEvent::new(
                "smtpd",
                format!("c{number}"),
                "inbound",
                "message",
                "recipient_refused",
            );
            event.message_id = Some(format!("refused{number}"));
            event.peer_addr = Some("192.0.2.9:25".to_string());
            assert!(hub.emit(event));
        }
        assert_eq!(hub.write_all(Duration::from_secs(20)), 0);
        let connection = open_to_read(root).unwrap().unwrap();
        let counted: i64 = connection
            .query_row("SELECT SUM(attempts) FROM counted_refusals", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(counted, 10);

        // Waiting is of no use without a database that works.
        let nowhere = tempfile::tempdir().unwrap();
        std::fs::write(nowhere.path().join("_tracking"), "").unwrap();
        let hub =
            TrackingHub::start_with_config(nowhere.path(), "smtpd", TrackingConfig::default());
        for number in 0..300 {
            assert!(hub.emit(taken(number)));
        }
        let started = Instant::now();
        assert_eq!(hub.write_all(Duration::from_secs(20)), 300);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn what_an_administrator_does_is_written_once_that_is_possible() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        drop(TrackingHub::start(root, "smtpd").unwrap());
        let other = locked(root);
        let event =
            |id: &str| TrackingEvent::about("admin", id, "admin", "retry", Facts::default());
        let error = record_within(root, vec![event("cli")], Duration::from_millis(50)).unwrap_err();
        assert!(is_busy(&error), "{error:#}");
        note(root, event("console"));
        assert!(!finish_notes(Duration::from_millis(50)));
        std::thread::sleep(BUSY_TIMEOUT + Duration::from_millis(500));
        other.execute_batch("COMMIT").unwrap();
        assert!(finish_notes(Duration::from_secs(20)));
        assert_eq!(recent_events(root, 5, Some("console")).unwrap().len(), 1);
        record(root, vec![event("cli")]).unwrap();
        assert_eq!(recent_events(root, 5, Some("cli")).unwrap().len(), 1);
    }

    #[test]
    fn a_flood_of_refusals_is_counted_and_leaves_the_history_of_mail_alone() {
        use message_trace::Outcome;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let config = TrackingConfig {
            max_events: 40,
            max_refused_events: 60,
            ..Default::default()
        };
        let hub = TrackingHub::start(root, "smtpd").unwrap();
        let at = now_millis() - now_millis().rem_euclid(60 * 60 * 1_000);
        for number in 0..10 {
            let mut event = TrackingEvent::about(
                "smtpd",
                format!("mail{number}"),
                "message",
                "stored",
                Facts::of("a@example.com", Outcome::Delivered),
            );
            event.timestamp_ms = at;
            assert!(hub.emit(event));
        }
        for number in 0..700 {
            let id = format!("refused{number}");
            let connection = format!("c{number}");
            let event = |message: Option<&str>, kind: &str, phase: &str| {
                let mut event = TrackingEvent::new("smtpd", &connection, "inbound", kind, phase);
                event.message_id = message.map(str::to_string);
                event.peer_addr = Some(format!("192.0.2.9:{}", 10_000 + number));
                event.timestamp_ms = at;
                event
            };
            let mut refusal = event(Some(&id), "message", "recipient_refused");
            refusal.facts = Some(Box::new(Facts::of("no@example.com", Outcome::Refused)));
            for event in [
                event(None, "connection", "connected"),
                event(Some(&id), "command", "mail"),
                refusal,
                event(None, "connection", "disconnected"),
            ] {
                assert!(hub.emit(event));
            }
        }
        let connection = open_to_read(root).unwrap().unwrap();
        let count =
            |sql: &str| -> i64 { connection.query_row(sql, [], |row| row.get(0)).unwrap_or(0) };
        until("refusals are counted", || {
            count("SELECT attempts FROM counted_refusals") == 650
        });
        let search = |outcome| {
            let search = message_trace::Search {
                outcome,
                limit: 100,
                ..Default::default()
            };
            message_trace::search(root, &search).unwrap()
        };
        assert_eq!(search(Some(Outcome::Delivered)).messages.len(), 10);
        let refused = search(Some(Outcome::Refused));
        assert_eq!(refused.counted[0].address, "192.0.2.9");
        assert_eq!(refused.counted[0].attempts, 650);

        // Of those kept one by one, the oldest go; the mail stays.
        let mut pruner = Pruner::new("smtpd");
        while matches!(pruner.step(&connection, config).unwrap(), Pruned::Some(_)) {}
        assert_eq!(search(Some(Outcome::Delivered)).messages.len(), 10);
        assert_eq!(
            count("SELECT COALESCE(SUM(events), 0) FROM untaken_events"),
            60
        );
        assert_eq!(count("SELECT COUNT(*) FROM events"), 70);
        let refused = search(Some(Outcome::Refused)).messages;
        assert_eq!(refused.len(), 15);
        assert_eq!(refused[0].id, "refused49");
    }
}
