use crate::config::TrackingConfig;
use crate::message_trace::{self, Facts};
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EVENT_QUEUE_CAPACITY: usize = 8_192;
const MAX_EVENT_DETAIL_BYTES: usize = 2_048;
const MAX_DATAGRAM_BYTES: usize = 16 * 1024;
/// Events written in one transaction. A burst costs one commit instead of
/// one for each event, and other writers never wait long.
const MAX_BATCH: usize = 256;
/// How often a batch is tried when the database is locked for longer than
/// [`BUSY_TIMEOUT`]. More events wait in the queue meanwhile.
const WRITE_ATTEMPTS: usize = 3;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// The pause between two steps of removing old events.
const PRUNE_PAUSE: Duration = Duration::from_millis(100);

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

pub struct TrackingHub {
    sender: SyncSender<TrackingEvent>,
}

impl TrackingHub {
    #[cfg(unix)]
    pub fn start(mail_root: &Path, service: &str) -> Result<Self> {
        Self::start_with_config(mail_root, service, TrackingConfig::default())
    }

    #[cfg(unix)]
    pub fn start_with_config(
        mail_root: &Path,
        service: &str,
        config: TrackingConfig,
    ) -> Result<Self> {
        use std::os::unix::net::UnixDatagram;

        let db_path = tracking_db_path(mail_root);
        let (runtime_dir, fallback) = ensure_socket_runtime_directory(mail_root)?;
        let socket_path = runtime_dir.join("events").join(format!("{service}.sock"));
        let watch_dir = runtime_dir.join("watch");
        if fallback {
            crate::structured_log!("info", "tracking", "socket_path_fallback", {
                "service": service,
                "mail_root": mail_root.display().to_string(),
                "preferred": mail_root.join("_runtime").display().to_string(),
                "socket_dir": runtime_dir.display().to_string(),
                "max_socket_path_bytes": MAX_SOCKET_PATH_BYTES,
            });
        }
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(&socket_path);
        let receives_mail = service == "smtpd";

        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name(format!("rmail-events-{service}"))
            .spawn(move || {
                let initialization = (|| -> Result<(Connection, UnixDatagram)> {
                    let connection = open_tracking_db(&db_path)?;
                    if receives_mail {
                        message_trace::searchable_from_now(&connection)?;
                    }
                    let socket = UnixDatagram::bind(&socket_path).with_context(|| {
                        format!("binding event socket {}", socket_path.display())
                    })?;
                    socket.set_nonblocking(true)?;
                    Ok((connection, socket))
                })();
                let (connection, socket) = match initialization {
                    Ok(state) => {
                        let _ = ready_sender.send(Ok(()));
                        state
                    }
                    Err(error) => {
                        let _ = ready_sender.send(Err(error.to_string()));
                        return;
                    }
                };
                run_event_loop(connection, socket, receiver, &watch_dir, config);
                let _ = std::fs::remove_file(socket_path);
            })
            .context("spawning event publisher")?;
        ready_receiver
            .recv()
            .context("waiting for event publisher startup")?
            .map_err(anyhow::Error::msg)?;
        Ok(Self { sender })
    }

    pub fn emit(&self, event: TrackingEvent) -> bool {
        let accepted = self.sender.try_send(event.sanitize()).is_ok();
        if !accepted {
            crate::metrics::inc_tracking_events_dropped();
        }
        accepted
    }
}

#[cfg(unix)]
fn run_event_loop(
    connection: Connection,
    socket: std::os::unix::net::UnixDatagram,
    receiver: mpsc::Receiver<TrackingEvent>,
    watch_dir: &Path,
    config: TrackingConfig,
) {
    let mut subscribers = HashSet::<PathBuf>::new();
    let mut subscribe_buffer = [0_u8; 4096];
    let prune_interval = Duration::from_secs(config.prune_interval_seconds.max(60));
    let mut next_prune = std::time::Instant::now();
    loop {
        while let Ok(length) = socket.recv(&mut subscribe_buffer) {
            if let Ok(path) = std::str::from_utf8(&subscribe_buffer[..length]) {
                let path = PathBuf::from(path);
                if valid_watcher_path(&path, watch_dir) {
                    subscribers.insert(path.clone());
                    let _ = socket.send_to(b"{\"subscribed\":true}", path);
                }
            }
        }

        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(first) => {
                let batch = batch_from(first, &receiver);
                if persist(&connection, &batch) {
                    for event in &batch {
                        publish(&socket, &mut subscribers, event);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if std::time::Instant::now() >= next_prune {
            // One step at a time: events that arrive meanwhile are written
            // between two of them, and other services get their turn.
            let more = prune_tracking_events(&connection, config).unwrap_or_else(|error| {
                crate::structured_log!("warn", "tracking", "prune_failed", { "error": error.to_string() });
                0
            }) > 0;
            next_prune =
                std::time::Instant::now() + if more { PRUNE_PAUSE } else { prune_interval };
        }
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

pub(crate) fn open_tracking_db(path: &Path) -> Result<Connection> {
    let connection = Connection::open(path)?;
    crate::db::restrict_permissions_or_warn(path);
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS events (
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
    message_trace::migrate(&connection)?;
    Ok(connection)
}

/// The history, if this server has one. For readers and for events from
/// outside the services: they do not create it.
pub(crate) fn open_existing(mail_root: &Path) -> Result<Option<Connection>> {
    let path = tracking_db_path(mail_root);
    if !path
        .try_exists()
        .with_context(|| format!("opening {}", path.display()))?
    {
        return Ok(None);
    }
    open_tracking_db(&path).map(Some)
}

/// One step of removing what is too old or too much. Returns how many events
/// and messages went; zero when nothing is left to remove.
fn prune_tracking_events(connection: &Connection, config: TrackingConfig) -> Result<usize> {
    let batch = i64::from(config.prune_batch_size.max(1));
    let transaction = connection.unchecked_transaction()?;
    let mut removed = 0;
    if config.retention_days != 0 {
        let cutoff = now_millis()
            .saturating_sub(i64::from(config.retention_days).saturating_mul(24 * 60 * 60 * 1_000));
        removed += transaction.execute(
            "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE timestamp_ms < ?1 ORDER BY timestamp_ms, id LIMIT ?2)",
            params![cutoff, batch],
        )?;
    }
    if config.max_events != 0 {
        // Events leave in the order they came, so the ids have no gaps worth
        // mentioning, and counting millions of rows is not needed.
        let count: i64 = transaction.query_row(
            "SELECT COALESCE((SELECT MAX(id) FROM events) - (SELECT MIN(id) FROM events) + 1, 0)",
            [],
            |row| row.get(0),
        )?;
        let excess = count.saturating_sub(i64::try_from(config.max_events).unwrap_or(i64::MAX));
        if excess > 0 {
            removed += transaction.execute(
                "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT ?1)",
                [excess.min(batch)],
            )?;
        }
    }
    removed += message_trace::prune(&transaction, batch)?;
    transaction.commit()?;
    Ok(removed)
}

/// Write `events` in one transaction. False when they are lost.
fn persist(connection: &Connection, events: &[TrackingEvent]) -> bool {
    let mut attempt = 1;
    let error = loop {
        match write_events(connection, events) {
            Ok(()) => return true,
            Err(error)
                if attempt < WRITE_ATTEMPTS
                    && error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) =>
            {
                attempt += 1;
            }
            Err(error) => break error,
        }
    };
    for _ in events {
        crate::metrics::inc_tracking_events_dropped();
    }
    crate::structured_log!("warn", "tracking", "event_dropped", { "events": events.len(), "error": error.to_string() });
    false
}

fn write_events(connection: &Connection, events: &[TrackingEvent]) -> rusqlite::Result<()> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    let mut insert = transaction.prepare_cached(
        "INSERT INTO events(timestamp_ms, service, connection_id, message_id, direction, kind, phase, peer_addr, local_addr, detail, smtp_code, bytes_in, bytes_out, facts)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    for event in events {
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
            event
                .facts
                .as_ref()
                .and_then(|facts| serde_json::to_string(facts).ok()),
        ])?;
        message_trace::apply(&transaction, event)?;
    }
    drop(insert);
    transaction.commit()
}

#[cfg(unix)]
fn publish(
    socket: &std::os::unix::net::UnixDatagram,
    subscribers: &mut HashSet<PathBuf>,
    event: &TrackingEvent,
) {
    if subscribers.is_empty() {
        return;
    }
    let Ok(serialized) = serde_json::to_vec(event) else {
        return;
    };
    if serialized.len() > MAX_DATAGRAM_BYTES {
        return;
    }
    subscribers.retain(|subscriber| socket.send_to(&serialized, subscriber).is_ok());
}

/// Add events to the history of `mail_root` and wait until they are written:
/// for the commands and pages of an administrator, never on the way of a
/// message. Without a history there is nothing to add to.
pub fn record(mail_root: &Path, events: Vec<TrackingEvent>) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let Some(connection) = open_existing(mail_root)? else {
        return Ok(());
    };
    connection.busy_timeout(Duration::from_secs(1))?;
    let events: Vec<_> = events.into_iter().map(TrackingEvent::sanitize).collect();
    write_events(&connection, &events).context("writing the message history")
}

/// Like [`TrackingHub::emit`] for code without a hub at hand. A thread of its
/// own writes the event, so this never waits; when too many are waiting, the
/// event is dropped and counted.
pub fn note(mail_root: &Path, event: TrackingEvent) {
    type Note = (PathBuf, TrackingEvent);
    static NOTES: OnceLock<Option<SyncSender<Note>>> = OnceLock::new();
    let sender = NOTES.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel::<Note>(EVENT_QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("rmail-notes".to_string())
            .spawn(move || {
                while let Ok(first) = receiver.recv() {
                    let mut by_root = HashMap::<PathBuf, Vec<TrackingEvent>>::new();
                    for (root, event) in
                        std::iter::once(first).chain(receiver.try_iter().take(MAX_BATCH - 1))
                    {
                        by_root.entry(root).or_default().push(event);
                    }
                    for (root, events) in by_root {
                        match open_existing(&root) {
                            Ok(Some(connection)) => {
                                persist(&connection, &events);
                            }
                            Ok(None) => {}
                            Err(error) => {
                                for _ in &events {
                                    crate::metrics::inc_tracking_events_dropped();
                                }
                                crate::structured_log!("warn", "tracking", "event_dropped", { "events": events.len(), "error": format!("{error:#}") });
                            }
                        }
                    }
                }
            })
            .ok()
            .map(|_| sender)
    });
    let accepted = sender.as_ref().is_some_and(|sender| {
        sender
            .try_send((mail_root.to_path_buf(), event.sanitize()))
            .is_ok()
    });
    if !accepted {
        crate::metrics::inc_tracking_events_dropped();
    }
}

/// The columns [`event_from_row`] reads.
pub(crate) const EVENT_COLUMNS: &str = "timestamp_ms, service, connection_id, message_id, direction, kind, phase, peer_addr, local_addr, detail, smtp_code, bytes_in, bytes_out, facts";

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
    let connection = open_tracking_db(&tracking_db_path(mail_root))?;
    let limit = i64::try_from(limit.min(10_000)).unwrap_or(10_000);
    let filter = if message_id.is_some() {
        "WHERE message_id = ?1"
    } else {
        ""
    };
    let mut statement = connection.prepare(&format!(
        "SELECT {EVENT_COLUMNS} FROM events {filter} ORDER BY id DESC LIMIT ?2"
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

    #[test]
    fn retention_prunes_old_and_excess_events_in_bounded_batches() {
        let temporary = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temporary.path().join("_tracking")).unwrap();
        let connection = open_tracking_db(&tracking_db_path(temporary.path())).unwrap();
        let insert = |timestamp_ms: i64| {
            connection.execute(
                "INSERT INTO events(timestamp_ms, service, connection_id, direction, kind, phase, bytes_in, bytes_out)
                 VALUES(?1, 'smtpd', 'connection', 'inbound', 'reply', 'smtp_reply', 0, 0)",
                [timestamp_ms],
            ).unwrap();
        };
        insert(now_millis() - 3 * 24 * 60 * 60 * 1_000);
        insert(now_millis() - 2 * 24 * 60 * 60 * 1_000);
        insert(now_millis());
        let age_config = TrackingConfig {
            retention_days: 1,
            max_events: 0,
            prune_interval_seconds: 60,
            prune_batch_size: 1,
        };
        assert_eq!(prune_tracking_events(&connection, age_config).unwrap(), 1);
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM events", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(prune_tracking_events(&connection, age_config).unwrap(), 1);
        assert_eq!(prune_tracking_events(&connection, age_config).unwrap(), 0);

        for _ in 0..5 {
            insert(now_millis());
        }
        let count_config = TrackingConfig {
            retention_days: 0,
            max_events: 2,
            prune_interval_seconds: 60,
            prune_batch_size: 2,
        };
        assert_eq!(prune_tracking_events(&connection, count_config).unwrap(), 2);
        assert_eq!(prune_tracking_events(&connection, count_config).unwrap(), 2);
        assert_eq!(prune_tracking_events(&connection, count_config).unwrap(), 0);
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM events", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
