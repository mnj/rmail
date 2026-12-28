use anyhow::{Context, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, watch};

/// Most verbose level that is written: 0 error, 1 warn, 2 info, 3 debug.
static LOG_THRESHOLD: AtomicU8 = AtomicU8::new(2);

fn level_rank(level: &str) -> u8 {
    match level {
        "error" => 0,
        "warn" => 1,
        "debug" | "trace" => 3,
        _ => 2,
    }
}

/// The whole `main` of a service: run `service` on a runtime of its own, and
/// note in the log what ended it.
///
/// Before anything else, a SIGHUP is kept from ending it. That signal asks for
/// a reload, and may come when the service has not set up its own yet, or has
/// nothing to reload.
pub fn serve(service: impl Future<Output = Result<()>>) -> Result<()> {
    // SAFETY: only changes what this process does with the signal, and no
    // other thread runs yet.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?
        .block_on(async {
            // Once tokio handles a signal, its default action never comes
            // back. Unlike one that is ignored, programs that the service
            // starts do not inherit that.
            #[cfg(unix)]
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .map(drop)
                .context("installing the SIGHUP handler")?;
            crate::logfile::record_exit(service.await)
        })
}

/// Apply `global.log_level` (error, warn, info or debug; default info).
pub fn set_log_level(level: Option<&str>) {
    LOG_THRESHOLD.store(level.map_or(2, level_rank), Ordering::Relaxed);
}

pub fn log_enabled(level: &str) -> bool {
    level_rank(level) <= LOG_THRESHOLD.load(Ordering::Relaxed)
}

pub fn structured_log(level: &str, component: &str, event: &str, fields: serde_json::Value) {
    if !log_enabled(level) {
        return;
    }
    let encoded = structured_log_value(level, component, event, fields).to_string();
    crate::logfile::write(level, &encoded);
}

pub(crate) fn structured_log_value(
    level: &str,
    component: &str,
    event: &str,
    fields: serde_json::Value,
) -> serde_json::Value {
    let timestamp_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    serde_json::json!({
        "timestamp_unix_ms": timestamp_unix_ms,
        "level": level,
        "component": component,
        "event": event,
        "fields": fields,
    })
}

#[macro_export]
macro_rules! structured_log {
    ($level:expr, $component:expr, $event:expr, $fields:tt) => {
        $crate::runtime::structured_log(
            $level,
            $component,
            $event,
            $crate::serde_json::json!($fields),
        )
    };
}

#[derive(Clone)]
pub struct GracefulShutdown {
    signal: watch::Sender<bool>,
    sessions: Arc<SessionState>,
}

struct SessionState {
    active: AtomicUsize,
    idle: Notify,
}

pub struct SessionGuard {
    sessions: Arc<SessionState>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if self.sessions.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.sessions.idle.notify_waiters();
        }
    }
}

impl Default for GracefulShutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl GracefulShutdown {
    pub fn new() -> Self {
        let (signal, _) = watch::channel(false);
        Self {
            signal,
            sessions: Arc::new(SessionState {
                active: AtomicUsize::new(0),
                idle: Notify::new(),
            }),
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.signal.subscribe()
    }

    pub fn request(&self) {
        self.signal.send_replace(true);
    }

    pub fn start_session(&self) -> SessionGuard {
        self.sessions.active.fetch_add(1, Ordering::AcqRel);
        SessionGuard {
            sessions: self.sessions.clone(),
        }
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.active.load(Ordering::Acquire)
    }

    pub async fn wait_for_sessions(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.sessions.idle.notified();
                if self.active_sessions() == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

/// Handle SIGTERM and Ctrl-C from this call on, which end the process at once
/// before it. Wait for one of them with what it returns. A service calls this
/// before it says that it is ready.
pub fn shutdown_signal() -> Result<impl Future<Output = Result<()>>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing the SIGTERM handler")?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("waiting for Ctrl-C")?,
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c()
            .await
            .context("waiting for Ctrl-C")?;
        Ok(())
    })
}
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

pub fn delivered_count_path(mail_root: &Path) -> PathBuf {
    mail_root.join("_metrics").join("delivered.count")
}

pub fn prometheus_snapshot_path(mail_root: &Path, component: &str) -> PathBuf {
    mail_root
        .join("_metrics")
        .join(format!("{}.prom", component))
}

/// The secret webmail presents to the local submission service to send as
/// its signed-in user (SASL `X-RMAIL-WEBMAIL`, loopback only).
pub fn webmail_submission_key_path(mail_root: &Path) -> PathBuf {
    mail_root.join("run").join("webmail-submission.key")
}

/// The webmail submission secret, created (owner-only, 0600) when missing.
pub fn webmail_submission_key(mail_root: &Path) -> Result<String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = webmail_submission_key_path(mail_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    if !path.exists() {
        // Written under another name first: whoever finds the key finds all
        // of it, and of several at once one makes it.
        let new = path.with_extension(format!("{:016x}", rand::random::<u64>()));
        let key: String = (0..32)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();
        let made = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)
            .and_then(|mut file| {
                file.write_all(key.as_bytes())?;
                file.sync_all()?;
                std::fs::hard_link(&new, &path)
            });
        let _ = std::fs::remove_file(&new);
        match made {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(error).with_context(|| format!("creating {}", path.display()));
            }
            _ => {}
        }
    }
    let key =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let key = key.trim().to_string();
    if key.len() < 32 {
        anyhow::bail!("{} is too short", path.display());
    }
    Ok(key)
}

/// Byte-wise comparison whose time does not depend on where inputs differ.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::{GracefulShutdown, structured_log_value};
    use std::time::Duration;

    #[test]
    fn everyone_gets_the_same_submission_key_from_the_start() {
        for _ in 0..20 {
            let root = tempfile::tempdir().unwrap();
            let start = std::sync::Barrier::new(8);
            let keys: std::collections::HashSet<String> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            super::webmail_submission_key(root.path()).unwrap()
                        })
                    })
                    .collect();
                threads
                    .into_iter()
                    .map(|thread| thread.join().unwrap())
                    .collect()
            });
            assert_eq!(keys.len(), 1);
            let files = std::fs::read_dir(root.path().join("run")).unwrap();
            assert_eq!(files.count(), 1);
        }
    }

    #[tokio::test]
    async fn shutdown_signal_and_session_drain_are_coordinated() {
        let shutdown = GracefulShutdown::new();
        let mut signal = shutdown.subscribe();
        let first = shutdown.start_session();
        let second = shutdown.start_session();
        assert_eq!(shutdown.active_sessions(), 2);

        shutdown.request();
        signal.changed().await.unwrap();
        assert!(*signal.borrow());
        drop(first);
        assert!(!shutdown.wait_for_sessions(Duration::from_millis(5)).await);
        drop(second);
        assert!(shutdown.wait_for_sessions(Duration::from_millis(50)).await);
    }

    #[test]
    fn structured_events_have_stable_machine_readable_context() {
        let event = structured_log_value(
            "warn",
            "outbound",
            "delivery_failed",
            serde_json::json!({"connection_id": "c-1", "message_id": "m-1"}),
        );
        assert_eq!(event["level"], "warn");
        assert_eq!(event["component"], "outbound");
        assert_eq!(event["event"], "delivery_failed");
        assert_eq!(event["fields"]["connection_id"], "c-1");
        assert_eq!(event["fields"]["message_id"], "m-1");
        assert!(event["timestamp_unix_ms"].as_u64().is_some());
    }
}
