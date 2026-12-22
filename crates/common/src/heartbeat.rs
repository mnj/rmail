//! Whether each daemon is alive.
//!
//! Every daemon rewrites one small file, `<mail_root>/run/heartbeat/<service>.json`,
//! every [`INTERVAL`]. Files rather than a database row, so that a busy
//! database gets no extra writers; they are not synced to disk either, since
//! nothing needs them after a crash.
//!
//! Age is measured on the monotonic clock, which every process on a machine
//! shares. Setting the wall clock does not move it and it stands still while
//! the machine is suspended, so neither makes a running daemon look dead. It
//! restarts at boot, which the kernel's boot ID tells apart.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const INTERVAL: Duration = Duration::from_secs(20);
/// Age at which a daemon counts as stopped: a few missed beats, so that a
/// stalled disk or an overloaded machine does not raise an alarm by itself.
pub const STALE_AFTER: Duration = Duration::from_secs(90);
/// The same for a daemon on another machine that shares the mail root. Only
/// the wall clocks can be compared then, and they may differ.
const REMOTE_STALE_AFTER: Duration = Duration::from_secs(5 * 60);

/// A moment on this machine, as far as another process can compare it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Moment {
    host: String,
    boot: String,
    monotonic: u64,
    unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Beat {
    pid: u32,
    host: String,
    boot: String,
    /// Seconds on the monotonic clock.
    monotonic: u64,
    /// Unix seconds: when to say it was last seen.
    unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Stopped,
    /// It never wrote a heartbeat: it was not started, or last by a version
    /// that had none.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub state: State,
    /// Unix seconds of the last heartbeat.
    pub last_seen: Option<i64>,
    pub pid: Option<u32>,
}

fn path(mail_root: &Path, service: &str) -> PathBuf {
    mail_root
        .join("run")
        .join("heartbeat")
        .join(format!("{service}.json"))
}

fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// CLOCK_MONOTONIC, which `Instant` hides, in seconds.
fn monotonic_seconds() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid, writable timespec for the whole call.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    if result == 0 {
        u64::try_from(time.tv_sec).unwrap_or(0)
    } else {
        0
    }
}

fn this_moment() -> Moment {
    Moment {
        host: read_trimmed("/proc/sys/kernel/hostname"),
        boot: read_trimmed("/proc/sys/kernel/random/boot_id"),
        monotonic: monotonic_seconds(),
        unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    }
}

/// Record that `service` is alive now.
pub fn beat(mail_root: &Path, service: &str) -> Result<()> {
    let now = this_moment();
    let path = path(mail_root, service);
    let beat = Beat {
        pid: std::process::id(),
        host: now.host,
        boot: now.boot,
        monotonic: now.monotonic,
        unix: now.unix,
    };
    let encoded = serde_json::to_vec(&beat)?;
    // Written aside and renamed, so a reader never finds half a heartbeat.
    let temporary = path.with_extension("tmp");
    if let Err(error) = std::fs::write(&temporary, &encoded) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).with_context(|| format!("writing {}", temporary.display()));
        }
        std::fs::create_dir_all(path.parent().expect("heartbeats have a directory"))?;
        std::fs::write(&temporary, &encoded)
            .with_context(|| format!("writing {}", temporary.display()))?;
    }
    std::fs::rename(&temporary, &path).with_context(|| format!("writing {}", path.display()))
}

/// Beat for `service` until the process ends. Daemons call this once they
/// have finished starting, so one that keeps failing to start (a port in use,
/// say) never looks alive. The task runs on the daemon's own runtime, so a
/// runtime that no longer makes progress stops the beats too.
pub fn spawn(mail_root: &Path, service: &'static str) -> tokio::task::JoinHandle<()> {
    let mail_root = mail_root.to_path_buf();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failing = false;
        loop {
            interval.tick().await;
            let root = mail_root.clone();
            let result = tokio::task::spawn_blocking(move || beat(&root, service))
                .await
                .unwrap_or_else(|error| Err(error.into()));
            // Once per outage: a full disk needs no line every few seconds.
            if let Err(error) = &result
                && !failing
            {
                crate::structured_log!("warn", service, "heartbeat_failed", { "error": format!("{error:#}") });
            }
            failing = result.is_err();
        }
    })
}

fn is_running(beat: &Beat, now: &Moment) -> bool {
    if beat.boot == now.boot {
        return beat.monotonic.abs_diff(now.monotonic) <= STALE_AFTER.as_secs();
    }
    // This machine has restarted since, or it is another machine.
    beat.host != now.host && beat.unix.abs_diff(now.unix) <= REMOTE_STALE_AFTER.as_secs()
}

/// What `service`'s last heartbeat says about it.
pub fn status(mail_root: &Path, service: &str) -> Status {
    let beat = std::fs::read(path(mail_root, service))
        .ok()
        .and_then(|data| serde_json::from_slice::<Beat>(&data).ok());
    let Some(beat) = beat else {
        return Status {
            state: State::Unknown,
            last_seen: None,
            pid: None,
        };
    };
    let now = this_moment();
    Status {
        state: if is_running(&beat, &now) {
            State::Running
        } else {
            State::Stopped
        },
        // The clock may have been set back since.
        last_seen: Some(beat.unix.min(now.unix)),
        pid: Some(beat.pid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moment(boot: &str, monotonic: u64, unix: i64) -> Moment {
        Moment {
            host: "mail".into(),
            boot: boot.into(),
            monotonic,
            unix,
        }
    }

    fn beat_at(moment: &Moment) -> Beat {
        Beat {
            pid: 1,
            host: moment.host.clone(),
            boot: moment.boot.clone(),
            monotonic: moment.monotonic,
            unix: moment.unix,
        }
    }

    #[test]
    fn a_service_counts_as_stopped_after_a_few_missed_beats() {
        let beat = beat_at(&moment("a", 1_000, 1_700_000_000));
        let after = |seconds: u64| moment("a", 1_000 + seconds, 1_700_000_000 + seconds as i64);
        assert!(is_running(&beat, &after(0)));
        assert!(is_running(&beat, &after(3 * INTERVAL.as_secs())));
        assert!(!is_running(&beat, &after(STALE_AFTER.as_secs() + 1)));
    }

    #[test]
    fn clock_jumps_and_suspend_are_not_an_outage() {
        let beat = beat_at(&moment("a", 1_000, 1_700_000_000));
        // The wall clock set forward or back by a year, or eight hours of
        // suspend, during which only the wall clock advances.
        for jump in [365 * 86_400, -365 * 86_400, 8 * 3_600] {
            assert!(is_running(&beat, &moment("a", 1_010, 1_700_000_010 + jump)));
        }
        // Nor does a clock set back hide one that stopped.
        assert!(!is_running(&beat, &moment("a", 2_000, 1_699_999_000)));
    }

    #[test]
    fn a_beat_from_before_a_reboot_is_not_a_running_service() {
        let beat = beat_at(&moment("a", 1_000, 1_700_000_000));
        assert!(!is_running(&beat, &moment("b", 1_005, 1_700_000_030)));
    }

    #[test]
    fn another_machine_is_judged_by_the_wall_clock_with_slack() {
        let beat = beat_at(&moment("a", 1_000, 1_700_000_000));
        let elsewhere = |unix| Moment {
            host: "web".into(),
            ..moment("b", 5, unix)
        };
        assert!(is_running(&beat, &elsewhere(1_700_000_020)));
        assert!(is_running(&beat, &elsewhere(1_699_999_900)));
        assert!(!is_running(&beat, &elsewhere(1_700_000_900)));
    }

    #[test]
    fn status_reads_what_beat_wrote() {
        let td = tempfile::tempdir().unwrap();
        assert_eq!(status(td.path(), "smtpd").state, State::Unknown);
        beat(td.path(), "smtpd").unwrap();
        beat(td.path(), "smtpd").unwrap();
        let seen = status(td.path(), "smtpd");
        assert_eq!(seen.state, State::Running);
        assert_eq!(seen.pid, Some(std::process::id()));
        assert!(seen.last_seen.is_some());

        let mut old = beat_at(&this_moment());
        old.boot = "an earlier boot".into();
        std::fs::write(path(td.path(), "smtpd"), serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(status(td.path(), "smtpd").state, State::Stopped);
        std::fs::write(path(td.path(), "smtpd"), b"{").unwrap();
        assert_eq!(status(td.path(), "smtpd").state, State::Unknown);
    }

    #[tokio::test]
    async fn spawned_task_beats_at_once() {
        let td = tempfile::tempdir().unwrap();
        let task = spawn(td.path(), "imapd");
        for _ in 0..200 {
            if status(td.path(), "imapd").state == State::Running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(status(td.path(), "imapd").state, State::Running);
        task.abort();
    }
}
