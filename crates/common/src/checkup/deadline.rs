//! When the check has to be done with looking.
//!
//! A mail server can have millions of messages on a slow disk, whoever asked
//! is waiting, and a database that is being read cannot be cleaned up. So
//! everything that is looked at gets a part of one deadline, and what was cut
//! short by it says so ([`TOO_LONG`]) instead of passing for damage.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rusqlite::Connection;

/// Why something is not known that would have taken too long.
pub(super) const TOO_LONG: &str = "it took too long";
/// The same for a database that somebody else kept locked meanwhile.
pub(super) const LOCKED: &str = "the database is locked by another program";
/// How long to wait for that at most.
const LOCK_TIME: Duration = Duration::from_secs(5);
/// After how many of SQLite's steps the time is looked at. Each may have to
/// wait for the disk.
/// The tests have time run out at each of them, down to the first.
const STEPS: i32 = if cfg!(test) { 1 } else { 100 };

#[derive(Debug, Clone)]
pub(super) struct Deadline {
    until: Instant,
    /// What each part gets is multiplied by this: the disks that tests run on
    /// can be very slow, and those are not about time.
    patience: u32,
    /// Whoever asked does not wait for the answer any more.
    stopped: Arc<AtomicBool>,
}

impl Deadline {
    pub(super) fn after(time: Duration, stopped: Arc<AtomicBool>) -> Self {
        Self {
            until: Instant::now() + time,
            patience: 1,
            stopped,
        }
    }

    /// No more than `time` of what is left.
    pub(super) fn part(&self, time: Duration) -> Self {
        Self {
            until: self.until.min(Instant::now() + time * self.patience),
            patience: self.patience,
            stopped: self.stopped.clone(),
        }
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub(super) fn is_over(&self) -> bool {
        self.left().is_zero()
    }

    pub(super) fn left(&self) -> Duration {
        if self.is_stopped() {
            return Duration::ZERO;
        }
        self.until.saturating_duration_since(Instant::now())
    }

    /// From now on, whatever `conn` is asked is broken off when time is up.
    pub(super) fn watch(&self, conn: &mut Connection) -> rusqlite::Result<()> {
        conn.busy_timeout(self.left().min(LOCK_TIME))?;
        let deadline = self.clone();
        conn.progress_handler(STEPS, Some(move || deadline.is_over()))
    }
}

/// Whether `error` is only that time was up, be it while waiting for somebody
/// who writes.
pub(super) fn is_too_long(error: &anyhow::Error) -> bool {
    only_time(error).is_some()
}

fn only_time(error: &anyhow::Error) -> Option<&'static str> {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<rusqlite::Error>())
        .find_map(|cause| match cause.sqlite_error_code()? {
            rusqlite::ErrorCode::OperationInterrupted => Some(TOO_LONG),
            rusqlite::ErrorCode::DatabaseBusy => Some(LOCKED),
            _ => None,
        })
}

/// Whether what [`reason`] gave says that nothing is wrong with it.
pub(super) fn is_only_time(reason: &str) -> bool {
    [TOO_LONG, LOCKED].contains(&reason)
}

/// What to say of something that could not be read.
pub(super) fn reason(error: &anyhow::Error) -> String {
    only_time(error).map_or_else(|| format!("{error:#}"), str::to_string)
}

#[cfg(test)]
impl Deadline {
    /// Nobody stops it.
    pub(super) fn of(time: Duration) -> Self {
        Self::after(time, Arc::default())
    }

    /// Enough for any test on any disk.
    pub(super) fn far() -> Self {
        Self {
            patience: 200,
            ..Self::of(Duration::from_secs(1800))
        }
    }
}
