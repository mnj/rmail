//! One backup or restore at a time, whoever asks for it (the timer, the
//! console or somebody at the command line), and how far it has come.
//!
//! The locks are files in `<mail_root>/run/` that the kernel lets go when the
//! process ends, however it ends. There are two: one for the mail, which is
//! not to be exchanged while it is copied, and one for the making of backups,
//! until the copy elsewhere is made as well. That can take hours, and whoever
//! has to restore a mailbox does not wait for it. The progress beside them is
//! for people to look at: nothing depends on it.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::backup::Phase;
use crate::checkup::kept;

/// The progress of a backup, and of a restore: they can overlap.
const PROGRESS: [&str; 2] = ["backup-progress", "restore-progress"];
/// How often the progress is written down.
const EVERY: Duration = Duration::from_millis(500);
/// Whoever only asks holds the lock for a moment as well, and that is no
/// reason to be turned away.
const ASKED: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    pub phase: Phase,
    /// Unix seconds.
    pub started_at: i64,
    /// Bytes of this phase, and how many there will be if that is known.
    pub done: u64,
    pub total: Option<u64>,
}

fn progress(phase: Phase) -> &'static str {
    PROGRESS[usize::from(phase == Phase::Restoring)]
}

fn lock_path(mail_root: &Path) -> PathBuf {
    mail_root.join("run").join("backup.lock")
}

/// Held by whoever makes a backup, taken before the other one.
fn making_path(mail_root: &Path) -> PathBuf {
    mail_root.join("run").join("backup-making.lock")
}

/// The lock as `kind`, or `None` while somebody else has it.
fn try_lock(path: &Path, kind: libc::c_int) -> Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    // SAFETY: flock on a descriptor we own; released when it closes.
    let taken = unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) } == 0;
    Ok(taken.then_some(file))
}

/// The right to make or restore a backup. It ends when this is dropped.
pub struct Turn {
    /// `None` once the mail may be exchanged again.
    mail: Option<File>,
    _making: Option<File>,
    mail_root: PathBuf,
    progress: Progress,
    written: Option<Instant>,
}

impl Turn {
    /// Wait for the others for as long as `patience`; `waiting` is called once
    /// if there are any.
    pub fn take(
        mail_root: &Path,
        phase: Phase,
        patience: Duration,
        waiting: impl FnOnce(),
    ) -> Result<Self> {
        let path = lock_path(mail_root);
        let dir = path.parent().context("no directory")?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let began = Instant::now();
        let mut waiting = Some(waiting);
        let mut lock = |path: &Path| loop {
            if let Some(lock) = try_lock(path, libc::LOCK_EX)? {
                break anyhow::Ok(lock);
            }
            let waited = began.elapsed();
            if waited >= patience.max(ASKED) {
                bail!("another backup or restore is running; try again when it is done");
            }
            if waited >= ASKED
                && let Some(waiting) = waiting.take()
            {
                waiting();
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let making = match phase {
            Phase::Restoring => None,
            _ => Some(lock(&making_path(mail_root))?),
        };
        let mail = lock(&path)?;
        crate::leftovers::sweep_mail_root(mail_root);
        let mut turn = Self {
            mail: Some(mail),
            _making: making,
            mail_root: mail_root.to_path_buf(),
            progress: Progress {
                phase,
                started_at: chrono::Utc::now().timestamp(),
                done: 0,
                total: None,
            },
            written: None,
        };
        turn.write();
        Ok(turn)
    }

    /// How many bytes the phase that comes now will be about.
    pub fn expect(&mut self, total: Option<u64>) {
        self.progress.total = total;
    }

    /// The backup is complete, and what is left to do is to copy it elsewhere.
    /// Mailboxes can be restored from now on.
    pub fn upload(&mut self) {
        self.mail = None;
        self.step(Phase::Uploading, 0);
    }

    pub fn step(&mut self, phase: Phase, done: u64) {
        if self.progress.phase != phase {
            // What was copied is what is checked.
            self.progress.total = (phase == Phase::Checking).then_some(self.progress.done);
            self.progress.phase = phase;
            self.written = None;
        }
        self.progress.done = done;
        if self.written.is_none_or(|at| at.elapsed() >= EVERY) {
            self.write();
        }
    }

    fn write(&mut self) {
        // Nobody can look at it then, and the work goes on.
        let _ = kept::save(
            &self.mail_root,
            progress(self.progress.phase),
            &self.progress,
        );
        self.written = Some(Instant::now());
    }
}

/// What is running now, if anything is; a backup rather than a restore.
pub fn running(mail_root: &Path) -> Option<Progress> {
    let is_held =
        |path: PathBuf| path.exists() && matches!(try_lock(&path, libc::LOCK_SH), Ok(None));
    let name = if is_held(making_path(mail_root)) {
        progress(Phase::Copying)
    } else if is_held(lock_path(mail_root)) {
        progress(Phase::Restoring)
    } else {
        return None;
    };
    kept::load(mail_root, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_has_its_turn_and_the_others_can_look() {
        let dir = tempfile::tempdir().unwrap();
        let mail = dir.path();
        let take = |patience| Turn::take(mail, Phase::Copying, patience, || ());
        assert_eq!(running(mail), None);
        let mut turn = take(Duration::ZERO).unwrap();
        turn.expect(Some(100));
        turn.step(Phase::Copying, 40);
        assert_eq!(running(mail).unwrap().phase, Phase::Copying);
        turn.step(Phase::Checking, 5);
        let seen = running(mail).unwrap();
        assert_eq!(
            (seen.phase, seen.done, seen.total),
            (Phase::Checking, 5, Some(40))
        );
        let error = take(Duration::ZERO).err().unwrap().to_string();
        assert!(error.contains("another backup"), "{error}");
        // What a killed one leaves behind does not look like a running one.
        drop(turn);
        assert_eq!(running(mail), None);
        assert!(take(Duration::ZERO).is_ok());
    }

    #[test]
    fn a_mailbox_can_be_restored_during_the_upload() {
        let dir = tempfile::tempdir().unwrap();
        let mail = dir.path();
        let take = |phase| Turn::take(mail, phase, Duration::ZERO, || ());
        let mut backup = take(Phase::Copying).unwrap();
        backup.step(Phase::Checking, 5);
        assert!(take(Phase::Restoring).is_err());
        backup.upload();
        let restore = take(Phase::Restoring).unwrap();
        // The backup is what others are told of, and it is still one at a time.
        assert_eq!(running(mail).unwrap().phase, Phase::Uploading);
        assert!(take(Phase::Restoring).is_err());
        assert!(take(Phase::Copying).is_err());
        drop(backup);
        assert_eq!(running(mail).unwrap().phase, Phase::Restoring);
        assert!(take(Phase::Copying).is_err());
        drop(restore);
        assert_eq!(running(mail), None);
        assert!(take(Phase::Copying).is_ok());
    }

    #[test]
    fn the_next_one_waits_for_as_long_as_it_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let turn = Turn::take(dir.path(), Phase::Copying, Duration::ZERO, || ()).unwrap();
        let mail = dir.path().to_path_buf();
        let (said, heard) = std::sync::mpsc::channel();
        let next = std::thread::spawn(move || {
            let patience = Duration::from_secs(60);
            Turn::take(&mail, Phase::Copying, patience, || said.send(()).unwrap()).is_ok()
        });
        heard.recv_timeout(Duration::from_secs(30)).unwrap();
        drop(turn);
        assert!(next.join().unwrap());
    }

    #[test]
    fn a_link_in_the_place_of_the_lock_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = lock_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &path).unwrap();
        assert!(Turn::take(dir.path(), Phase::Copying, Duration::ZERO, || ()).is_err());
        assert!(!dir.path().join("elsewhere").exists());
    }
}
