//! Replacing an account's Maildir while other processes use the account.
//!
//! The new contents are written to a directory beside the old one, which
//! nothing else looks at, and take its place in one step. That matters for the
//! database above all. A session notices that its database was replaced and
//! opens the one at the path again, creating it when there is none: were the
//! files written in place, it would create an empty database there first, and
//! two programs would then write to the same file.

use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// What the name of an unfinished directory goes on with after the name of
/// the directory it is for. An account is `<domain>/<user>/Maildir` exactly,
/// so nothing takes `Maildir.restoring-…` for one.
pub(crate) const UNFINISHED: &str = ".restoring-";
/// The name of the new directory just before the exchange, and of the old one
/// just after it.
const SWAPPING: &str = ".swapping";
/// The name of the old directory while the new one is not in its place yet,
/// where the two cannot be exchanged.
const SWAPPING_OLD: &str = ".swapping-old";
/// How long to wait for a change to the old account to finish.
const WRITER_WAIT: Duration = Duration::from_secs(30);
/// How long the old database stays locked after it was replaced (see
/// [`hold_writers`]): longer than a session waits for the lock, so that all
/// that wait give up instead of getting it.
pub(crate) const LINGER: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    crate::sqlite_pool::BUSY_TIMEOUT.saturating_mul(2)
};
/// How often to start over when a session creates the directory again just
/// after it was moved away.
const ATTEMPTS: usize = 50;

/// Lets the tests make any one change to the file system fail.
pub(crate) fn step() -> io::Result<()> {
    #[cfg(test)]
    tests::fail_when_asked()?;
    Ok(())
}

/// Whether `name` is a directory that a [`Replacement`] is filling, or that
/// was left by one that was killed.
pub(crate) fn is_unfinished(name: &str) -> bool {
    name.strip_prefix("Maildir")
        .is_some_and(|rest| rest.starts_with(UNFINISHED))
}

/// What the name of an account that a restore replaced goes on with.
pub(crate) const ASIDE: &str = ".before-restore-";

/// Whether `name` is an account that a restore moved aside.
pub(crate) fn is_aside(name: &str) -> bool {
    name.strip_prefix("Maildir")
        .is_some_and(|rest| rest.starts_with(ASIDE))
}

/// A directory to be filled and then put in the place of another. Dropped
/// before [`Replacement::finish`] succeeded, it leaves nothing behind.
pub(crate) struct Replacement {
    target: PathBuf,
    path: PathBuf,
    /// Parent directories that did not exist, innermost first.
    created: Vec<PathBuf>,
    finished: bool,
    /// Says that this is not left over from one that was killed.
    _claim: Option<File>,
}

impl Replacement {
    pub(crate) fn begin(target: &Path) -> Result<Self> {
        let parent = target.parent().context("no parent directory")?;
        let created = parent
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .map(Path::to_path_buf)
            .collect();
        let mut replacement = Self {
            target: target.to_path_buf(),
            path: suffixed(
                target,
                &format!("{UNFINISHED}{:016x}", rand::random::<u64>()),
            ),
            created,
            finished: false,
            _claim: None,
        };
        step()
            .and_then(|()| fs::create_dir_all(parent))
            .with_context(|| format!("creating {}", parent.display()))?;
        step()
            .and_then(|()| fs::create_dir(&replacement.path))
            .with_context(|| format!("creating {}", replacement.path.display()))?;
        replacement._claim = crate::leftovers::claim(&replacement.path);
        Ok(replacement)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Put the directory in its place. What is there now is kept as
    /// `<target><aside>`; without `aside`, anything there is an error. Returns
    /// where that is (several when sessions created the directory again
    /// meanwhile, the original first). After an error, the target is as it was.
    ///
    /// `check` gets what is about to be replaced, once nobody can change it any
    /// more; an error from it leaves that in its place. It is not called when
    /// there is nothing.
    pub(crate) fn finish(
        mut self,
        aside: Option<&str>,
        check: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<Vec<PathBuf>> {
        // On disk before it replaces something that is.
        sync_tree(&self.path)?;
        let mut state = Attempt::default();
        for _ in 0..ATTEMPTS {
            match self.attempt(aside, &mut state, check) {
                Ok(true) => {
                    self.finished = true;
                    if let Some(parent) = self.target.parent() {
                        sync_directory(parent)?;
                    }
                    if let Some(aside) = aside {
                        state.name_aside(&self.target, aside);
                    }
                    if !state.held.is_empty() {
                        std::thread::sleep(LINGER);
                    }
                    return Ok(state.moved);
                }
                Ok(false) => {}
                Err(error) => {
                    self.put_back(&state)?;
                    return Err(error);
                }
            }
        }
        self.put_back(&state)?;
        bail!(
            "{} is created again each time it is moved away; stop the services first",
            self.target.display()
        )
    }

    /// One attempt; `false` when something got in between.
    fn attempt(
        &mut self,
        aside: Option<&str>,
        state: &mut Attempt,
        check: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<bool> {
        let target = self.target.clone();
        // Works when there is no such directory, or an empty one.
        match step().and_then(|()| fs::rename(&self.path, &target)) {
            Err(error) if is_occupied(&error) => {}
            result => {
                result.with_context(|| format!("creating {}", target.display()))?;
                return Ok(true);
            }
        }
        let Some(aside) = aside else {
            bail!("{} has data in it", target.display());
        };
        hold_writers(&target, &mut state.held)?;
        check(&target)?;
        // The old directory gets the name of the new one for a moment. A
        // process killed then must not leave it under a name that says it can
        // be deleted, nor the new one under a name for old data.
        let unfinished = self.path.clone();
        self.rename_to(unused(&target, SWAPPING))?;
        crate::folder_sync::hooks::at("replace:renamed");
        match step().and_then(|()| exchange(&self.path, &target)) {
            Ok(()) => {
                // The other name now has the old data, which is not to be
                // cleaned up whatever happens.
                self.finished = true;
                crate::folder_sync::hooks::at("replace:exchanged");
                let aside = unused(&target, aside);
                if let Err(error) = step().and_then(|()| fs::rename(&self.path, &aside)) {
                    exchange(&self.path, &target).with_context(|| {
                        format!("the old data is in {} now", self.path.display())
                    })?;
                    self.finished = false;
                    return Err(error).context("moving the old directory aside");
                }
                state.moved.push(aside);
                Ok(true)
            }
            // The file system cannot do it in one step.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) || error.kind() == io::ErrorKind::Unsupported =>
            {
                self.rename_to(unfinished)?;
                // Called what it is only when the new one is in its place: the
                // old one is all there is until then.
                let old = unused(&target, SWAPPING_OLD);
                step()
                    .and_then(|()| fs::rename(&target, &old))
                    .with_context(|| format!("moving {} aside", target.display()))?;
                state.moved.push(old);
                crate::folder_sync::hooks::at("replace:moved_aside");
                match step().and_then(|()| fs::rename(&self.path, &target)) {
                    Ok(()) => Ok(true),
                    // A session created the directory in between. What it
                    // put there goes aside as well.
                    Err(error) if is_occupied(&error) => Ok(false),
                    Err(error) => {
                        Err(error).with_context(|| format!("creating {}", target.display()))
                    }
                }
            }
            Err(error) => Err(error).with_context(|| format!("replacing {}", target.display())),
        }
    }

    fn rename_to(&mut self, path: PathBuf) -> Result<()> {
        step()
            .and_then(|()| fs::rename(&self.path, &path))
            .with_context(|| format!("renaming {}", self.path.display()))?;
        self.path = path;
        Ok(())
    }

    /// Undo what failed attempts did.
    fn put_back(&self, state: &Attempt) -> Result<()> {
        let Some(original) = state.moved.first() else {
            return Ok(());
        };
        for _ in 0..ATTEMPTS {
            match fs::rename(original, &self.target) {
                Err(error) if is_occupied(&error) => {
                    // Again something a session created.
                    fs::rename(&self.target, unused(&self.target, ".restore-failed"))?;
                }
                result => {
                    return result.with_context(|| {
                        format!(
                            "moving {} back to {}",
                            original.display(),
                            self.target.display()
                        )
                    });
                }
            }
        }
        bail!("{} could not be moved back", original.display())
    }
}

/// What the attempts so far left to do.
#[derive(Default)]
struct Attempt {
    held: Vec<rusqlite::Connection>,
    /// Where the directory that was replaced is now, followed by what sessions
    /// created in its place.
    moved: Vec<PathBuf>,
}

impl Attempt {
    /// Give what is still named [`SWAPPING_OLD`] its last name. When that does
    /// not work, the restore has all the same, and the name says to be careful.
    fn name_aside(&mut self, target: &Path, aside: &str) {
        let prefix = suffixed(target, SWAPPING_OLD);
        let prefix = prefix.as_os_str().as_encoded_bytes();
        for path in &mut self.moved {
            if !path.as_os_str().as_encoded_bytes().starts_with(prefix) {
                continue;
            }
            let last = unused(target, aside);
            if step().and_then(|()| fs::rename(&*path, &last)).is_ok() {
                *path = last;
            }
        }
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = fs::remove_dir_all(&self.path);
        for parent in &self.created {
            // Fails when something else is using it by now.
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Take the write locks of the account's databases. Whatever moves the directory
/// of an account away while the services run has to do this first, and to keep
/// the locks for [`LINGER`] after that.
///
/// rMail changes message files only while holding the one of the index, so
/// none of its operations is half done when the directory is replaced.
///
/// They must be held for a while after that. A session that opened a database
/// before still has the old one, but SQLite looks for a journal by path, and
/// finds the new database's. If nothing has the old database locked, that
/// looks like the journal of a crashed writer: SQLite would play it back into
/// the old database, which damages it, and delete it under the new one. (Every
/// command that starts later opens the new one.) That goes for all databases
/// in the directory. Those with a write-ahead log do not need it, since a
/// connection keeps its log open, and SQLite leaves the log of a database that
/// was moved alone.
pub(crate) fn hold_writers(dir: &Path, held: &mut Vec<rusqlite::Connection>) -> Result<()> {
    let mut databases = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    databases.retain(|path| path.extension().is_some_and(|name| name == "sqlite"));
    databases.sort();
    for database in databases {
        let opened = rusqlite::Connection::open_with_flags(
            &database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        );
        // With one that is damaged (perhaps the reason for the restore),
        // there is nothing to wait for.
        let Ok(conn) = opened else {
            continue;
        };
        conn.busy_timeout(WRITER_WAIT)?;
        match conn.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => held.push(conn),
            Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
                return Err(error).context("the account is busy; try again or stop the services");
            }
            Err(_) => {}
        }
    }
    Ok(())
}

/// How many databases [`linger`] keeps open at once; each is an open file.
const MAX_LINGERING: usize = 256;
static LINGERING: Mutex<usize> = Mutex::new(0);
static RELEASED: Condvar = Condvar::new();

fn lingering() -> MutexGuard<'static, usize> {
    LINGERING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Keep the locks from [`hold_writers`] for [`LINGER`], without the caller
/// having to wait, unless very many are being kept already. A program that is
/// about to exit calls [`wait_for_lingering`] first.
pub(crate) fn linger(held: Vec<rusqlite::Connection>) {
    let count = held.len();
    if count == 0 {
        return;
    }
    let mut now = lingering();
    while *now > 0 && *now + count > MAX_LINGERING {
        now = RELEASED.wait(now).unwrap_or_else(|p| p.into_inner());
    }
    *now += count;
    drop(now);
    let pause = || std::thread::sleep(LINGER);
    #[cfg(test)]
    let pause = tests::until_released(pause);
    std::thread::spawn(move || {
        pause();
        drop(held);
        *lingering() -= count;
        RELEASED.notify_all();
    });
}

/// Whether this process still keeps locks for [`linger`].
pub(crate) fn is_lingering() -> bool {
    *lingering() > 0
}

pub(crate) fn wait_for_lingering() {
    let mut now = lingering();
    while *now > 0 {
        now = RELEASED.wait(now).unwrap_or_else(|p| p.into_inner());
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// `<path><suffix>`, or with a number after it when that exists.
pub(crate) fn unused(path: &Path, suffix: &str) -> PathBuf {
    let first = suffixed(path, suffix);
    std::iter::once(first.clone())
        .chain((2..).map(|number| suffixed(&first, &format!("-{number}"))))
        .find(|candidate| fs::symlink_metadata(candidate).is_err())
        .unwrap_or(first)
}

fn is_occupied(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOTEMPTY | libc::EEXIST | libc::ENOTDIR)
    )
}

/// Swap two directories in one step.
#[cfg(target_os = "linux")]
fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    #[cfg(test)]
    if tests::NO_EXCHANGE.with(std::cell::Cell::get) {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let a = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let b = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: both are NUL-terminated strings that outlive the call. Called by
    // number because not every libc has a wrapper.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn exchange(_a: &Path, _b: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Write everything under `dir` to disk.
pub(crate) fn sync_tree(dir: &Path) -> Result<()> {
    step().with_context(|| format!("writing {} to disk", dir.display()))?;
    // One call for the file system: syncing 100,000 files one by one can take
    // an hour on a disk.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let directory = File::open(dir)?;
        // SAFETY: the descriptor is open for the duration of the call.
        if unsafe { libc::syncfs(directory.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("writing {} to disk", dir.display()));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                sync_tree(&entry.path())?;
            } else {
                File::open(entry.path())?.sync_all()?;
            }
        }
        sync_directory(dir)?;
    }
    Ok(())
}

/// Make renames into and out of `dir` durable.
pub(crate) fn sync_directory(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("writing {} to disk", dir.display()))
}

#[cfg(test)]
#[path = "replace_dir_tests.rs"]
pub(crate) mod tests;
