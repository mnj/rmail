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
use std::time::Duration;

/// What the name of an unfinished directory goes on with after the name of
/// the directory it is for. An account is `<domain>/<user>/Maildir` exactly,
/// so nothing takes `Maildir.restoring-…` for one.
const UNFINISHED: &str = ".restoring-";
/// How long to wait for a change to the old account to finish.
const WRITER_WAIT: Duration = Duration::from_secs(30);
/// How long the old database stays locked after it was replaced (see
/// [`hold_writers`]): longer than a session waits for the lock, so that all
/// that wait give up instead of getting it.
const LINGER: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    crate::sqlite_pool::BUSY_TIMEOUT.saturating_mul(2)
};
/// How often to start over when a session creates the directory again just
/// after it was moved away.
const ATTEMPTS: usize = 50;

/// Whether `name` is a directory that a [`Replacement`] is filling, or that
/// was left by one that was killed.
pub(crate) fn is_unfinished(name: &str) -> bool {
    name.strip_prefix("Maildir")
        .is_some_and(|rest| rest.starts_with(UNFINISHED))
}

/// A directory to be filled and then put in the place of another. Dropped
/// before [`Replacement::finish`] succeeded, it leaves nothing behind.
pub(crate) struct Replacement {
    target: PathBuf,
    path: PathBuf,
    /// Parent directories that did not exist, innermost first.
    created: Vec<PathBuf>,
    finished: bool,
}

impl Replacement {
    pub(crate) fn begin(target: &Path) -> Result<Self> {
        let parent = target.parent().context("no parent directory")?;
        let created = parent
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .map(Path::to_path_buf)
            .collect();
        let replacement = Self {
            target: target.to_path_buf(),
            path: suffixed(
                target,
                &format!("{UNFINISHED}{:016x}", rand::random::<u64>()),
            ),
            created,
            finished: false,
        };
        fs::create_dir_all(parent)?;
        fs::create_dir(&replacement.path)
            .with_context(|| format!("creating {}", replacement.path.display()))?;
        Ok(replacement)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Put the directory in its place. What is there now is kept as
    /// `<target><aside>`; without `aside`, anything there is an error. After an
    /// error, the target is as it was.
    pub(crate) fn finish(mut self, database: &str, aside: Option<&str>) -> Result<()> {
        // On disk before it replaces something that is.
        sync_tree(&self.path)?;
        let mut state = Attempt::default();
        for _ in 0..ATTEMPTS {
            match self.attempt(database, aside, &mut state) {
                Ok(true) => {
                    self.finished = true;
                    if let Some(parent) = self.target.parent() {
                        sync_directory(parent)?;
                    }
                    if !state.held.is_empty() {
                        std::thread::sleep(LINGER);
                    }
                    return Ok(());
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
    fn attempt(&self, database: &str, aside: Option<&str>, state: &mut Attempt) -> Result<bool> {
        let (new, target) = (self.path.as_path(), self.target.as_path());
        // Works when there is no such directory, or an empty one.
        match fs::rename(new, target) {
            Err(error) if is_occupied(&error) => {}
            result => {
                result.with_context(|| format!("creating {}", target.display()))?;
                return Ok(true);
            }
        }
        let Some(aside) = aside else {
            bail!("{} has data in it", target.display());
        };
        let aside = unused(target, aside);
        state.held.extend(hold_writers(&target.join(database))?);
        match exchange(new, target) {
            Ok(()) => {
                // What was the target is now at the other name.
                if let Err(error) = fs::rename(new, &aside) {
                    exchange(new, target).context("putting the old directory back")?;
                    return Err(error).context("moving the old directory aside");
                }
                Ok(true)
            }
            // The file system cannot do it in one step.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) || error.kind() == io::ErrorKind::Unsupported =>
            {
                fs::rename(target, &aside)
                    .with_context(|| format!("moving {} aside", target.display()))?;
                state.original.get_or_insert(aside);
                crate::folder_sync::hooks::at("replace:moved_aside");
                match fs::rename(new, target) {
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

    /// Undo what failed attempts did.
    fn put_back(&self, state: &Attempt) -> Result<()> {
        let Some(original) = &state.original else {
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
    /// Where the directory that was replaced is now, while nothing has taken
    /// its place.
    original: Option<PathBuf>,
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

/// Take the write lock of the account's database, if there is a usable one.
///
/// rMail changes message files only while holding it, so none of its
/// operations is half done when the directory is replaced.
///
/// It must be held for a while after that. A session that borrowed its
/// connection before still has the old database open, but SQLite looks for a
/// journal by path, and finds the new database's. If nothing has the old
/// database locked, that looks like the journal of a crashed writer: SQLite
/// would play it back into the old database, which damages it, and delete it
/// under the new one. (Every command that starts later sees that the database
/// was replaced, and opens the new one.)
fn hold_writers(database: &Path) -> Result<Option<rusqlite::Connection>> {
    let opened = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    );
    // Without a database, or with one that is damaged (perhaps the reason for
    // the restore), there is nothing to wait for.
    let Ok(conn) = opened else {
        return Ok(None);
    };
    conn.busy_timeout(WRITER_WAIT)?;
    match conn.execute_batch("BEGIN IMMEDIATE") {
        Ok(()) => Ok(Some(conn)),
        Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            Err(error).context("the account is busy; try again or stop the services")
        }
        Err(_) => Ok(None),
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
