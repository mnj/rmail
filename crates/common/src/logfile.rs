//! Where the daemons' log events go.
//!
//! Until [`open`] is called (and always in the command-line tools) events go
//! to standard output, warnings and errors to standard error. A daemon then
//! writes them to `<mail_root>/logs/<component>.log`, which the admin console
//! shows, and, when systemd runs it, also to the journal. Standard error is
//! left alone, so whatever the process prints outside the log (a panic, or
//! the error that stopped it) reaches the journal or the terminal too.
//!
//! The files are rotated here rather than by logrotate: the daemons hold them
//! open, and outbound does not reload on a signal.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use anyhow::{Context, Result};

/// A log file is rotated before it would grow past this.
pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// Rotated files kept beside the current one (`<component>.log.1` is newest).
pub const ROTATED_LOGS: usize = 4;

static SINK: OnceLock<Sink> = OnceLock::new();

struct Sink {
    component: String,
    file: Mutex<RotatingFile>,
    journal: bool,
}

pub fn log_path(mail_root: &Path, component: &str) -> PathBuf {
    mail_root.join("logs").join(format!("{component}.log"))
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// Start logging to `component`'s file under `mail_root`.
pub fn open(mail_root: &Path, component: &str) -> Result<()> {
    let path = log_path(mail_root, component);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating log dir {}", parent.display()))?;
    }
    let file = RotatingFile::open(path.clone(), MAX_LOG_BYTES, ROTATED_LOGS)
        .with_context(|| format!("opening log file {}", path.display()))?;
    let sink = Sink {
        component: component.to_string(),
        file: Mutex::new(file),
        journal: stderr_is_journal(),
    };
    if SINK.set(sink).is_err() {
        anyhow::bail!("the log file is already open");
    }
    // The default hook prints to standard error only; the console shows the file.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        record("panic", &info.to_string());
    }));
    Ok(())
}

/// Pass a daemon's result on to `main`, which prints an error to standard
/// error, noting it in the log file first. Printed that way the journal would
/// file it as information, so there it is written here, as an error.
pub fn record_exit<T>(result: Result<T>) -> Result<T> {
    if let Err(error) = &result {
        record("fatal", &format!("{error:#}"));
        if stderr_is_journal() {
            let line = journal_line("error", &format!("Error: {error:#}"));
            let _ = io::stderr().write_all(line.as_bytes());
            std::process::exit(1);
        }
    }
    result
}

/// Add an error event to the log file alone.
fn record(event: &str, message: &str) {
    if let Some(sink) = SINK.get() {
        let line = crate::runtime::structured_log_value(
            "error",
            &sink.component,
            event,
            serde_json::json!({ "error": message }),
        );
        lock(&sink.file).write_line(&line.to_string());
    }
}

fn lock(file: &Mutex<RotatingFile>) -> MutexGuard<'_, RotatingFile> {
    file.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Write one encoded event. Once the file is open this cannot fail the
/// caller: a full disk loses the event.
pub(crate) fn write(level: &str, line: &str) {
    match SINK.get() {
        Some(sink) => {
            lock(&sink.file).write_line(line);
            if sink.journal {
                let line = journal_line(level, line);
                let _ = io::stderr().write_all(line.as_bytes());
            }
        }
        None if matches!(level, "error" | "warn") => eprintln!("{line}"),
        None => println!("{line}"),
    }
}

/// journald takes a line's priority from its `<N>` prefix (sd-daemon(3)), so
/// `journalctl -p warning` works.
fn journal_line(level: &str, line: &str) -> String {
    let priority = match level {
        "error" => 3,
        "warn" => 4,
        "debug" | "trace" => 7,
        _ => 6,
    };
    format!("<{priority}>{line}\n")
}

/// Whether standard error is connected to the systemd journal. The variable
/// alone does not say so: it is inherited by processes whose output was
/// redirected since (systemd.exec(5)).
fn stderr_is_journal() -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let Ok(stream) = std::env::var("JOURNAL_STREAM") else {
        return false;
    };
    io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| File::from(fd).metadata())
        .is_ok_and(|meta| stream == format!("{}:{}", meta.dev(), meta.ino()))
}

struct RotatingFile {
    path: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    keep: usize,
}

impl RotatingFile {
    fn open(path: PathBuf, max_bytes: u64, keep: usize) -> io::Result<Self> {
        let (file, size) = Self::append(&path)?;
        Ok(Self {
            path,
            file,
            size,
            max_bytes,
            keep,
        })
    }

    fn append(path: &Path) -> io::Result<(File, u64)> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    fn write_line(&mut self, line: &str) {
        let bytes = line.len() as u64 + 1;
        if self.size > 0 && self.size + bytes > self.max_bytes {
            // When it cannot be rotated, logging goes on in the same file.
            let _ = self.rotate();
        }
        if self.file.write_all(format!("{line}\n").as_bytes()).is_ok() {
            self.size += bytes;
        }
    }

    /// Every way this can fail leaves the files where another attempt, which
    /// the next line makes, does not push older ones out.
    fn rotate(&mut self) -> io::Result<()> {
        // First of all, as it needs a descriptor and room on the disk.
        let mut name = self.path.as_os_str().to_owned();
        name.push(".new");
        let new = PathBuf::from(name);
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let (file, size) = Self::append(&new)?;
        // The current file is missing when someone deleted it, or when an
        // earlier attempt got no further than this.
        if self.path.try_exists()? {
            // Only up to the first gap, which a failed attempt leaves.
            let mut last = self.keep;
            for index in 1..self.keep {
                if !rotated(&self.path, index).try_exists()? {
                    last = index;
                    break;
                }
            }
            for index in (1..last).rev() {
                fs::rename(rotated(&self.path, index), rotated(&self.path, index + 1))?;
            }
            fs::rename(&self.path, rotated(&self.path, 1))?;
        }
        fs::rename(&new, &self.path)?;
        (self.file, self.size) = (file, size);
        Ok(())
    }
}

/// How much of one log file [`tail`] reads: files from before rotation
/// existed can be any size.
const MAX_TAIL_BYTES: u64 = MAX_LOG_BYTES;

/// The last `lines` lines of `component`'s log, going back into rotated files
/// when the current one is shorter. Empty when it has never logged.
pub fn tail(mail_root: &Path, component: &str, lines: usize) -> io::Result<String> {
    let path = log_path(mail_root, component);
    let mut newest_first: Vec<String> = Vec::new();
    for index in 0..=ROTATED_LOGS {
        let file = match index {
            0 => path.clone(),
            _ => rotated(&path, index),
        };
        let text = match read_end(&file, MAX_TAIL_BYTES) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let missing = lines - newest_first.len();
        newest_first.extend(text.lines().rev().take(missing).map(str::to_string));
        if newest_first.len() >= lines {
            break;
        }
    }
    newest_first.reverse();
    Ok(newest_first.join("\n"))
}

fn read_end(path: &Path, max_bytes: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes)?;
    // Starting mid-file means starting mid-line.
    if start > 0
        && let Some(end) = bytes.iter().position(|byte| *byte == b'\n')
    {
        bytes.drain(..=end);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_is_rotated_before_it_passes_the_limit_and_old_ones_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smtpd.log");
        let mut log = RotatingFile::open(path.clone(), 20, 2).unwrap();
        // Two 10-byte lines fit in a file.
        for n in 0..9 {
            log.write_line(&format!("line {n:04}"));
        }
        let read = |path: PathBuf| fs::read_to_string(path).unwrap();
        assert_eq!(read(path.clone()), "line 0008\n");
        assert_eq!(read(rotated(&path, 1)), "line 0006\nline 0007\n");
        assert_eq!(read(rotated(&path, 2)), "line 0004\nline 0005\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn a_log_already_past_the_limit_is_rotated_at_the_first_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smtpd.log");
        fs::write(&path, "x".repeat(100)).unwrap();
        let mut log = RotatingFile::open(path.clone(), 20, 2).unwrap();
        log.write_line("new");
        assert_eq!(fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(fs::metadata(rotated(&path, 1)).unwrap().len(), 100);
    }

    fn rotated_files(path: &Path, keep: usize) -> Vec<String> {
        (1..=keep)
            .map(|index| fs::read_to_string(rotated(path, index)).unwrap_or_default())
            .collect()
    }

    #[test]
    fn a_rotation_that_keeps_failing_loses_no_older_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smtpd.log");
        for index in 1..=3 {
            fs::write(rotated(&path, index), format!("{index}\n")).unwrap();
        }
        let mut log = RotatingFile::open(path.clone(), 10, 3).unwrap();
        // No new file can be opened: a directory is in the way.
        let new = dir.path().join("smtpd.log.new");
        fs::create_dir(&new).unwrap();
        for n in 0..5 {
            log.write_line(&format!("line {n}"));
        }
        assert_eq!(rotated_files(&path, 3), ["1\n", "2\n", "3\n"]);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 5);
        // Once it can, everything since is one step older.
        fs::remove_dir(&new).unwrap();
        log.write_line("after");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after\n");
        let files = rotated_files(&path, 3);
        assert_eq!(files[0].lines().count(), 5);
        assert_eq!(files[1..], ["1\n", "2\n"]);
    }

    #[test]
    fn a_rotation_resumes_where_a_failed_one_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smtpd.log");
        // The older files moved up, the current one did not.
        fs::write(rotated(&path, 2), "1\n").unwrap();
        fs::write(rotated(&path, 3), "2\n").unwrap();
        fs::write(&path, "x".repeat(20)).unwrap();
        let mut log = RotatingFile::open(path.clone(), 10, 3).unwrap();
        log.write_line("new");
        assert_eq!(rotated_files(&path, 3), [&"x".repeat(20), "1\n", "2\n"]);
    }

    #[test]
    fn a_deleted_log_is_started_again_without_moving_the_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smtpd.log");
        for index in 1..=3 {
            fs::write(rotated(&path, index), format!("{index}\n")).unwrap();
        }
        let mut log = RotatingFile::open(path.clone(), 10, 3).unwrap();
        fs::remove_file(&path).unwrap();
        for n in 0..3 {
            log.write_line(&format!("line {n}"));
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "line 2\n");
        assert_eq!(rotated_files(&path, 3), ["line 1\n", "1\n", "2\n"]);
    }

    #[test]
    fn tail_reads_back_into_rotated_files() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(tail(dir.path(), "smtpd", 10).unwrap(), "");
        let path = log_path(dir.path(), "smtpd");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(rotated(&path, 2), "one\ntwo\n").unwrap();
        fs::write(rotated(&path, 1), "three\nfour\n").unwrap();
        fs::write(&path, "five\n").unwrap();
        assert_eq!(tail(dir.path(), "smtpd", 1).unwrap(), "five");
        assert_eq!(
            tail(dir.path(), "smtpd", 4).unwrap(),
            "two\nthree\nfour\nfive"
        );
        assert_eq!(tail(dir.path(), "smtpd", 0).unwrap(), "");
        assert_eq!(
            tail(dir.path(), "smtpd", 99).unwrap(),
            "one\ntwo\nthree\nfour\nfive"
        );
    }

    #[test]
    fn a_long_file_is_read_from_the_first_whole_line_near_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        fs::write(&path, "first line\nsecond\nthird\n").unwrap();
        assert_eq!(read_end(&path, 15).unwrap(), "second\nthird\n");
        assert_eq!(read_end(&path, 9).unwrap(), "third\n");
    }

    #[test]
    fn journal_lines_carry_their_priority() {
        assert_eq!(journal_line("error", "{}"), "<3>{}\n");
        assert_eq!(journal_line("warn", "{}"), "<4>{}\n");
        assert_eq!(journal_line("info", "{}"), "<6>{}\n");
        assert_eq!(journal_line("debug", "{}"), "<7>{}\n");
    }
}
