//! What a backup or a restore that was killed leaves behind: half an archive,
//! copies of databases, an unpacked account. Nobody needs it, it can be as
//! large as all the mail, and it is found by names that nothing else has.
//!
//! Whoever works on such a file or directory keeps it locked, and the kernel
//! lets go of the lock when the process ends, however it ends. So what is not
//! locked is nobody's.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::replace_dir::{UNFINISHED, is_unfinished};

/// How old a leftover is at least (seconds): between making it and locking it
/// there is a moment.
const AGE: i64 = 10 * 60;
/// How the name of the directory for copies of databases begins, before 16
/// hexadecimal digits.
pub(crate) const SCRATCH: &str = ".rmail-backup-";

/// Keep others from taking `path` for a leftover until the result is dropped.
/// `None` where it cannot be locked, or somebody else has.
pub(crate) fn claim(path: &Path) -> Option<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    // SAFETY: flock on a descriptor we own; released when it closes.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    locked.then_some(file)
}

/// `<before><16 hexadecimal digits>`, as [`rand`] made them.
fn is_random(name: &str, before: &str) -> bool {
    name.strip_prefix(before).is_some_and(|digits| {
        let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        digits.len() == 16 && digits.bytes().all(hex)
    })
}

/// A nightly backup that is not complete.
fn is_partial(name: &str) -> bool {
    let whole = name
        .strip_suffix(".partial")
        .map(|name| format!("{name}.zst"));
    whole.is_some_and(|name| crate::backup_rotation::is_dated(&name))
}

/// Remove the entries of `dir` that `is_ours` knows by name and nobody works
/// on. What cannot be removed stays: the work goes on without that.
fn sweep(dir: &Path, is_ours: impl Fn(&str) -> bool) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(&is_ours) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        // One from the future is from another clock, and is not judged.
        let age = chrono::Utc::now().timestamp().saturating_sub(meta.ctime());
        if age < least_age() || !(meta.is_dir() || meta.is_file()) {
            continue;
        }
        let Some(_ours) = claim(&path) else {
            continue;
        };
        let _ = match meta.is_dir() {
            true => fs::remove_dir_all(&path),
            false => fs::remove_file(&path),
        };
    }
}

fn least_age() -> i64 {
    #[cfg(test)]
    if tests::AT_ONCE.with(std::cell::Cell::get) {
        return 0;
    }
    AGE
}

/// In a directory with backups.
pub(crate) fn sweep_backups(dir: &Path) {
    sweep(dir, |name| is_random(name, SCRATCH) || is_partial(name));
}

/// In the mail root and beside the accounts: `<domain>/<user>/Maildir`.
pub(crate) fn sweep_mail_root(mail_root: &Path) {
    sweep(mail_root, |name| is_random(name, UNFINISHED));
    for user in crate::restored::user_dirs(mail_root).into_iter().flatten() {
        sweep(&user, |name| {
            is_unfinished(name) && is_random(name, &format!("Maildir{UNFINISHED}"))
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// Take what was left just now as well.
        pub(crate) static AT_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn only_what_a_killed_run_left_is_removed() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let user = root.join("example.com/ann");
        let dirs = [
            // Ours.
            "example.com/ann/Maildir.restoring-0123456789abcdef",
            ".restoring-0123456789abcdef",
            // Somebody still works on it.
            "example.com/ann/Maildir.restoring-1111111111111111",
            // Not ours, or worth keeping.
            "example.com/ann/Maildir",
            "example.com/ann/Maildir.before-restore-1",
            "example.com/ann/Maildir.swapping",
            "example.com/ann/Maildir.restoring-by-hand",
            "example.com/ann/Maildir.restoring-0123456789ABCDEF",
            "example.com/ann/Maildir/Maildir.restoring-0123456789abcdef",
            ".swapping-old-1",
            "example.com/.restoring-0123456789abcdef",
        ];
        for dir in dirs {
            fs::create_dir_all(root.join(dir).join("cur")).unwrap();
            fs::write(root.join(dir).join("cur/1"), b"x").unwrap();
        }
        let elsewhere = td.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let link = user.join("Maildir.restoring-2222222222222222");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let at_work = claim(&root.join(dirs[2])).unwrap();

        sweep_mail_root(root);
        assert!(dirs.iter().all(|dir| root.join(dir).exists()), "too new");
        AT_ONCE.with(|at_once| at_once.set(true));
        sweep_mail_root(root);
        for (index, dir) in dirs.iter().enumerate() {
            assert_eq!(root.join(dir).join("cur/1").exists(), index > 1, "{dir}");
        }
        assert!(link.symlink_metadata().is_ok() && elsewhere.exists());
        drop(at_work);
        sweep_mail_root(root);
        assert!(!root.join(dirs[2]).exists());
    }

    #[test]
    fn half_a_backup_goes_and_whole_ones_stay() {
        let td = tempfile::tempdir().unwrap();
        let names = [
            "rmail-20260101-031500.tar.partial",
            ".rmail-backup-0123456789abcdef",
            "rmail-20260101-031500.tar.zst",
            "rmail-mine.tar.partial",
            "20260101.partial",
            ".rmail-backup-old",
        ];
        for name in names {
            fs::write(td.path().join(name), b"x").unwrap();
        }
        AT_ONCE.with(|at_once| at_once.set(true));
        sweep_backups(td.path());
        for (index, name) in names.iter().enumerate() {
            assert_eq!(td.path().join(name).exists(), index > 1, "{name}");
        }
    }
}
