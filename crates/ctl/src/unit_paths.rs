//! `rmail_ctl service paths`: let the sandboxed services write where the
//! data is.
//!
//! The units make everything read-only but `/opt/rmail` and systemd's own
//! `/var/lib/rmail`. A mail root or database elsewhere takes a drop-in for
//! each unit, without which every service stops with "Read-only file
//! system". The package runs this at each installation, so a server set up
//! before the units were sandboxed keeps working.

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Writable in every unit as packaged.
const PACKAGED: &[&str] = &["/opt/rmail", "/var/lib/rmail"];
/// Relative paths in the configuration are relative to this (the units'
/// `WorkingDirectory`).
const WORKING_DIRECTORY: &str = "/opt/rmail";
const BACKUP_UNIT: &str = "rmail_backup.service";
const CERTIFICATE_UNIT: &str = "rmail_web.service";
const DROP_IN: &str = "50-rmail-paths.conf";
/// The first line of a drop-in made here. One without it is someone else's.
const MARK: &str = "# Written by `rmail_ctl service paths`; run it again after moving the data.";

/// The value of `name` in an environment file as systemd reads them.
pub fn environment_value(file: &str, name: &str) -> Option<String> {
    file.lines()
        .filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))
        .map(|value| value.trim().trim_matches(['"', '\'']).to_string())
        .rfind(|value| !value.is_empty())
}

/// `path` with symbolic links resolved, as far as it exists.
fn resolved(path: &Path) -> PathBuf {
    let path = Path::new(WORKING_DIRECTORY).join(path);
    for existing in path.ancestors() {
        if let Ok(real) = existing.canonicalize() {
            return match path.strip_prefix(existing) {
                Ok(rest) if !rest.as_os_str().is_empty() => real.join(rest),
                _ => real,
            };
        }
    }
    path
}

/// The directories to be made writable for data in `mail_roots` and `db_path`.
pub fn data_directories(mail_roots: &[PathBuf], db_path: &Path) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = mail_roots.to_vec();
    // SQLite creates files beside the database.
    directories.extend(db_path.parent().map(Path::to_path_buf));
    for mail_root in mail_roots {
        // A domain, say, moved to another disk and linked to.
        let entries = std::fs::read_dir(Path::new(WORKING_DIRECTORY).join(mail_root));
        for entry in entries.into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_symlink()) && entry.path().is_dir() {
                directories.push(entry.path());
            }
        }
    }
    directories
}

/// Those of `directories` that are not writable in the units as packaged,
/// without ones inside another.
fn outside(directories: &[PathBuf], packaged: &[PathBuf]) -> Vec<PathBuf> {
    let all: BTreeSet<PathBuf> = directories.iter().map(|dir| resolved(dir)).collect();
    let mut kept: Vec<PathBuf> = Vec::new();
    // In order, a directory comes before what is inside it.
    for dir in all {
        if !packaged.iter().chain(&kept).any(|top| dir.starts_with(top)) {
            kept.push(dir);
        }
    }
    kept
}

/// `path` as a word of `ReadWritePaths=`. The `-` lets the unit start while
/// the directory is missing.
fn word(path: &Path) -> Result<String> {
    // systemd takes a backslash there literally, so there is no escaping.
    let text = path
        .to_str()
        .filter(|text| !text.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')))
        .with_context(|| format!("{} cannot be named in a unit file", path.display()))?;
    Ok(format!("\"-{}\"", text.replace('%', "%%")))
}

/// Whether the administrator's own drop-ins or unit file name `path` already.
fn allowed_by_admin(units: &Path, unit: &str, path: &Path) -> bool {
    let drop_ins = std::fs::read_dir(units.join(format!("{unit}.d")))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|file| file.extension().is_some_and(|e| e == "conf") && !file.ends_with(DROP_IN));
    drop_ins
        .chain([units.join(unit)])
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .any(|text| {
            text.lines()
                .filter_map(|line| line.trim().strip_prefix("ReadWritePaths="))
                .flat_map(str::split_whitespace)
                .map(|word| word.trim_matches('"').trim_start_matches(['-', '+']))
                .any(|allowed| !allowed.is_empty() && path.starts_with(resolved(allowed.as_ref())))
        })
}

/// Bring the drop-ins under `units` (`/etc/systemd/system`) in line with where
/// the data is. `certificates` are directories only the console writes to,
/// when it renews. Prints what it does; returns whether anything changed.
pub fn apply(
    units: &Path,
    services: &[&str],
    data: &[PathBuf],
    certificates: &[PathBuf],
) -> Result<bool> {
    let packaged: Vec<PathBuf> = PACKAGED.iter().map(|dir| resolved(dir.as_ref())).collect();
    let mut changed = false;
    for unit in services.iter().copied().chain([BACKUP_UNIT]) {
        let mut wanted = data.to_vec();
        if unit == CERTIFICATE_UNIT {
            wanted.extend_from_slice(certificates);
        }
        let mut wanted = outside(&wanted, &packaged);
        wanted.retain(|path| !allowed_by_admin(units, unit, path));
        let directory = units.join(format!("{unit}.d"));
        let file = directory.join(DROP_IN);
        let current = match std::fs::read_to_string(&file) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", file.display()));
            }
        };
        let names = || {
            let names: Vec<String> = wanted.iter().map(|p| p.display().to_string()).collect();
            names.join(", ")
        };
        if current.as_ref().is_some_and(|text| !text.starts_with(MARK)) {
            if !wanted.is_empty() {
                println!(
                    "{} is not this program's and stays as it is; {unit} also has to write to {}",
                    file.display(),
                    names()
                );
            }
            continue;
        }
        if wanted.is_empty() {
            if current.is_some() {
                std::fs::remove_file(&file)
                    .with_context(|| format!("removing {}", file.display()))?;
                let _ = std::fs::remove_dir(&directory);
                println!(
                    "{unit}: writes only where the package lets it; removed {}",
                    file.display()
                );
                changed = true;
            }
            continue;
        }
        let words = wanted.iter().map(|p| word(p)).collect::<Result<Vec<_>>>()?;
        let text = format!("{MARK}\n[Service]\nReadWritePaths={}\n", words.join(" "));
        if current.as_ref() == Some(&text) {
            continue;
        }
        write(&directory, &file, &text).with_context(|| format!("writing {}", file.display()))?;
        println!("{unit}: may write to {} ({})", names(), file.display());
        changed = true;
    }
    Ok(changed)
}

fn write(directory: &Path, file: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !directory.is_dir() {
        std::fs::create_dir_all(directory)?;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))?;
    }
    // systemd reads only names that end in .conf.
    let temporary = file.with_extension("tmp");
    std::fs::write(&temporary, text)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&temporary, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICES: &[&str] = &["rmail_smtpd.service", "rmail_web.service"];

    fn drop_in(units: &Path, unit: &str) -> Option<String> {
        std::fs::read_to_string(units.join(format!("{unit}.d")).join(DROP_IN)).ok()
    }

    #[test]
    fn data_where_the_package_puts_it_takes_no_drop_in() {
        let units = tempfile::tempdir().unwrap();
        let data = [
            "/opt/rmail/mail",
            "/opt/rmail/config",
            "/var/lib/rmail",
            "mail",
        ];
        let data = data.map(PathBuf::from);
        assert!(!apply(units.path(), SERVICES, &data, &[]).unwrap());
        assert_eq!(std::fs::read_dir(units.path()).unwrap().count(), 0);
    }

    #[test]
    fn data_elsewhere_is_made_writable_for_every_unit_and_no_longer_once_moved_back() {
        let units = tempfile::tempdir().unwrap();
        let data = data_directories(
            &["/nowhere/mail".into(), "/opt/rmail/mail".into()],
            Path::new("/nowhere/mail/db/rmail.db"),
        );
        let certificates = ["/nowhere/tls 100%".into()];
        assert!(apply(units.path(), SERVICES, &data, &certificates).unwrap());
        for unit in ["rmail_smtpd.service", BACKUP_UNIT] {
            let text = drop_in(units.path(), unit).unwrap();
            assert!(
                text.ends_with("[Service]\nReadWritePaths=\"-/nowhere/mail\"\n"),
                "{text}"
            );
        }
        let web = drop_in(units.path(), "rmail_web.service").unwrap();
        assert!(
            web.contains("=\"-/nowhere/mail\" \"-/nowhere/tls 100%%\"\n"),
            "{web}"
        );
        assert!(!apply(units.path(), SERVICES, &data, &certificates).unwrap());

        assert!(apply(units.path(), SERVICES, &["/opt/rmail/mail".into()], &[]).unwrap());
        assert_eq!(std::fs::read_dir(units.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_administrators_files_are_left_alone() {
        let units = tempfile::tempdir().unwrap();
        let [smtpd, web] = ["rmail_smtpd.service.d", "rmail_web.service.d"].map(|name| {
            let dir = units.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        });
        // One allows the path already, the other has our name but not our mark.
        std::fs::write(
            smtpd.join("paths.conf"),
            "[Service]\nReadWritePaths=/other -/nowhere\n",
        )
        .unwrap();
        std::fs::write(web.join(DROP_IN), "[Service]\nNice=5\n").unwrap();
        apply(units.path(), SERVICES, &["/nowhere/mail".into()], &[]).unwrap();
        assert_eq!(drop_in(units.path(), "rmail_smtpd.service"), None);
        assert_eq!(
            drop_in(units.path(), "rmail_web.service").unwrap(),
            "[Service]\nNice=5\n"
        );
    }

    #[test]
    fn links_are_followed_to_where_the_data_is() {
        let td = tempfile::tempdir().unwrap();
        let real = td.path().canonicalize().unwrap();
        let (root, disk) = (real.join("mail"), real.join("disk"));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&disk).unwrap();
        std::os::unix::fs::symlink(&disk, root.join("example.com")).unwrap();
        std::os::unix::fs::symlink(&root, real.join("link")).unwrap();
        let data = data_directories(&[real.join("link")], &real.join("link/new/rmail.db"));
        assert_eq!(outside(&data, &[]), [disk.clone(), root.clone()]);
        assert_eq!(outside(&data, &[root]), [disk]);
    }

    #[test]
    fn environment_files_are_read_as_systemd_does() {
        let file =
            "# RMAIL_MAIL_ROOT=/no\nRMAIL_MAIL_ROOT=/a\n RMAIL_MAIL_ROOT=\"/srv/mail\"\nX=\n";
        assert_eq!(
            environment_value(file, "RMAIL_MAIL_ROOT").as_deref(),
            Some("/srv/mail")
        );
        assert_eq!(environment_value(file, "RMAIL_MAIL"), None);
        assert_eq!(environment_value(file, "X"), None);
    }
}
