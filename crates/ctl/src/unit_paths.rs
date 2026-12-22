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

/// Nothing in these is opened up, nor a directory one of them is in. systemd
/// hides some from the services, or puts private ones in their place.
const SYSTEM: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/boot",
    "/efi",
    "/dev",
    "/proc",
    "/sys",
    "/run",
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/etc/systemd",
    "/etc/default",
    "/etc/cron.d",
    "/var/lib/dpkg",
    "/var/lib/systemd",
    "/var/log/journal",
    "/var/spool/cron",
    "/var/cache/apt",
];
/// Where other programs keep their directories: a whole one is never rMail's.
const SHARED: &[&str] = &["/opt", "/srv", "/mnt", "/media", "/var/log", "/var/backups"];

/// Who a directory belongs to and who else may write to it.
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub directory: bool,
}

/// The owner of `path` itself, not of what it links to.
pub fn owner(path: &Path) -> std::io::Result<Owner> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    Ok(Owner {
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
        directory: metadata.is_dir(),
    })
}

/// What decides whether a directory may be opened up.
///
/// The services can change where most of it is said to be: they own the mail
/// root with the links in it, and the database with the certificate settings.
/// This runs as root at the next upgrade, so without rules a compromised
/// service could have its own sandbox opened, say by a link to `/etc`.
pub struct Rules {
    /// The services' user and group.
    pub uid: u32,
    pub gid: u32,
    /// The configuration, which says where the mail and the database are.
    pub config: PathBuf,
    /// The backups, which a compromised service should not reach.
    pub backups: Vec<PathBuf>,
    pub owner: fn(&Path) -> std::io::Result<Owner>,
}

impl Rules {
    /// The directory to open up for `path`, whose links are resolved, or why
    /// there is none.
    ///
    /// It is the first one on the way that not only root controls, and it has
    /// to be the services' own. What is above it cannot be changed by them,
    /// so neither can what the name stands for when systemd reads it, whereas
    /// something further down could be swapped for a link by then.
    fn grant(&self, path: &Path) -> std::result::Result<PathBuf, String> {
        let text = path.to_str().unwrap_or("\n");
        // systemd takes a backslash there literally, so there is no escaping.
        if text.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')) {
            return Err("its name cannot be written in a unit file".into());
        }
        let mut ways: Vec<&Path> = path.ancestors().collect();
        ways.reverse();
        for dir in ways {
            let owner = (self.owner)(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
            let shared =
                owner.mode & 0o002 != 0 || (owner.mode & 0o020 != 0 && owner.gid == self.gid);
            if owner.uid == 0 && !shared {
                continue;
            }
            if owner.uid != self.uid || !owner.directory {
                return Err(match owner.uid {
                    0 => format!("others than root may write to {}", dir.display()),
                    uid => format!(
                        "{} belongs to user id {uid}, not to the services' user",
                        dir.display()
                    ),
                });
            }
            return self.not_reserved(dir).map(|()| dir.to_path_buf());
        }
        Err("it belongs to root, not to the services' user".into())
    }

    fn not_reserved(&self, dir: &Path) -> std::result::Result<(), String> {
        let system = SYSTEM.iter().map(Path::new);
        if system
            .clone()
            .any(|top| dir.starts_with(top) || top.starts_with(dir))
            || SHARED.iter().any(|top| dir == Path::new(top))
        {
            return Err(format!("{} is a system directory", dir.display()));
        }
        if self.config.starts_with(dir) {
            return Err(format!("the configuration is in {}", dir.display()));
        }
        if self.backups.iter().any(|backups| dir.starts_with(backups)) {
            return Err("the backups are there".into());
        }
        Ok(())
    }

    /// The directories to open up for `wanted`, and those refused, with why.
    fn sort(
        &self,
        wanted: &[PathBuf],
        packaged: &[PathBuf],
    ) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
        let (mut granted, mut refused) = (Vec::new(), Vec::new());
        let wanted: BTreeSet<PathBuf> = wanted.iter().map(|dir| resolved(dir)).collect();
        // Each on its own: a refused one must not take those inside with it.
        for path in wanted {
            if packaged.iter().any(|top| path.starts_with(top)) {
                continue;
            }
            match self.grant(&path) {
                Ok(dir) => granted.push(dir),
                Err(why) => refused.push((path, why)),
            }
        }
        (outside(&granted, packaged), refused)
    }
}

/// `path` as a word of `ReadWritePaths=`. The `-` lets the unit start while
/// the directory is missing. [`Rules::grant`] has checked the characters.
fn word(path: &Path) -> String {
    format!("\"-{}\"", path.display().to_string().replace('%', "%%"))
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

/// What [`apply`] did.
#[derive(Debug, PartialEq)]
pub struct Outcome {
    pub changed: bool,
    /// The directories it did not open up although data is said to be there.
    pub refused: Vec<PathBuf>,
}

/// Bring the drop-ins under `units` (`/etc/systemd/system`) in line with where
/// the data is, as far as `rules` allow. `certificates` are directories only
/// the console writes to, when it renews. Prints what it does.
pub fn apply(
    units: &Path,
    services: &[&str],
    data: &[PathBuf],
    certificates: &[PathBuf],
    rules: &Rules,
) -> Result<Outcome> {
    let packaged: Vec<PathBuf> = PACKAGED.iter().map(|dir| resolved(dir.as_ref())).collect();
    let mut changed = false;
    let all: Vec<&str> = services.iter().copied().chain([BACKUP_UNIT]).collect();
    let (data, refused_data) = rules.sort(data, &packaged);
    let (certificates, refused_certificates) = rules.sort(certificates, &packaged);
    let mut refused = Vec::new();
    for (list, concerned) in [
        (refused_data, all.as_slice()),
        (refused_certificates, &[CERTIFICATE_UNIT][..]),
    ] {
        for (path, why) in list {
            let missing: Vec<&str> = concerned
                .iter()
                .copied()
                .filter(|unit| !allowed_by_admin(units, unit, &path))
                .collect();
            if missing.is_empty() {
                continue;
            }
            // Quoted, as the services can choose the name.
            eprintln!(
                "Not opened up for the services: {path:?} ({why}). If you did not put rMail's \
                 data there, someone may have tampered with the mail root or the settings. If \
                 you did, allow it with \"[Service]\" and \"ReadWritePaths=<directory>\" in: \
                 sudo systemctl edit {}",
                missing.join(" ")
            );
            refused.push(path);
        }
    }
    for unit in all {
        let mut wanted = data.to_vec();
        if unit == CERTIFICATE_UNIT {
            wanted.extend_from_slice(&certificates);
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
        let words: Vec<String> = wanted.iter().map(|p| word(p)).collect();
        let text = format!("{MARK}\n[Service]\nReadWritePaths={}\n", words.join(" "));
        if current.as_ref() == Some(&text) {
            continue;
        }
        write(&directory, &file, &text).with_context(|| format!("writing {}", file.display()))?;
        println!("{unit}: may write to {} ({})", names(), file.display());
        changed = true;
    }
    Ok(Outcome { changed, refused })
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

    /// `/srv/mail` and its like are the services'; the rest is root's, but for
    /// a directory of another user, and one that anyone may write to.
    fn fake_owner(path: &Path) -> std::io::Result<Owner> {
        let own = [
            "/nowhere/mail",
            "/nowhere/tls 100%",
            "/srv/mail",
            "/srv/rmail",
            "/disk",
            "/etc/rmail",
            "/var/backups/rmail",
            "/var/log",
            "/home/rmail",
            "/usr/share/rmail",
            "/open/mail",
            "/etc/sloppy\n",
            "/etc/systemd/system/x.d",
        ];
        let other = Path::new("/srv/bob");
        let (uid, mode) = match path {
            _ if own.iter().any(|dir| path.starts_with(dir)) => (990, 0o700),
            _ if path.starts_with(other) => (1000, 0o755),
            _ if path.ends_with("missing") => return Err(std::io::ErrorKind::NotFound.into()),
            _ if path == Path::new("/open") => (0, 0o1777),
            _ => (0, 0o755),
        };
        Ok(Owner {
            uid,
            gid: uid,
            mode,
            directory: true,
        })
    }

    fn rules() -> Rules {
        Rules {
            uid: 990,
            gid: 990,
            config: "/etc/rmail/config.toml".into(),
            backups: vec!["/var/backups/rmail".into()],
            owner: fake_owner,
        }
    }

    #[test]
    fn only_the_services_own_directories_are_opened_up() {
        let grant = |path: &str| rules().grant(Path::new(path));
        for own in ["/srv/mail", "/disk"] {
            assert_eq!(grant(own).unwrap(), Path::new(own));
        }
        // What the services could swap for a link is not named itself.
        assert_eq!(
            grant("/srv/rmail/mail/db").unwrap(),
            Path::new("/srv/rmail")
        );
        for (path, why) in [
            ("/etc", "belongs to root"),
            ("/", "belongs to root"),
            ("/var/lib/postgresql", "belongs to root"),
            ("/srv/bob/mail", "user id 1000"),
            ("/open/mail", "others than root may write to /open"),
            ("/srv/missing", "/srv/missing"),
            // Even the services' own.
            ("/var/log", "system directory"),
            ("/home/rmail/mail", "system directory"),
            ("/usr/share/rmail", "system directory"),
            ("/etc/systemd/system/x.d", "system directory"),
            ("/etc/rmail/tls", "the configuration"),
            ("/var/backups/rmail", "backups"),
            ("/var/backups/rmail/old", "backups"),
            ("/etc/sloppy\n", "name"),
        ] {
            let refused = grant(path).unwrap_err();
            assert!(refused.contains(why), "{path}: {refused}");
        }
    }

    #[test]
    fn system_directories_are_refused_whoever_owns_them() {
        let everything_theirs = Rules {
            owner: |_| {
                Ok(Owner {
                    uid: 990,
                    gid: 990,
                    mode: 0o755,
                    directory: true,
                })
            },
            ..rules()
        };
        for path in [
            "/", "/etc", "/usr/bin", "/var", "/var/lib", "/srv", "/opt", "/run/x",
        ] {
            assert!(
                everything_theirs.not_reserved(Path::new(path)).is_err(),
                "{path}"
            );
        }
        for path in [
            "/srv/mail",
            "/data",
            "/var/lib/mail",
            "/mnt/disk/mail",
            "/etc/tls-rmail",
        ] {
            assert!(
                everything_theirs.not_reserved(Path::new(path)).is_ok(),
                "{path}"
            );
        }
    }

    #[test]
    fn a_link_the_services_planted_opens_nothing() {
        let units = tempfile::tempdir().unwrap();
        let td = tempfile::tempdir().unwrap();
        let root = td.path().canonicalize().unwrap();
        for (name, target) in [("x", "/etc"), ("y", "/usr"), ("z", "/")] {
            std::os::unix::fs::symlink(target, root.join(name)).unwrap();
        }
        let mut data = data_directories(std::slice::from_ref(&root), &root.join("rmail.db"));
        assert_eq!(data.len(), 5);
        // The mail root itself would be allowed.
        data.retain(|dir| *dir != root);
        data.push("/srv/mail".into());
        let outcome = apply(units.path(), SERVICES, &data, &["/etc".into()], &rules()).unwrap();
        assert!(outcome.changed);
        assert!(outcome.refused.contains(&"/etc".into()), "{outcome:?}");
        for unit in ["rmail_smtpd.service", "rmail_web.service", BACKUP_UNIT] {
            let text = drop_in(units.path(), unit).unwrap();
            assert!(text.ends_with("ReadWritePaths=\"-/srv/mail\"\n"), "{text}");
        }
    }

    #[test]
    fn owners_are_read_from_the_link_not_from_its_target() {
        let td = tempfile::tempdir().unwrap();
        let link = td.path().join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert!(!owner(&link).unwrap().directory);
        assert!(owner(td.path()).unwrap().directory);
    }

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
        let outcome = apply(units.path(), SERVICES, &data, &[], &rules()).unwrap();
        assert!(
            !outcome.changed && outcome.refused.is_empty(),
            "{outcome:?}"
        );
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
        let run = |data: &[PathBuf], certificates: &[PathBuf]| {
            apply(units.path(), SERVICES, data, certificates, &rules()).unwrap()
        };
        assert!(run(&data, &certificates).changed);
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
        assert!(!run(&data, &certificates).changed);

        assert!(run(&["/opt/rmail/mail".into()], &[]).changed);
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
        let data = ["/nowhere/mail".into(), "/nowhere/roots".into()];
        let outcome = apply(units.path(), SERVICES, &data, &[], &rules()).unwrap();
        assert_eq!(outcome.refused, [PathBuf::from("/nowhere/roots")]);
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
