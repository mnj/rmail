//! `rmail_ctl service paths`: let the sandboxed services write where the
//! data is.
//!
//! The units make everything read-only but `/opt/rmail` and systemd's own
//! `/var/lib/rmail`. A mail root or database elsewhere takes a drop-in for
//! each unit, without which every service stops with "Read-only file
//! system". The package runs this at each installation, so a server set up
//! before the units were sandboxed keeps working.
//!
//! It runs as root, while the mail root with the links in it and the database
//! with the certificate settings are the services' to change. So only the
//! directories the configuration file names are opened up without asking; what
//! a link or a setting leads to has to be approved by name.

use anyhow::{Context, Result};
use rmail_common::terminal::printable;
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
/// Starts a line of the drop-in that keeps an approval for later runs.
const ALLOWED: &str = "# Allowed: ";
/// The first line of a drop-in made here. One without it is someone else's.
const MARK: &str = "# Written by `rmail_ctl service paths`; run it again after moving the data.";

/// The value of `name` in an environment file as systemd reads them.
pub fn environment_value(file: &str, name: &str) -> Option<String> {
    file.lines()
        .filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))
        .map(|value| value.trim().trim_matches(['"', '\'']).to_string())
        .rfind(|value| !value.is_empty())
}

/// `path` as it is written, without superfluous slashes.
fn absolute(path: &Path) -> PathBuf {
    Path::new(WORKING_DIRECTORY)
        .join(path)
        .components()
        .collect()
}

/// `path` with symbolic links resolved, as far as it exists.
fn resolved(path: &Path) -> PathBuf {
    let path = absolute(path);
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

/// Where the configuration file puts data, and what links in it lead to.
pub struct Data {
    named: Vec<PathBuf>,
    links: Vec<PathBuf>,
}

impl Data {
    pub fn of(mail_roots: &[PathBuf], db_path: &Path) -> Self {
        let mut named = mail_roots.to_vec();
        // SQLite creates files beside the database.
        named.extend(db_path.parent().map(Path::to_path_buf));
        let mut links = Vec::new();
        for mail_root in mail_roots {
            // A domain, say, moved to another disk and linked to.
            let entries = std::fs::read_dir(absolute(mail_root));
            for entry in entries.into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_symlink()) && entry.path().is_dir() {
                    links.push(entry.path());
                }
            }
        }
        // The two files often name the same mail root.
        for list in [&mut named, &mut links] {
            list.sort();
            list.dedup();
        }
        Self { named, links }
    }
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

/// What decides whether a directory may be opened up, whoever asks for it.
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
    /// there is none. An `approved` one was such a directory before, and is
    /// taken as well when nothing or an empty mount point is there, as while
    /// its disk is not mounted.
    ///
    /// It is the first one on the way that not only root controls, and it has
    /// to be the services' own. What is above it cannot be changed by them,
    /// so neither can what the name stands for when systemd reads it, whereas
    /// something further down could be swapped for a link by then.
    fn grant(&self, path: &Path, approved: bool) -> std::result::Result<PathBuf, String> {
        let text = path.to_str().unwrap_or("\n");
        // systemd takes a backslash there literally, so there is no escaping.
        if text.contains(|c: char| c.is_control() || matches!(c, '"' | '\\')) {
            return Err("its name cannot be written in a unit file".into());
        }
        let mut ways: Vec<&Path> = path.ancestors().collect();
        ways.reverse();
        for dir in ways {
            let owner = match (self.owner)(dir) {
                Err(error) if approved && error.kind() == std::io::ErrorKind::NotFound => {
                    return self.not_reserved(path).map(|()| path.to_path_buf());
                }
                owner => owner.map_err(|error| format!("{}: {error}", dir.display()))?,
            };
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
        if approved {
            return self.not_reserved(path).map(|()| path.to_path_buf());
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

    /// What to open up in one unit, and what is left closed, with why.
    fn sort(&self, asked: &Asked, packaged: &[PathBuf]) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
        let (mut granted, mut closed) = (Vec::new(), Vec::new());
        for path in &asked.allowed {
            match self.grant(path, true) {
                Ok(dir) => granted.push(dir),
                Err(why) => closed.push((path.clone(), why)),
            }
        }
        // Each on its own: a refused one must not take those inside with it.
        for (path, direct) in asked
            .named
            .iter()
            .map(|path| (path, true))
            .chain(asked.found.iter().map(|path| (path, false)))
        {
            let real = resolved(path);
            let inside = |tops: &[PathBuf]| tops.iter().any(|top| real.starts_with(top));
            if inside(packaged) || inside(&granted) {
                continue;
            }
            let direct = direct && real == absolute(path);
            match self.grant(&real, false) {
                Ok(dir) if direct => granted.push(dir),
                Ok(_) => closed.push((
                    path.clone(),
                    format!(
                        "it leads to {real:?}, and a compromised service could have made it do \
                         so; if it is your doing: sudo rmail_ctl service paths --allow {}",
                        quoted(&real)
                    ),
                )),
                Err(why) => closed.push((path.clone(), format!("{real:?}: {why}"))),
            }
        }
        (outside(&granted, packaged), closed)
    }
}

/// What the data of one unit asks for.
#[derive(Clone, Default)]
struct Asked {
    /// Directories the configuration file names.
    named: Vec<PathBuf>,
    /// Those that links in the mail root and settings lead to.
    found: Vec<PathBuf>,
    /// Those the administrator approved.
    allowed: BTreeSet<PathBuf>,
}

/// `path` as a word for a shell.
fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    if text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        return text;
    }
    format!("'{}'", text.replace('\'', "'\\''"))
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
    /// What it did not open up although data is said to be there.
    pub closed: Vec<PathBuf>,
}

/// Bring the drop-ins under `units` (`/etc/systemd/system`) in line with where
/// the data is, as far as `rules` allow. `certificates` are directories only
/// the console writes to, when it renews. `allow` is what the administrator
/// approves now, in addition to earlier approvals. Prints what it does.
pub fn apply(
    units: &Path,
    services: &[&str],
    data: &Data,
    certificates: &[PathBuf],
    allow: &[PathBuf],
    rules: &Rules,
) -> Result<Outcome> {
    let packaged: Vec<PathBuf> = PACKAGED.iter().map(|dir| resolved(dir.as_ref())).collect();
    let leads_to = |found: &[PathBuf], dir: &Path| found.iter().any(|p| resolved(p) == dir);
    let mut approved = Vec::new();
    for dir in allow {
        let real = resolved(dir);
        if !dir.is_absolute() || real != absolute(dir) {
            anyhow::bail!("{dir:?} is not where the data is but leads to {real:?}; name that");
        }
        match rules.grant(dir, false) {
            Ok(top) => approved.push((dir, top)),
            Err(why) => anyhow::bail!("{dir:?} cannot be opened up: {why}"),
        }
        if ![&data.named, &data.links, certificates]
            .iter()
            .any(|found| leads_to(found, dir))
        {
            anyhow::bail!(
                "no link in the mail root and no certificate setting leads to {dir:?}; \
                 nothing was changed"
            );
        }
    }
    let mut changed = false;
    let mut closed: Vec<(PathBuf, String, Vec<&str>)> = Vec::new();
    for unit in services.iter().copied().chain([BACKUP_UNIT]) {
        let directory = units.join(format!("{unit}.d"));
        let file = directory.join(DROP_IN);
        let current = match std::fs::read_to_string(&file) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", file.display()));
            }
        };
        let ours = current.as_ref().is_none_or(|text| text.starts_with(MARK));
        let mut asked = Asked {
            named: data.named.clone(),
            found: data.links.clone(),
            allowed: current
                .iter()
                .filter(|_| ours)
                .flat_map(|text| text.lines())
                .filter_map(|line| line.strip_prefix(ALLOWED))
                .map(PathBuf::from)
                .collect(),
        };
        if unit == CERTIFICATE_UNIT {
            asked.found.extend_from_slice(certificates);
        }
        for (dir, top) in &approved {
            // A certificate directory is for one unit only.
            if leads_to(&asked.named, dir) || leads_to(&asked.found, dir) {
                asked.allowed.insert(top.clone());
            }
        }
        let (mut wanted, not_opened) = rules.sort(&asked, &packaged);
        for (path, why) in not_opened {
            if allowed_by_admin(units, unit, &resolved(&path)) {
                continue;
            }
            match closed.iter_mut().find(|(other, ..)| *other == path) {
                Some((.., units)) => units.push(unit),
                None => closed.push((path, why, vec![unit])),
            }
        }
        wanted.retain(|path| !allowed_by_admin(units, unit, path));
        let names = || {
            let names: Vec<String> = wanted.iter().map(|p| p.display().to_string()).collect();
            names.join(", ")
        };
        if !ours {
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
        let mut text = format!("{MARK}\n");
        for dir in &asked.allowed {
            text.push_str(&format!("{ALLOWED}{}\n", dir.display()));
        }
        let words: Vec<String> = wanted.iter().map(|p| word(p)).collect();
        text.push_str(&format!("[Service]\nReadWritePaths={}\n", words.join(" ")));
        if current.as_ref() == Some(&text) {
            continue;
        }
        write(&directory, &file, &text).with_context(|| format!("writing {}", file.display()))?;
        println!("{unit}: may write to {} ({})", names(), file.display());
        changed = true;
    }
    for (path, why, units) in &closed {
        let who = match units.len() > services.len() {
            true => "The services".to_string(),
            false => units.join(", "),
        };
        // Quoted, as the services can choose the name.
        eprintln!("{who} may not write to {path:?}: {}", printable(why));
    }
    if !closed.is_empty() {
        eprintln!(
            "What you did not put there may be a sign of tampering. To allow a directory in \
             spite of this, add \"[Service]\" and \"ReadWritePaths=<directory>\" with: \
             sudo systemctl edit <unit>"
        );
    }
    Ok(Outcome {
        changed,
        closed: closed.into_iter().map(|(path, ..)| path).collect(),
    })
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
        let grant = |path: &str| rules().grant(Path::new(path), false);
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

    /// The configuration names these; nothing links anywhere.
    fn named(directories: &[&str]) -> Data {
        Data {
            named: directories.iter().map(PathBuf::from).collect(),
            links: Vec::new(),
        }
    }

    #[test]
    fn a_link_opens_nothing_until_its_target_is_approved_by_name() {
        let units = tempfile::tempdir().unwrap();
        let td = tempfile::tempdir().unwrap();
        let root = td.path().canonicalize().unwrap();
        // `resolved` leaves what does not exist, such as these, as it is.
        let links = [("a", "/etc"), ("b", "/usr/lib"), ("c", "/")];
        for (name, target) in links {
            std::os::unix::fs::symlink(target, root.join(name)).unwrap();
        }
        let paths =
            |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|n| root.join(n)).collect() };
        let data = Data {
            named: vec!["/nowhere/mail".into()],
            links: paths(&["a", "b", "c", "disk"]),
        };
        std::os::unix::fs::symlink("/disk/example.org", root.join("disk")).unwrap();
        let run = |allow: &[&str]| {
            let allow: Vec<PathBuf> = allow.iter().map(PathBuf::from).collect();
            apply(units.path(), SERVICES, &data, &[], &allow, &rules())
        };
        let text = || drop_in(units.path(), "rmail_smtpd.service").unwrap();
        let outcome = run(&[]).unwrap();
        assert!(
            outcome.closed.starts_with(&paths(&["a", "b", "c"])),
            "{outcome:?}"
        );
        assert!(
            text().ends_with("ReadWritePaths=\"-/nowhere/mail\"\n"),
            "{}",
            text()
        );
        // What is not said to hold data, or is not the services', is refused
        // however it is asked for.
        for bad in [
            "/etc",
            "/srv/mail",
            "/usr/lib",
            "relative",
            "/var/backups/rmail",
        ] {
            assert!(run(&[bad]).is_err(), "{bad}");
        }
        assert!(run(&[root.join("a").to_str().unwrap()]).is_err());
        assert!(!text().contains("/etc"));
    }

    #[test]
    fn an_approval_lasts_and_covers_nothing_else() {
        let units = tempfile::tempdir().unwrap();
        let found = |links: &[&str]| Data {
            named: vec!["/nowhere/mail".into()],
            links: links.iter().map(PathBuf::from).collect(),
        };
        let data = found(&["/disk/example.org"]);
        let run = |data: &Data, certificates: &[PathBuf], allow: &[PathBuf]| {
            apply(units.path(), SERVICES, data, certificates, allow, &rules()).unwrap()
        };
        let certificates = ["/srv/mail".into()];
        let outcome = run(&data, &certificates, &[]);
        assert_eq!(
            outcome.closed,
            [PathBuf::from("/disk/example.org"), "/srv/mail".into()]
        );
        let allow = ["/disk/example.org".into(), "/srv/mail".into()];
        assert_eq!(
            run(&data, &certificates, &allow).closed,
            Vec::<PathBuf>::new()
        );
        let smtpd = drop_in(units.path(), "rmail_smtpd.service").unwrap();
        let web = drop_in(units.path(), "rmail_web.service").unwrap();
        assert!(
            smtpd.ends_with("=\"-/disk\" \"-/nowhere/mail\"\n"),
            "{smtpd}"
        );
        assert!(
            web.contains("\"-/srv/mail\""),
            "the certificates are its alone: {web}"
        );

        // The next upgrade, with a link planted since.
        let outcome = run(
            &found(&["/disk/example.org", "/srv/rmail"]),
            &certificates,
            &[],
        );
        assert_eq!(
            outcome,
            Outcome {
                changed: false,
                closed: vec!["/srv/rmail".into()]
            }
        );
        // And one while the disk is not mounted.
        let unmounted = Rules {
            owner: |path| match path.starts_with("/disk") {
                true => owner(Path::new("/")),
                false => fake_owner(path),
            },
            ..rules()
        };
        let outcome = apply(
            units.path(),
            SERVICES,
            &found(&[]),
            &certificates,
            &[],
            &unmounted,
        );
        assert!(!outcome.unwrap().changed);
    }

    #[test]
    fn a_name_that_cannot_be_written_closes_only_itself() {
        let units = tempfile::tempdir().unwrap();
        let data = Data {
            named: vec!["/nowhere/mail".into()],
            links: ["/disk/a\"b", "/disk/a\\b", "/disk/a\n/etc"]
                .map(PathBuf::from)
                .to_vec(),
        };
        let certificates = ["/srv/rmail/a\n/etc".into()];
        let outcome = apply(units.path(), SERVICES, &data, &certificates, &[], &rules()).unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.closed.len(), 4);
        for unit in SERVICES {
            let text = drop_in(units.path(), unit).unwrap();
            assert!(
                text.ends_with("[Service]\nReadWritePaths=\"-/nowhere/mail\"\n"),
                "{text}"
            );
        }
    }

    #[test]
    fn commands_to_copy_are_quoted() {
        assert_eq!(quoted(Path::new("/srv/a-b_c.d")), "/srv/a-b_c.d");
        assert_eq!(quoted(Path::new("/srv/$(x) 'y")), "'/srv/$(x) '\\''y'");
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
        let data = named(&[
            "/opt/rmail/mail",
            "/opt/rmail/config",
            "/var/lib/rmail",
            "mail",
        ]);
        let outcome = apply(units.path(), SERVICES, &data, &[], &[], &rules()).unwrap();
        assert!(!outcome.changed && outcome.closed.is_empty(), "{outcome:?}");
        assert_eq!(std::fs::read_dir(units.path()).unwrap().count(), 0);
    }

    #[test]
    fn data_elsewhere_is_made_writable_for_every_unit_and_no_longer_once_moved_back() {
        let units = tempfile::tempdir().unwrap();
        let data = Data::of(
            &["/nowhere/mail".into(), "/opt/rmail/mail".into()],
            Path::new("/nowhere/mail/db/rmail.db"),
        );
        let certificates = ["/nowhere/tls 100%".into()];
        let run = |data: &Data, certificates: &[PathBuf]| {
            apply(
                units.path(),
                SERVICES,
                data,
                certificates,
                certificates,
                &rules(),
            )
            .unwrap()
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

        assert!(run(&named(&["/opt/rmail/mail"]), &[]).changed);
        assert_eq!(drop_in(units.path(), "rmail_smtpd.service"), None);
        // An approval stays until the administrator takes it back.
        let web = drop_in(units.path(), "rmail_web.service").unwrap();
        assert!(web.ends_with("=\"-/nowhere/tls 100%%\"\n"), "{web}");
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
        let data = named(&["/nowhere/mail", "/nowhere/roots"]);
        let outcome = apply(units.path(), SERVICES, &data, &[], &[], &rules()).unwrap();
        assert_eq!(outcome.closed, [PathBuf::from("/nowhere/roots")]);
        assert_eq!(drop_in(units.path(), "rmail_smtpd.service"), None);
        assert_eq!(
            drop_in(units.path(), "rmail_web.service").unwrap(),
            "[Service]\nNice=5\n"
        );
    }

    #[test]
    fn links_in_the_mail_root_are_found_and_resolved() {
        let td = tempfile::tempdir().unwrap();
        let real = td.path().canonicalize().unwrap();
        let (root, disk) = (real.join("mail"), real.join("disk"));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&disk).unwrap();
        std::os::unix::fs::symlink(&disk, root.join("example.com")).unwrap();
        std::os::unix::fs::symlink(&root, real.join("link")).unwrap();
        let link = real.join("link");
        let data = Data::of(&[link.clone(), link.clone()], &link.join("new/rmail.db"));
        assert_eq!(data.links, [real.join("link/example.com")]);
        assert_eq!(resolved(&data.links[0]), disk);
        // The configuration's own directories count as links as well.
        assert_eq!(data.named.len(), 2);
        for dir in &data.named {
            assert!(resolved(dir).starts_with(&root) && resolved(dir) != absolute(dir));
        }
        assert_eq!(absolute(Path::new("/srv//mail/")), Path::new("/srv/mail"));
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
