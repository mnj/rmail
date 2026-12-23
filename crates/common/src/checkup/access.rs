//! Who the services run as, and the commands that change whose files are.
//!
//! A command that gives files to the wrong user, or takes them away from the
//! right one, ends every service at its next start. So these commands are only
//! made here ([`command`]). Each step is first tried on a copy of the owners
//! and permissions that were found: after none of them may the services have
//! lost anything, and after the last they must have all they need. If that
//! does not come out, there is no command, and the administrator is told what
//! is wrong instead.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use super::local::Fact;
use super::server::{quoted, restart};

const READ: u32 = 0o4;
const WRITE: u32 = 0o2;
const PASS: u32 = 0o1;

// ---------------------------------------------------------------------------
// Who the services run as

/// The user that every service runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUser {
    pub uid: u32,
    pub name: String,
    /// Its own group, which files can be given to for the services to read.
    pub group: Option<(u32, String)>,
    /// The groups that the running services are in, and will be after their
    /// next start.
    pub groups: Vec<u32>,
}

/// What a process or an account may do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    uid: u32,
    /// Its own group first.
    groups: Vec<u32>,
}

/// What tells who the services run as.
#[derive(Debug, Clone, Default)]
pub(super) struct Sources {
    /// The users of the services that run.
    pub running: Vec<u32>,
    /// A service runs, but its process cannot be seen from here.
    pub unseen: bool,
    /// The users that the units of the services name.
    pub units: Vec<Fact<u32>>,
    /// The `rmail` account.
    pub account: Option<u32>,
    pub database: Option<u32>,
    pub mail_root: Option<u32>,
}

/// The user id of the services, or why it is not certain.
///
/// What runs, and what the units will start, is known. The owner of the data
/// is only a hint, as files copied by root are root's: it counts when there is
/// nothing better, and never makes the services root's.
pub(super) fn decide(sources: &Sources) -> Fact<u32> {
    if sources.unseen {
        return Err("a service runs whose process cannot be seen from here".to_string());
    }
    let mut known = sources.running.iter().copied().collect::<BTreeSet<_>>();
    for unit in &sources.units {
        known.insert(unit.clone()?);
    }
    let known = known.into_iter().collect::<Vec<_>>();
    match (known.as_slice(), sources.account) {
        ([0], Some(_)) => {
            Err("the services run as root, although there is a user rmail for them".to_string())
        }
        // Somebody may just have tried one by hand.
        ([uid], Some(account)) if *uid != account && sources.units.is_empty() => {
            Err("the services run as another user than rmail, which is there for them".to_string())
        }
        ([uid], _) => Ok(*uid),
        ([], account) => {
            let owners = match account {
                Some(account) => [Some(account), sources.database.filter(|uid| *uid != 0)],
                None => [sources.database, sources.mail_root],
            };
            let owners = owners.into_iter().flatten().collect::<BTreeSet<_>>();
            match owners.into_iter().collect::<Vec<_>>().as_slice() {
                [uid] if *uid != 0 => Ok(*uid),
                [_] | [] => Err("no service runs, and nothing else says who it is".to_string()),
                _ => {
                    Err("no service runs, and what is stored belongs to several users".to_string())
                }
            }
        }
        _ => Err("the services, or their units, name more than one user".to_string()),
    }
}

/// Where systemd looks for units, the first first.
const UNITS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// The name `User=` gives in the unit of `service` and what was added to it.
/// `None` when it has no unit, and an empty name for root.
fn unit_user(roots: &[PathBuf], service: &str) -> Option<Fact<String>> {
    let unit = format!("rmail_{service}.service");
    // One that is there and cannot be read may name another user than the next.
    fn there<T>(path: &Path, read: std::io::Result<T>) -> Option<Fact<T>> {
        match read {
            Ok(read) => Some(Ok(read)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(Err(format!("{}: {error}", path.display()))),
        }
    }
    let own = roots
        .iter()
        .map(|root| root.join(&unit))
        .find_map(|path| there(&path, std::fs::read_to_string(&path)))?;
    let own = match own {
        // A masked one is empty, and never started.
        Ok(text) if text.is_empty() => return None,
        Ok(text) => text,
        Err(error) => return Some(Err(error)),
    };
    let mut added = BTreeMap::new();
    for root in roots {
        let folder = root.join(format!("{unit}.d"));
        let entries = match there(&folder, std::fs::read_dir(&folder)) {
            Some(Ok(entries)) => entries,
            Some(Err(error)) => return Some(Err(error)),
            None => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "conf")
            {
                added.entry(entry.file_name()).or_insert(path);
            }
        }
    }
    let mut texts = vec![own];
    for path in added.values() {
        match std::fs::read_to_string(path) {
            Ok(text) => texts.push(text),
            Err(error) => return Some(Err(format!("{}: {error}", path.display()))),
        }
    }
    let mut user = String::new();
    for text in &texts {
        let mut section = "";
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                section = line;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match (section, key.trim_end()) {
                ("[Service]", "User") => user = value.to_string(),
                ("[Service]", "DynamicUser") if !matches!(value, "no" | "false" | "0" | "off") => {
                    return Some(Err(format!("systemd chooses the user of {unit}")));
                }
                _ => {}
            }
        }
    }
    Some(Ok(user))
}

fn unit_uid(name: &str) -> Fact<u32> {
    if name.is_empty() {
        return Ok(0);
    }
    if let Ok(uid) = name.parse() {
        return Ok(uid);
    }
    crate::privileges::uid_of(name)
        .ok()
        .flatten()
        .ok_or_else(|| format!("the units name the user {name}, which has no account"))
}

/// Whether the process `pid` is the service `name`. It may not be: the one
/// that reported may have ended, or be on another machine.
pub(super) fn is_service(pid: impl std::fmt::Display, name: &str) -> bool {
    // The kernel keeps 15 characters.
    let wanted = format!("rmail_{name}");
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .is_ok_and(|comm| comm.trim_end() == &wanted[..wanted.len().min(15)])
}

/// Who the process `pid` is, if it is the service `name`.
fn process(pid: impl std::fmt::Display, name: &str) -> Option<Identity> {
    if !is_service(&pid, name) {
        return None;
    }
    identity(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

/// The effective ids in what the kernel says about a process.
fn identity(status: &str) -> Option<Identity> {
    let numbers = |field: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(field))?;
        line.split_whitespace()
            .map(|number| number.parse::<u32>().ok())
            .collect::<Option<Vec<_>>>()
    };
    let mut groups = vec![*numbers("Gid:")?.get(1)?];
    groups.extend(numbers("Groups:")?);
    Some(Identity {
        uid: *numbers("Uid:")?.get(1)?,
        groups,
    })
}

/// Find out who the services run as. `running` are the names and process ids
/// of those that do.
pub(super) fn service_user(
    running: &[(&'static str, Option<u32>)],
    mail_root: &Path,
    db: &Path,
) -> Fact<ServiceUser> {
    let units = UNITS.iter().map(PathBuf::from).collect::<Vec<_>>();
    let mut processes = Vec::new();
    let mut unseen = false;
    for (name, pid) in running {
        match pid.and_then(|pid| process(pid, name)) {
            Some(found) => processes.push(found),
            None => unseen = true,
        }
    }
    // The console asks too, maybe before it first reported.
    processes.extend(
        crate::settings::SERVICES
            .iter()
            .find_map(|name| process("self", name)),
    );
    let owner = |path: &Path| std::fs::metadata(path).ok().map(|meta| meta.uid());
    let account = crate::privileges::service_ids().map_err(|error| format!("{error:#}"))?;
    let uid = decide(&Sources {
        running: processes.iter().map(|process| process.uid).collect(),
        unseen,
        units: crate::settings::SERVICES
            .iter()
            .filter_map(|name| unit_user(&units, name))
            .map(|name| unit_uid(&name?))
            .collect(),
        account: account.map(|(uid, _)| uid),
        database: owner(db),
        mail_root: owner(mail_root),
    })?;
    let (name, own) = crate::privileges::user(uid).unwrap_or_else(|| (uid.to_string(), Vec::new()));
    // A group counts when both the processes and the account have it: those
    // that run got theirs when they started.
    let groups = own
        .iter()
        .copied()
        .filter(|gid| processes.iter().all(|it| it.groups.contains(gid)))
        .collect::<Vec<_>>();
    Ok(ServiceUser {
        uid,
        name,
        group: own
            .first()
            .filter(|gid| groups.contains(gid))
            .map(|gid| (*gid, crate::privileges::group_name(*gid))),
        groups,
    })
}

// ---------------------------------------------------------------------------
// Owners and permissions

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub uid: u32,
    pub gid: u32,
    /// The nine permission bits.
    pub mode: u32,
    pub directory: bool,
    /// It has a longer list of who may do what, which is not looked into.
    pub listed: bool,
}

impl Entry {
    pub(super) fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        Self {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o777,
            directory: meta.is_dir(),
            listed: has_acl(path),
        }
    }

    /// Whether a process may do all of `wanted`. Root is held to the same: in
    /// a unit or a container it may not have the right to pass over this.
    pub(super) fn lets(&self, uid: u32, groups: &[u32], wanted: u32) -> bool {
        let bits = if self.uid == uid {
            self.mode >> 6
        } else if self.listed {
            // What the mode says about the others may not be true.
            return false;
        } else if groups.contains(&self.gid) {
            self.mode >> 3
        } else {
            self.mode
        };
        bits & wanted == wanted
    }
}

fn has_acl(path: &Path) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: both strings end in NUL, and with no room given only the length
    // is returned.
    let length = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    length > 0
}

/// Files and every directory on the way to them, as they were found.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub(super) entries: BTreeMap<PathBuf, Entry>,
    /// Where a path leads, and the directories that takes.
    pub(super) ways: BTreeMap<PathBuf, (PathBuf, Vec<PathBuf>)>,
    pub(super) groups: BTreeMap<u32, String>,
}

/// Links in a row that the kernel follows.
const MAX_LINKS: usize = 40;

/// Where `path` leads, and every directory that has to be passed to get there.
fn follow(path: &Path) -> std::io::Result<(PathBuf, Vec<PathBuf>)> {
    fn parts(path: &Path) -> Vec<Option<OsString>> {
        path.components()
            .filter_map(|part| match part {
                Component::RootDir => Some(None),
                Component::ParentDir => Some(Some("..".into())),
                Component::Normal(name) => Some(Some(name.to_owned())),
                _ => None,
            })
            .collect()
    }
    let mut left = VecDeque::from(parts(&std::path::absolute(path)?));
    let mut at = PathBuf::from("/");
    let mut passed = Vec::new();
    let mut links = 0;
    while let Some(part) = left.pop_front() {
        let Some(name) = part else {
            at = PathBuf::from("/");
            continue;
        };
        if !passed.contains(&at) {
            passed.push(at.clone());
        }
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&name);
        if std::fs::symlink_metadata(&next)?.is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(std::io::Error::other("too many links"));
            }
            for part in parts(&std::fs::read_link(&next)?).into_iter().rev() {
                left.push_front(part);
            }
        } else {
            at = next;
        }
    }
    Ok((at, passed))
}

impl Found {
    /// Take in `path` and all on the way to it. What cannot be looked at is
    /// left out, and there is no command about it then.
    pub(super) fn add(&mut self, path: &Path) {
        let Ok((real, passed)) = follow(path) else {
            return;
        };
        for path in passed.iter().chain([&real]) {
            if self.entries.contains_key(path) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(path) else {
                return;
            };
            let entry = Entry::of(path, &meta);
            self.groups
                .entry(entry.gid)
                .or_insert_with(|| crate::privileges::group_name(entry.gid));
            self.entries.insert(path.clone(), entry);
        }
        self.ways.insert(path.to_path_buf(), (real, passed));
    }

    pub(super) fn entry(&self, path: &Path) -> Option<&Entry> {
        self.entries.get(&self.ways.get(path)?.0)
    }

    pub(super) fn group(&self, gid: u32) -> &str {
        self.groups.get(&gid).map_or("", String::as_str)
    }
}

// ---------------------------------------------------------------------------
// Commands

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// The path itself.
    Itself,
    /// All that is in it as well.
    Below,
}

/// One step of a command, about paths as they are in [`Found::ways`].
#[derive(Debug, Clone)]
pub(super) enum Step<'a> {
    Mode(&'static str, Reach, Vec<&'a Path>),
    /// Give them to the user of the services.
    Owner(Reach, Vec<&'a Path>),
    /// Give it to the own group of that user.
    Group(&'a Path),
    /// Put the user of the services in a group, which those that run only
    /// notice when they are started again.
    Join(u32),
    Restart(&'static [&'static str]),
}

/// What a path is needed for.
#[derive(Debug, Clone, Copy)]
pub(super) struct Need<'a> {
    pub path: &'a Path,
    pub write: bool,
}

/// `mode` after `chmod change`, for the few forms that are used here.
fn changed(mode: u32, directory: bool, change: &str) -> u32 {
    let mut now = mode;
    for clause in change.split(',') {
        let shift = match clause.as_bytes()[0] {
            b'u' => 6,
            b'g' => 3,
            _ => 0,
        };
        let bits = clause[2..].bytes().fold(0, |bits, letter| {
            bits | match letter {
                b'r' => READ,
                b'w' => WRITE,
                b'x' => PASS,
                b'X' if directory || mode & 0o111 != 0 => PASS,
                _ => 0,
            }
        }) << shift;
        if clause.as_bytes()[1] == b'+' {
            now |= bits;
        } else {
            now &= !bits;
        }
    }
    now
}

/// Whatever may be in a directory that a step goes through, whoever it belongs
/// to: nobody looked, as there can be millions. The steps and what is wanted
/// treat each permission by itself, so for each of owner, group and others it
/// is enough to have all, none, and all but one of them.
fn anything(user: &ServiceUser) -> impl Iterator<Item = Entry> {
    // Neither the user nor a group of theirs, and not root.
    let other = (1..)
        .find(|id| *id != user.uid && !user.groups.contains(id))
        .unwrap_or(u32::MAX);
    const SOME: [u32; 5] = [
        0,
        WRITE | PASS,
        READ | PASS,
        READ | WRITE,
        READ | WRITE | PASS,
    ];
    let gids = [user.groups.first().copied().unwrap_or(other), other];
    [user.uid, 0, other]
        .into_iter()
        .flat_map(move |uid| gids.map(|gid| (uid, gid)))
        .flat_map(|(uid, gid)| [true, false].map(|directory| (uid, gid, directory)))
        .flat_map(|(uid, gid, directory)| {
            [true, false].into_iter().flat_map(move |listed| {
                (0..125).map(move |number| Entry {
                    uid,
                    gid,
                    mode: SOME[number / 25] << 6 | SOME[number / 5 % 5] << 3 | SOME[number % 5],
                    directory,
                    listed,
                })
            })
        })
}

/// Directories that belong to the system as a whole: a link that leads to one
/// must not have it handed over.
fn is_the_systems(path: &Path) -> bool {
    const PLACES: &[&str] = &[
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/media",
        "/mnt",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/srv",
        "/sys",
        "/tmp",
        "/usr",
        "/usr/local",
        "/var",
        "/var/lib",
        "/var/tmp",
        "/var/log",
        "/var/spool",
    ];
    PLACES.iter().any(|place| path == Path::new(place))
}

/// The owners and permissions while the steps are gone through.
struct Trial<'a> {
    user: &'a ServiceUser,
    entries: BTreeMap<PathBuf, Entry>,
    /// Anything that is below a path, as it was and as it is now.
    below: Vec<(Entry, Entry)>,
    /// The groups of the services that run, and of those started next.
    groups: Vec<u32>,
    next_groups: Vec<u32>,
}

impl Trial<'_> {
    fn change(&mut self, reach: Reach, paths: &[PathBuf], change: impl Fn(&mut Entry)) {
        for (path, entry) in &mut self.entries {
            let within = |given: &PathBuf| match reach {
                Reach::Itself => path == given,
                Reach::Below => path.starts_with(given),
            };
            if paths.iter().any(within) {
                change(entry);
            }
        }
        if reach == Reach::Below {
            for (_, entry) in &mut self.below {
                change(entry);
            }
        }
    }

    /// What stops a service in `groups` from doing what `need` says, if
    /// anything does.
    fn lacks(&self, found: &Found, need: &Need, groups: &[u32]) -> Option<PathBuf> {
        let Some((real, passed)) = found.ways.get(need.path) else {
            return Some(need.path.to_path_buf());
        };
        let lets = |path: &PathBuf, wanted| {
            self.entries
                .get(path)
                .is_some_and(|entry| entry.lets(self.user.uid, groups, wanted))
        };
        if let Some(closed) = passed.iter().find(|path| !lets(path, PASS)) {
            return Some(closed.clone());
        }
        let directory = self.entries.get(real).is_some_and(|it| it.directory);
        (!lets(real, wanted(directory, need.write))).then(|| real.clone())
    }
}

fn wanted(directory: bool, write: bool) -> u32 {
    READ | if write { WRITE } else { 0 } | if directory { PASS } else { 0 }
}

/// `steps` as one line that ends at the first that fails, or why it is better
/// not to give one.
///
/// This is the rule for everything that changes an owner or a permission:
/// after each step the services can still do what they could before, and after
/// the last they can do all in `needs`.
pub(super) fn command(
    found: &Found,
    user: &Fact<ServiceUser>,
    needs: &[Need],
    steps: &[Step],
) -> Fact<String> {
    let user = user
        .as_ref()
        .map_err(|why| format!("It is not certain which user the services run as: {why}."))?;
    let real = |paths: &[&Path]| -> Fact<Vec<PathBuf>> {
        paths
            .iter()
            .map(|path| {
                let (real, _) = found
                    .ways
                    .get(*path)
                    .ok_or_else(|| format!("{} could not be looked at.", path.display()))?;
                if is_the_systems(real) {
                    return Err(format!(
                        "{} belongs to the system and not to rMail alone.",
                        real.display()
                    ));
                }
                Ok(real.clone())
            })
            .collect()
    };
    let arguments = |paths: &[PathBuf]| -> Fact<String> {
        paths
            .iter()
            .map(|path| {
                let text = path
                    .to_str()
                    .ok_or_else(|| format!("{} is no text.", path.display()))?;
                Ok(format!(" {}", quoted(text)))
            })
            .collect()
    };
    let named = |name: &str| {
        if name.is_empty() || name.starts_with('-') {
            return Err("A user or group has a name that no command takes.".to_string());
        }
        Ok(quoted(name))
    };
    let recursive = |reach: Reach| match reach {
        Reach::Itself => "",
        Reach::Below => " -R",
    };
    let goes_below = steps.iter().any(|step| {
        matches!(
            step,
            Step::Mode(_, Reach::Below, _) | Step::Owner(Reach::Below, _)
        )
    });
    let mut trial = Trial {
        user,
        entries: found.entries.clone(),
        below: if goes_below {
            anything(user).map(|entry| (entry, entry)).collect()
        } else {
            Vec::new()
        },
        groups: user.groups.clone(),
        next_groups: user.groups.clone(),
    };
    let had = needs
        .iter()
        .filter(|need| trial.lacks(found, need, &user.groups).is_none())
        .collect::<Vec<_>>();
    // What is below is written to when anything is.
    let write = needs.iter().any(|need| need.write);
    let mut line = Vec::new();
    for step in steps {
        line.push(match step {
            Step::Mode(change, reach, paths) => {
                let paths = real(paths)?;
                trial.change(*reach, &paths, |entry| {
                    entry.mode = changed(entry.mode, entry.directory, change);
                });
                let paths = arguments(&paths)?;
                format!("sudo chmod{} {change}{paths}", recursive(*reach))
            }
            Step::Owner(reach, paths) => {
                let paths = real(paths)?;
                trial.change(*reach, &paths, |entry| entry.uid = user.uid);
                let paths = arguments(&paths)?;
                format!(
                    "sudo chown{} -h {}{paths}",
                    recursive(*reach),
                    named(&user.name)?
                )
            }
            Step::Group(path) => {
                let (gid, name) = user
                    .group
                    .as_ref()
                    .ok_or("The services run in another group than their user's own.")?;
                let paths = real(&[path])?;
                trial.change(Reach::Itself, &paths, |entry| entry.gid = *gid);
                format!("sudo chgrp {}{}", named(name)?, arguments(&paths)?)
            }
            Step::Join(gid) => {
                trial.next_groups.push(*gid);
                format!(
                    "sudo usermod -aG {} {}",
                    named(found.group(*gid))?,
                    named(&user.name)?
                )
            }
            Step::Restart(services) => {
                trial.groups = trial.next_groups.clone();
                restart(services)
            }
        });
        // While they are being restarted there are both.
        for groups in [&trial.groups, &trial.next_groups] {
            let lets = |entry: &Entry, groups: &[u32]| {
                entry.lets(user.uid, groups, wanted(entry.directory, write))
            };
            if had
                .iter()
                .any(|need| trial.lacks(found, need, groups).is_some())
                || trial
                    .below
                    .iter()
                    .any(|(was, is)| lets(was, &user.groups) && !lets(is, groups))
            {
                return Err("The services would lose access on the way.".to_string());
            }
        }
    }
    if let Some(closed) = needs
        .iter()
        .find_map(|need| trial.lacks(found, need, &trial.groups))
    {
        return Err(format!(
            "The services run as {}, and {} would still be closed to them.",
            user.name,
            closed.display()
        ));
    }
    let lets_all =
        |(_, is): &(Entry, Entry)| is.lets(user.uid, &trial.groups, wanted(is.directory, write));
    if !trial.below.iter().all(lets_all) {
        return Err("Some of what is in the folders would still be closed to the services.".into());
    }
    Ok(line.join(" && "))
}

#[cfg(test)]
impl Found {
    /// `files` with owner, group and permissions, in directories of root's
    /// that everybody can pass.
    pub(super) fn made(files: &[(&str, u32, u32, u32, bool)]) -> Self {
        let mut found = Self::default();
        let folder = Entry {
            uid: 0,
            gid: 0,
            mode: 0o755,
            directory: true,
            listed: false,
        };
        for (path, uid, gid, mode, directory) in files {
            let path = PathBuf::from(path);
            let mut passed = path
                .ancestors()
                .skip(1)
                .map(Path::to_path_buf)
                .collect::<Vec<_>>();
            passed.reverse();
            for above in &passed {
                found.entries.entry(above.clone()).or_insert(folder);
            }
            let entry = Entry {
                uid: *uid,
                gid: *gid,
                mode: *mode,
                directory: *directory,
                listed: false,
            };
            found.entries.insert(path.clone(), entry);
            found.ways.insert(path.clone(), (path, passed));
        }
        found.groups = [(0, "root"), (990, "rmail"), (42, "ssl-cert"), (50, "staff")]
            .map(|(gid, name)| (gid, name.to_string()))
            .into();
        found
    }

    /// Whatever is above `root` on the machine the tests run on, let it be
    /// passed.
    pub(super) fn open_above(&mut self, root: &Path) {
        for (path, entry) in &mut self.entries {
            if root.starts_with(path) {
                (entry.uid, entry.gid, entry.mode, entry.listed) = (0, 0, 0o755, false);
            }
        }
    }
}

#[cfg(test)]
impl ServiceUser {
    pub(super) fn made(uid: u32, name: &str, groups: &[(u32, &str)]) -> Self {
        Self {
            uid,
            name: name.to_string(),
            group: groups.first().map(|(gid, name)| (*gid, name.to_string())),
            groups: groups.iter().map(|(gid, _)| *gid).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::local::Files;
    use super::super::tests::healthy;
    use super::super::{Check, Outcome, server};
    use super::*;

    const RMAIL: u32 = 990;
    const OTHER: u32 = 1000;
    const SHARED: u32 = 42;
    const GROUPS: &[(u32, &str)] = &[
        (0, "root"),
        (RMAIL, "rmail"),
        (SHARED, "ssl-cert"),
        (OTHER, "staff"),
    ];

    /// A machine's files, on which commands are run as they are printed. It
    /// goes by the words of the commands, not by the steps they came from.
    #[derive(Clone)]
    struct World {
        files: BTreeMap<PathBuf, Entry>,
        user: ServiceUser,
        /// The groups of the services that run.
        running: Vec<u32>,
    }

    impl World {
        fn new(user: &ServiceUser) -> Self {
            let mut world = Self {
                files: BTreeMap::new(),
                user: user.clone(),
                running: user.groups.clone(),
            };
            world.put("/", 0, 0, 0o755, true);
            world
        }

        fn put(&mut self, path: &str, uid: u32, gid: u32, mode: u32, directory: bool) {
            let entry = Entry {
                uid,
                gid,
                mode,
                directory,
                listed: false,
            };
            self.files.insert(path.into(), entry);
        }

        fn found(&self, paths: &[&Path]) -> Found {
            let ways = paths.iter().map(|path| {
                let mut passed = path.ancestors().skip(1).collect::<Vec<_>>();
                passed.reverse();
                let passed = passed.into_iter().map(Path::to_path_buf).collect();
                (path.to_path_buf(), (path.to_path_buf(), passed))
            });
            Found {
                entries: self.files.clone(),
                ways: ways.collect(),
                groups: GROUPS
                    .iter()
                    .map(|(gid, name)| (*gid, name.to_string()))
                    .collect(),
            }
        }

        fn may(&self, path: &Path, groups: &[u32], wanted: &str) -> bool {
            let bits = |entry: &Entry| {
                let text = format!("{:03o}", entry.mode);
                let digit = if entry.uid == self.user.uid {
                    0
                } else if groups.contains(&entry.gid) {
                    1
                } else {
                    2
                };
                assert!(!entry.listed || digit == 0, "there is no telling");
                text.as_bytes()[digit] - b'0'
            };
            wanted
                .chars()
                .all(|letter| bits(&self.files[path]) & [4, 2, 1]["rwx".find(letter).unwrap()] != 0)
                && path
                    .ancestors()
                    .skip(1)
                    .all(|directory| bits(&self.files[directory]) & 1 == 1)
        }

        /// What the services can do now, with the groups of those that run
        /// and of those that start.
        fn abilities(&self) -> BTreeSet<(PathBuf, char)> {
            self.files
                .iter()
                .filter(|(_, entry)| !entry.listed || entry.uid == self.user.uid)
                .flat_map(|(path, _)| ['r', 'w', 'x'].map(|letter| (path.clone(), letter)))
                .filter(|(path, letter)| {
                    let wanted = letter.to_string();
                    [&self.running, &self.user.groups]
                        .iter()
                        .all(|groups| self.may(path, groups, &wanted))
                })
                .collect()
        }

        fn run(&mut self, step: &str) {
            let mut words = step
                .strip_prefix("sudo ")
                .unwrap()
                .split(' ')
                .map(|word| word.trim_matches('\''))
                .collect::<Vec<_>>();
            if words.starts_with(&["rmail_ctl", "service", "restart"]) {
                self.running = self.user.groups.clone();
                return;
            }
            let below = words[1] == "-R";
            words.retain(|word| !matches!(*word, "-R" | "-h" | "-aG"));
            let gid = |name: &str| GROUPS.iter().find(|it| it.1 == name).unwrap().0;
            if words[0] == "usermod" {
                assert_eq!(words[2], self.user.name);
                self.user.groups.push(gid(words[1]));
                return;
            }
            for path in &words[2..] {
                assert!(self.files.contains_key(Path::new(path)), "{path}");
            }
            for (path, entry) in &mut self.files {
                let given = words[2..]
                    .iter()
                    .any(|given| path == Path::new(given) || (below && path.starts_with(given)));
                if !given {
                    continue;
                }
                match words[0] {
                    "chown" => {
                        assert_eq!(words[1], self.user.name);
                        entry.uid = self.user.uid;
                    }
                    "chgrp" => entry.gid = gid(words[1]),
                    "chmod" => {
                        let enters = entry.directory || entry.mode & 0o111 != 0;
                        for clause in words[1].split(',') {
                            let (who, what) = clause.split_at(1);
                            let mut bits = 0;
                            for letter in what[1..].chars() {
                                bits |= match letter {
                                    'r' => 4,
                                    'w' => 2,
                                    'x' => 1,
                                    'X' if enters => 1,
                                    'X' => 0,
                                    _ => panic!("{clause}"),
                                };
                            }
                            bits *= [64, 8, 1]["ugo".find(who).unwrap()];
                            match &what[..1] {
                                "+" => entry.mode |= bits,
                                "-" => entry.mode &= !bits,
                                _ => panic!("{clause}"),
                            }
                        }
                    }
                    other => panic!("{other}"),
                }
            }
        }

        /// Do what `check` says. Whether there was a command.
        fn follow(&mut self, check: &Check, needed: &[(&Path, &str)]) -> bool {
            let fix = check.fix.as_ref().unwrap();
            let Some(command) = fix.commands.first() else {
                assert!(fix.text.contains("no command is given"), "{fix:?}");
                assert!(!fix.text.contains("sudo ch"), "{fix:?}");
                return false;
            };
            assert_eq!(fix.commands.len(), 1);
            let before = self.clone();
            // A key is only read, whatever its permissions allow.
            let matters =
                |(path, letter): &(PathBuf, char)| *letter == 'r' || path != Path::new(KEY);
            let could = self
                .abilities()
                .into_iter()
                .filter(matters)
                .collect::<BTreeSet<_>>();
            for step in command.split(" && ") {
                self.run(step);
                let now = self.abilities();
                assert!(
                    now.is_superset(&could),
                    "{command}: after {step} the services cannot {:?}\n{:?}",
                    could.difference(&now).collect::<Vec<_>>(),
                    before.files
                );
            }
            // What was handed over can be used, with all that is in it.
            for step in command.split(" && ").filter(|it| it.contains(" chown ")) {
                let words = step.split(' ').collect::<Vec<_>>();
                for (path, entry) in &self.files {
                    let given = words.iter().any(|given| {
                        path == Path::new(given)
                            || (words.contains(&"-R")
                                && given.starts_with('/')
                                && path.starts_with(given))
                    });
                    let wanted = if entry.directory { "rwx" } else { "rw" };
                    assert!(
                        !given || self.may(path, &self.running, wanted),
                        "{command}: {}\n{:?}",
                        path.display(),
                        before.files
                    );
                }
            }
            for (path, wanted) in needed {
                assert!(
                    self.may(path, &self.running, wanted),
                    "{command}: {}\n{:?}",
                    path.display(),
                    before.files
                );
            }
            true
        }
    }

    fn users() -> [ServiceUser; 3] {
        [
            ServiceUser::made(RMAIL, "rmail", &[(RMAIL, "rmail")]),
            ServiceUser::made(RMAIL, "rmail", &[(RMAIL, "rmail"), (SHARED, "ssl-cert")]),
            ServiceUser::made(0, "root", &[(0, "root")]),
        ]
    }

    const KEY: &str = "/etc/keys/key.pem";

    fn key_check(world: &World, user: Fact<ServiceUser>) -> Check {
        let mut local = healthy();
        local.user = user;
        local.certificate.key_exposed = true;
        local.certificate.key_path = KEY.into();
        local.certificate.key_files = world.found(&[Path::new(KEY)]);
        server::certificate_key(&local).remove(0)
    }

    #[test]
    fn no_command_takes_the_key_from_the_services() {
        let (mut given, mut withheld) = (0, 0);
        for user in users() {
            for (folder_owner, folder_group, folder_mode) in [
                (0, 0, 0o755),
                (0, 0, 0o700),
                (0, SHARED, 0o710),
                (RMAIL, RMAIL, 0o700),
                (OTHER, RMAIL, 0o750),
            ] {
                for owner in [0, RMAIL, OTHER] {
                    for (group, _) in GROUPS {
                        for mode in (0..0o1000).filter(|mode| mode & 0o004 != 0) {
                            for listed in [false, true] {
                                let mut world = World::new(&user);
                                world.put("/etc", 0, 0, 0o755, true);
                                let folder = "/etc/keys";
                                world.put(folder, folder_owner, folder_group, folder_mode, true);
                                world.put(KEY, owner, *group, mode, false);
                                let key = world.files.get_mut(Path::new(KEY)).unwrap();
                                key.listed = listed;
                                let check = key_check(&world, Ok(user.clone()));
                                if world.follow(&check, &[(Path::new(KEY), "r")]) {
                                    given += 1;
                                    let left = world.files[Path::new(KEY)].mode;
                                    assert_eq!(left & 0o007, 0);
                                } else {
                                    withheld += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(given > 10_000 && withheld > 10_000, "{given} {withheld}");
    }

    const MAIL: &str = "/srv/mail";
    const DB: &str = "/srv/mail/rmail.db";

    /// What the check finds in `world`, as `files` in `local.rs` does.
    fn data_check(world: &World, user: Fact<ServiceUser>) -> Option<Check> {
        let owner = user
            .as_ref()
            .map_or(world.files[Path::new(DB)].uid, |it| it.uid);
        let open = |path: &Path| {
            world.files[path].mode & 0o004 != 0
                && path
                    .ancestors()
                    .skip(1)
                    .all(|directory| world.files[directory].mode & 0o001 != 0)
        };
        let looked_at = [MAIL, DB, "/srv/mail/outbound", "/srv/mail/example.com"];
        let paths = looked_at.map(PathBuf::from);
        let foreign = paths
            .iter()
            .filter(|path| world.files[*path].uid != owner)
            .cloned()
            .collect();
        let exposed = paths[1..]
            .iter()
            .filter(|path| open(path))
            .cloned()
            .collect();
        let mut local = healthy();
        local.config.global.mail_root = MAIL.into();
        local.config.global.db_path = DB.into();
        local.user = user;
        local.files = Ok(Files {
            exposed,
            foreign,
            found: world.found(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>()),
        });
        let check = server::files(&local);
        (check.result != Outcome::Ok).then_some(check)
    }

    fn mail(user: &ServiceUser, root: (u32, u32, u32), inside: (u32, u32, u32)) -> World {
        let mut world = World::new(user);
        world.put("/srv", 0, 0, 0o755, true);
        world.put(MAIL, root.0, root.1, root.2, true);
        let (uid, gid, mode) = inside;
        world.put(DB, uid, gid, mode & 0o666, false);
        for folder in ["/srv/mail/outbound", "/srv/mail/example.com"] {
            world.put(folder, uid, gid, mode, true);
        }
        world
    }

    #[test]
    fn no_command_takes_the_data_from_the_services() {
        let (mut given, mut withheld) = (0, 0);
        let owners = [0, RMAIL, OTHER];
        let modes = [0o755, 0o700, 0o711, 0o057];
        for user in users() {
            for above in [0o755, 0o700] {
                for (root, inside) in owners.iter().flat_map(|a| owners.map(|b| (*a, b))) {
                    for (root_mode, mode) in modes.iter().flat_map(|a| modes.map(|b| (*a, b))) {
                        for deep in owners {
                            let mut world =
                                mail(&user, (root, root, root_mode), (inside, OTHER, mode));
                            world.files.get_mut(Path::new("/srv")).unwrap().mode = above;
                            // What nobody looked at.
                            let message = "/srv/mail/example.com/alice";
                            world.put(message, deep, RMAIL, mode, true);
                            world.put("/srv/mail/outbound/1.eml", deep, deep, mode & 0o644, false);
                            let Some(check) = data_check(&world, Ok(user.clone())) else {
                                continue;
                            };
                            if world.follow(&check, &[]) {
                                given += 1;
                                let left = data_check(&world, Ok(user.clone()));
                                assert!(
                                    left.is_none_or(|left| {
                                        left.result > check.result
                                            && world.follow(&left, &[(Path::new(DB), "rw")])
                                    }),
                                    "{:?}",
                                    world.files
                                );
                            } else {
                                withheld += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(given > 500 && withheld > 500, "{given} {withheld}");
    }

    /// A new disk is mounted on the mail folder and filled with
    /// `cp -a old/* new/`: everything is as it was but the folder itself.
    #[test]
    fn a_new_disk_does_not_make_the_services_roots() {
        let user = users()[0].clone();
        let sources = Sources {
            running: vec![RMAIL],
            units: vec![Ok(RMAIL)],
            account: Some(RMAIL),
            database: Some(RMAIL),
            mail_root: Some(0),
            unseen: false,
        };
        assert_eq!(decide(&sources), Ok(RMAIL));
        let mut world = mail(&user, (0, 0, 0o755), (RMAIL, RMAIL, 0o700));
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(check.result, Outcome::Warning);
        assert!(check.detail.starts_with("/srv/mail belongs"), "{check:?}");
        assert_eq!(
            check.fix.as_ref().unwrap().commands,
            ["sudo chmod u+rwx /srv/mail && sudo chown -h rmail /srv/mail"]
        );
        assert!(world.follow(&check, &[(Path::new(MAIL), "rwx"), (Path::new(DB), "rw")]));
        assert!(data_check(&world, Ok(user.clone())).is_none());

        world.put("/etc", 0, 0, 0o755, true);
        world.put("/etc/keys", 0, 0, 0o755, true);
        world.put(KEY, 0, 0, 0o644, false);
        let check = key_check(&world, Ok(user));
        let commands = &check.fix.as_ref().unwrap().commands;
        assert!(commands[0].contains("chgrp rmail"), "{commands:?}");
        assert!(world.follow(&check, &[(Path::new(KEY), "r")]));

        // Without knowing who it is there is no command at all.
        let unknown = || Err("nothing says who it is".to_string());
        let mut world = mail(&users()[0], (0, 0, 0o755), (RMAIL, RMAIL, 0o755));
        world.put("/etc", 0, 0, 0o755, true);
        world.put("/etc/keys", 0, 0, 0o755, true);
        world.put(KEY, 0, 0, 0o644, false);
        for check in [
            data_check(&world, unknown()).unwrap(),
            key_check(&world, unknown()),
        ] {
            assert!(!world.follow(&check, &[]));
            let text = check.fix.unwrap().text;
            assert!(text.contains("nothing says who it is"), "{text}");
        }
    }

    #[test]
    fn a_folder_of_the_system_is_not_handed_over() {
        let user = users()[0].clone();
        let mut world = mail(&user, (RMAIL, RMAIL, 0o700), (0, 0, 0o700));
        let mut found = world.found(&[Path::new("/srv/mail/example.com")]);
        // The domain is a link that leads there.
        found
            .ways
            .get_mut(Path::new("/srv/mail/example.com"))
            .unwrap()
            .0 = "/srv".into();
        let path = Path::new("/srv/mail/example.com");
        let steps = [Step::Owner(Reach::Below, vec![path])];
        let refused = command(&found, &Ok(user.clone()), &[], &steps).unwrap_err();
        assert!(refused.contains("/srv belongs to the system"), "{refused}");
        // Nor is anything given to somebody with a name like an option.
        world.user.name = "-R".into();
        let found = world.found(&[path]);
        assert!(command(&found, &Ok(world.user), &[], &steps).is_err());
    }

    #[test]
    fn who_the_services_run_as_is_only_said_when_it_is_certain() {
        let one = [None, Some(0), Some(RMAIL), Some(OTHER)];
        let several: [&[u32]; 6] = [&[], &[0], &[RMAIL], &[OTHER], &[RMAIL, RMAIL], &[RMAIL, 0]];
        let (mut certain, mut not) = (0, 0);
        for running in several {
            for units in several {
                for account in [None, Some(RMAIL)] {
                    for (database, mail_root) in one.iter().flat_map(|a| one.map(|b| (*a, b))) {
                        let mut sources = Sources {
                            running: running.to_vec(),
                            unseen: false,
                            units: units.iter().copied().map(Ok).collect(),
                            account,
                            database,
                            mail_root,
                        };
                        let said = decide(&sources);
                        let known = running.iter().chain(units).collect::<BTreeSet<_>>();
                        match &said {
                            Ok(uid) => {
                                certain += 1;
                                assert!(known.iter().all(|it| *it == uid), "{sources:?}");
                                // Root only where it is what runs, and nobody
                                // was made for it.
                                assert!(
                                    *uid != 0 || (account.is_none() && !known.is_empty()),
                                    "{sources:?}"
                                );
                                assert!(
                                    !known.is_empty() || account.is_none_or(|it| it == *uid),
                                    "{sources:?}"
                                );
                            }
                            Err(_) => not += 1,
                        }
                        // The mail folder alone never decides.
                        if !known.is_empty() || account.is_some() {
                            for owner in one {
                                sources.mail_root = owner;
                                assert_eq!(decide(&sources), said, "{sources:?}");
                            }
                        }
                        sources.unseen = true;
                        assert!(decide(&sources).is_err());
                    }
                }
            }
        }
        assert!(certain > 100 && not > 100, "{certain} {not}");
    }

    #[test]
    fn the_units_say_who_the_services_run_as() {
        let dir = tempfile::tempdir().unwrap();
        let roots = [dir.path().join("etc"), dir.path().join("usr")];
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        assert_eq!(unit_user(&roots, "smtpd"), None);
        let packaged = include_str!("../../../../packaging/systemd/rmail_smtpd.service");
        write("usr/rmail_smtpd.service", packaged);
        assert_eq!(unit_user(&roots, "smtpd"), Some(Ok("rmail".into())));
        write(
            "etc/rmail_smtpd.service.d/user.conf",
            "[Unit]\nUser=no\n[Service]\n User = vmail\n#User=x\n",
        );
        assert_eq!(unit_user(&roots, "smtpd"), Some(Ok("vmail".into())));
        // One of the same name in /etc takes the place of another.
        write("usr/rmail_smtpd.service.d/user.conf", "[Service]\nUser=a\n");
        assert_eq!(unit_user(&roots, "smtpd"), Some(Ok("vmail".into())));
        write("usr/rmail_smtpd.service.d/z.conf", "[Service]\nUser=\n");
        assert_eq!(unit_user(&roots, "smtpd"), Some(Ok(String::new())));
        assert_eq!(unit_uid(""), Ok(0));
        assert_eq!(unit_uid("0990"), Ok(990));
        assert!(unit_uid("no such user").is_err());
        write(
            "usr/rmail_smtpd.service.d/zz.conf",
            "[Service]\nDynamicUser=yes\n",
        );
        assert!(matches!(unit_user(&roots, "smtpd"), Some(Err(_))));
        // Something in the way of it, as when it may not be read.
        std::fs::create_dir_all(dir.path().join("etc/rmail_web.service")).unwrap();
        write("usr/rmail_web.service", packaged);
        assert!(matches!(unit_user(&roots, "web"), Some(Err(_))));
        // Masked.
        write("etc/rmail_imapd.service", "");
        assert_eq!(unit_user(&roots, "imapd"), None);
    }

    #[test]
    fn a_process_says_who_it_is() {
        let status = "Name:\tx\nUid:\t1\t990\t990\t990\nGid:\t2\t991\t991\t991\nGroups:\t42 7 \n";
        assert_eq!(
            identity(status),
            Some(Identity {
                uid: 990,
                groups: vec![991, 42, 7],
            })
        );
        assert_eq!(identity("Uid:\tx\n"), None);
        // The tests are no service, whatever their number.
        assert!(!is_service("self", "smtpd"));
        assert_eq!(process(std::process::id(), "web"), None);
    }

    #[test]
    fn links_are_followed_with_all_they_pass() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for folder in ["live", "archive/one", "a"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::fs::write(root.join("archive/one/key"), "key").unwrap();
        symlink("../archive/one/key", root.join("live/key")).unwrap();
        symlink(root.join("live"), root.join("a/keys")).unwrap();
        let (real, passed) = follow(&root.join("a/keys/key")).unwrap();
        assert_eq!(real, root.join("archive/one/key"));
        for folder in ["a", "live", "archive", "archive/one"] {
            assert!(passed.contains(&root.join(folder)), "{folder}: {passed:?}");
        }
        assert!(passed.contains(&PathBuf::from("/")));
        symlink("circle", root.join("circle")).unwrap();
        assert!(follow(&root.join("circle")).is_err());
        let mut found = Found::default();
        found.add(&root.join("nothing"));
        assert!(found.entry(&root.join("nothing")).is_none());
        found.add(&root.join("live/key"));
        assert!(!found.entry(&root.join("live/key")).unwrap().directory);
    }
}
