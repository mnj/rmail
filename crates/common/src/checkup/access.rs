//! Who the services run as, and the commands that change whose files are.
//!
//! A command that gives files to the wrong user, or takes them away from the
//! right one, ends every service at its next start. So these commands are only
//! made here ([`command`]). Each step is first tried on a copy of the owners
//! and permissions that were found: after none of them may the services have
//! lost anything, and after the last they must have all they need. If that
//! does not come out, there is no command, and the administrator is told what
//! is wrong instead.
//!
//! Root runs them some time after the check, and the services can write below
//! the mail folder. If one was broken into, a folder there may be a link to
//! something of the system's, or become one in the meantime. So a command only
//! names what nobody but root can put something else in the place of
//! ([`Found::settled`]), and only goes into folders that were found to be
//! root's with all that is in them ([`Found::look_through`]). What is mounted
//! in the mail folder is really in another place, which may be the system's,
//! so nothing there is named either ([`Found::mounted`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use super::deadline::Deadline;
use super::local::Fact;
use super::server::restart;
use crate::shell;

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

impl ServiceUser {
    /// User `uid` as services that are started now have it.
    pub(super) fn of(uid: u32) -> Fact<Self> {
        let (name, groups) =
            crate::privileges::user(uid).ok_or_else(|| format!("user id {uid} has no account"))?;
        Ok(Self {
            uid,
            name,
            group: groups
                .first()
                .map(|gid| (*gid, crate::privileges::group_name(*gid))),
            groups,
        })
    }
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
    /// A directory, or a file or socket that has no second name somewhere
    /// else, which would be changed along with this one.
    pub single: bool,
}

impl Entry {
    pub(super) fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        Self {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o777,
            directory: meta.is_dir(),
            listed: has_acl(path),
            single: is_single(meta),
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

fn is_single(meta: &std::fs::Metadata) -> bool {
    // Services that were stopped leave their sockets behind.
    let kind = meta.file_type();
    kind.is_dir() || ((kind.is_file() || kind.is_socket()) && meta.nlink() == 1)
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

/// More paths than this in one command are nothing to paste.
pub(super) const MAX_HANDED_OVER: usize = 100;

/// How a path leads to what it names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Way {
    /// Where that is, without any link.
    pub(super) real: PathBuf,
    /// Every directory that has to be passed to get there.
    pub(super) passed: Vec<PathBuf>,
    /// The links that are followed, and who made them.
    pub(super) links: Vec<(PathBuf, u32)>,
}

/// Files and every directory on the way to them, as they were found.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub(super) entries: BTreeMap<PathBuf, Entry>,
    pub(super) ways: BTreeMap<PathBuf, Way>,
    pub(super) groups: BTreeMap<u32, String>,
    /// Directories that are root's alone with all that is in them.
    pub(super) whole: BTreeSet<PathBuf>,
    /// Directories of root's too large or too closed to look through.
    pub(super) unsure: BTreeSet<PathBuf>,
    /// Where something is mounted, if that was found out.
    pub(super) mounts: Option<BTreeSet<PathBuf>>,
    /// The mail folder and that of the database, without links. They are
    /// rMail's on a disk of their own as well.
    pub(super) folders: BTreeSet<PathBuf>,
}

/// Links in a row that the kernel follows.
const MAX_LINKS: usize = 40;

/// Where `path` leads, and how.
fn follow(path: &Path) -> std::io::Result<Way> {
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
    let mut way = Way::default();
    while let Some(part) = left.pop_front() {
        let Some(name) = part else {
            at = PathBuf::from("/");
            continue;
        };
        if !way.passed.contains(&at) {
            way.passed.push(at.clone());
        }
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&name);
        let meta = std::fs::symlink_metadata(&next)?;
        if meta.is_symlink() {
            if way.links.len() == MAX_LINKS {
                return Err(std::io::Error::other("too many links"));
            }
            for part in parts(&std::fs::read_link(&next)?).into_iter().rev() {
                left.push_front(part);
            }
            way.links.push((next, meta.uid()));
        } else {
            at = next;
        }
    }
    way.real = at;
    Ok(way)
}

/// How much is looked through before giving up. A mail store can have millions
/// of files, and whoever asked is waiting.
pub(super) struct Patience {
    pub(super) entries: usize,
    pub(super) deadline: Deadline,
}

impl Patience {
    pub(super) fn until(deadline: Deadline) -> Self {
        Self {
            entries: 250_000,
            deadline,
        }
    }
}

/// The places in `/proc/self/mountinfo`, where characters that would end the
/// field are written as three octal digits.
fn mounts(text: &[u8]) -> BTreeSet<PathBuf> {
    text.split(|byte| *byte == b'\n')
        .filter_map(|line| line.split(|byte| *byte == b' ').nth(4))
        .map(|place| {
            let mut path = Vec::with_capacity(place.len());
            let mut left = place;
            while let Some((first, rest)) = left.split_first() {
                let digits = rest.get(..3).filter(|_| *first == b'\\');
                let code = digits
                    .and_then(|digits| std::str::from_utf8(digits).ok())
                    .and_then(|digits| u8::from_str_radix(digits, 8).ok());
                path.push(code.unwrap_or(*first));
                left = if code.is_some() { &rest[3..] } else { rest };
            }
            PathBuf::from(OsString::from_vec(path))
        })
        .collect()
}

/// The same, if it is all of them: there is always something at `/`.
fn all_mounts(text: &[u8]) -> Option<BTreeSet<PathBuf>> {
    Some(mounts(text)).filter(|mounts| mounts.contains(Path::new("/")))
}

fn mounts_now() -> Option<BTreeSet<PathBuf>> {
    all_mounts(&std::fs::read("/proc/self/mountinfo").ok()?)
}

/// Whether all of `path` is `owner`'s, and nobody else can change any of it.
/// `None` when that could not be found out. Another disk in there, or another
/// folder that is mounted in there, is somebody's own business, and a command
/// would go into it. The list of `mounts` has them all. The number of the
/// device says nothing: it is another one in a subvolume, and in an overlay for
/// each layer, without anything being mounted there.
fn is_all_of(
    owner: u32,
    path: &Path,
    mounts: Option<&BTreeSet<PathBuf>>,
    patience: &mut Patience,
) -> Option<bool> {
    // Whether something may be mounted on `path` itself is not asked here, as
    // it may on some: see `Found::mounted`.
    let inside = |mount: &PathBuf| mount != path && mount.starts_with(path);
    if mounts?.iter().any(inside) {
        return Some(false);
    }
    let mut left = vec![path.to_path_buf()];
    while let Some(path) = left.pop() {
        patience.entries = patience.entries.checked_sub(1)?;
        if patience.deadline.is_over() {
            return None;
        }
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.uid() != owner {
            return Some(false);
        }
        // The commands do not follow those they come upon.
        if meta.is_symlink() {
            continue;
        }
        if meta.mode() & 0o022 != 0 || !is_single(&meta) {
            return Some(false);
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path).ok()? {
                if left.len() >= patience.entries {
                    return None;
                }
                left.push(entry.ok()?.path());
            }
        }
    }
    Some(true)
}

impl Found {
    /// Nothing yet but where something is mounted now, for files that are in
    /// `folders` of rMail's or elsewhere.
    pub(super) fn among(folders: &[&Path]) -> Self {
        Self {
            mounts: mounts_now(),
            folders: folders
                .iter()
                .filter_map(|folder| Some(follow(folder).ok()?.real))
                .collect(),
            ..Self::default()
        }
    }

    /// Where something is mounted that `path` is, or is in, other than one of
    /// `folders` or what these are in. That may be another disk, or a folder or
    /// file that also has its place elsewhere, so whoever changes it here may
    /// be changing what is not rMail's.
    pub(super) fn mounted(&self, path: &Path) -> Fact<Option<&Path>> {
        // Of thousands not every one was taken in, but the folder was.
        let real = path.ancestors().find_map(|above| {
            let real = &self.ways.get(above)?.real;
            // Joining nothing would add a slash.
            Some(match path.strip_prefix(above) {
                Ok(rest) if rest != Path::new("") => real.join(rest),
                _ => real.clone(),
            })
        });
        let real = real.unwrap_or_else(|| path.to_path_buf());
        let folder = real
            .ancestors()
            .position(|above| self.folders.contains(above));
        if folder == Some(0) {
            return Ok(None);
        }
        let mounts = self.mounts.as_ref().ok_or_else(|| {
            format!(
                "It could not be found out whether something else is mounted at {}.",
                path.display()
            )
        })?;
        Ok(real
            .ancestors()
            .take(folder.unwrap_or(1))
            .filter_map(|above| mounts.get(above))
            .last()
            .map(PathBuf::as_path))
    }

    /// Everywhere in `folders` that something else is mounted.
    pub(super) fn mounts_inside(&self) -> impl Iterator<Item = &Path> {
        let mounts = self.mounts.iter().flatten().map(PathBuf::as_path);
        mounts.filter(|mount| {
            !self.folders.contains(*mount)
                && mount.ancestors().any(|above| self.folders.contains(above))
        })
    }

    /// Take in `path` and all on the way to it. What cannot be looked at is
    /// left out, and there is no command about it then.
    pub(super) fn add(&mut self, path: &Path) {
        let Ok(way) = follow(path) else {
            return;
        };
        for path in way.passed.iter().chain([&way.real]) {
            if self.entries.contains_key(path) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return;
            };
            let entry = Entry::of(path, &meta);
            self.groups
                .entry(entry.gid)
                .or_insert_with(|| crate::privileges::group_name(entry.gid));
            self.entries.insert(path.clone(), entry);
        }
        self.ways.insert(path.to_path_buf(), way);
    }

    /// `paths`, taken in before, may be one file under several names. When
    /// these are all it has, changing it changes nothing that is not known.
    pub(super) fn know_names(&mut self, paths: &[&Path]) {
        let mut files = BTreeMap::<_, BTreeSet<PathBuf>>::new();
        for way in paths.iter().filter_map(|path| self.ways.get(*path)) {
            if let Ok(meta) = std::fs::symlink_metadata(&way.real)
                && meta.is_file()
            {
                files
                    .entry((meta.dev(), meta.ino(), meta.nlink()))
                    .or_default()
                    .insert(way.real.clone());
            }
        }
        for ((_, _, names), known) in files {
            if known.len() as u64 == names {
                for path in known {
                    self.entries.entry(path).and_modify(|it| it.single = true);
                }
            }
        }
    }

    /// Find out whether the folder `path`, taken in before, is root's alone
    /// with all that is in it, as after a copy that did not keep the owners.
    /// Then nobody can have put anything in there for a command to find.
    pub(super) fn look_through(&mut self, path: &Path, patience: &mut Patience) -> bool {
        let Some(way) = self.ways.get(path) else {
            return false;
        };
        let real = way.real.clone();
        let roots = self
            .entries
            .get(&real)
            .is_some_and(|entry| entry.directory && entry.uid == 0);
        if !roots {
            return false;
        }
        if !self.is_whole(&real) {
            match is_all_of(0, &real, self.mounts.as_ref(), patience) {
                Some(true) => self.whole.insert(real),
                Some(false) => return false,
                None => {
                    self.unsure.insert(real);
                    return false;
                }
            };
        }
        true
    }

    /// While folders were looked through, something may have been mounted in
    /// there.
    pub(super) fn look_at_mounts_again(&mut self) {
        self.mounted_since(mounts_now());
    }

    fn mounted_since(&mut self, now: Option<BTreeSet<PathBuf>>) {
        self.mounts = self.mounts.take().zip(now).map(|(mut before, now)| {
            before.extend(now);
            before
        });
        let mounts = self.mounts.as_ref();
        self.whole.retain(|path| {
            let inside = |mount: &PathBuf| mount != path && mount.starts_with(path);
            mounts.is_some_and(|mounts| !mounts.iter().any(inside))
        });
    }

    pub(super) fn is_whole(&self, real: &Path) -> bool {
        real.ancestors().any(|above| self.whole.contains(above))
    }

    pub(super) fn entry(&self, path: &Path) -> Option<&Entry> {
        self.entries.get(&self.ways.get(path)?.real)
    }

    pub(super) fn group(&self, gid: u32) -> &str {
        self.groups.get(&gid).map_or("", String::as_str)
    }

    /// Where `path` leads, if nobody but root can have it lead elsewhere by
    /// the time a command is run, or why a command must not name it.
    pub(super) fn settled(&self, path: &Path) -> Fact<&Path> {
        self.settled_among(path, &self.entries)
    }

    /// An error if `path` is where something else is mounted, or in there.
    /// Every step that names a path asks this.
    fn unmounted(&self, path: &Path) -> Fact<()> {
        match self.mounted(path)? {
            None => Ok(()),
            Some(mount) => Err(format!(
                "Something else is mounted at {}, which may not be rMail's.",
                mount.display()
            )),
        }
    }

    fn settled_among(&self, path: &Path, entries: &BTreeMap<PathBuf, Entry>) -> Fact<&Path> {
        let unseen = || format!("{} could not be looked at.", path.display());
        let way = self.ways.get(path).ok_or_else(unseen)?;
        if let Some((link, _)) = way.links.iter().find(|(_, uid)| *uid != 0) {
            return Err(format!(
                "{} is a link that root did not make, and it is worth finding out who did.",
                link.display()
            ));
        }
        for directory in &way.passed {
            let entry = entries.get(directory).ok_or_else(unseen)?;
            // With a longer list of who may do what, the bits of the group
            // are the most that anybody on it can have. The bit that keeps
            // people from removing what is another's does not keep them from
            // putting something in a place that is free.
            if entry.uid != 0 || entry.mode & (WRITE << 3 | WRITE) != 0 {
                return Err(format!(
                    "Others than root can change what is in {}, so {} may be something else by the time a command is run.",
                    directory.display(),
                    path.display()
                ));
            }
        }
        if is_the_systems(&way.real) {
            return Err(format!(
                "{} belongs to the system and not to rMail alone.",
                way.real.display()
            ));
        }
        if shell::path(&way.real).is_none() {
            return Err(format!(
                "There is a character in the name of {} that a terminal could take for something else.",
                path.display()
            ));
        }
        self.unmounted(path)?;
        if !entries.get(&way.real).ok_or_else(unseen)?.single {
            return Err(format!(
                "{} is also in another place under another name, or no ordinary file.",
                way.real.display()
            ));
        }
        Ok(&way.real)
    }

    /// The steps that give `paths` to the services: a folder with all that is
    /// in it where that is safe, and otherwise by itself. What is in a folder
    /// comes before it, as whoever has the folder can put something else there.
    pub(super) fn giving<'a>(&self, paths: &BTreeSet<&'a Path>) -> Vec<Step<'a>> {
        let real = |path: &Path| self.ways.get(path).map(|way| way.real.as_path());
        let whole = paths
            .iter()
            .filter_map(|path| real(path))
            .filter(|place| self.whole.contains(*place))
            .collect::<BTreeSet<_>>();
        let mut sorted = BTreeMap::<_, Vec<_>>::new();
        for path in paths {
            let Some(place) = real(path) else {
                // It is refused with the reason.
                sorted.entry((usize::MAX, false)).or_default().push(*path);
                continue;
            };
            if !place.ancestors().skip(1).any(|above| whole.contains(above)) {
                let key = (place.components().count(), self.whole.contains(place));
                sorted.entry(key).or_default().push(*path);
            }
        }
        // Permissions of an owner come before it gets one: the services may be
        // reading it as its group, or as "everybody".
        sorted
            .into_iter()
            .rev()
            .flat_map(|((_, whole), paths)| {
                let reach = if whole { Reach::Below } else { Reach::Itself };
                [
                    Step::Mode("u+rwX", reach, paths.clone()),
                    Step::Owner(reach, paths),
                ]
            })
            .collect()
    }
}

pub(super) fn too_large(path: &Path) -> String {
    format!(
        "There is too much in {} to look through here, or some of it is closed to this program, so it is not certain that all of it is what it should be.",
        path.display()
    )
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

/// One step of a command, about paths as they are in [`Found::ways`]. The user
/// of the services can change what it was given at once, so what is in a folder
/// has to come before the folder.
#[derive(Debug, Clone)]
pub(super) enum Step<'a> {
    Mode(&'static str, Reach, Vec<&'a Path>),
    /// The same for one path, done by the user of the services, to whom it
    /// belongs. As that account can change only what is its own, it does not
    /// matter who controls the way.
    Own(&'static str, &'a Path),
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
                    single: true,
                })
            })
        })
}

/// Directories that belong to the system as a whole, and are not handed over
/// even if root itself made the link that leads to one.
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
    /// Go through `paths` one by one, as the command does, and say where each
    /// of them leads. After every single one, the services may have changed
    /// whatever they can.
    fn change(
        &mut self,
        found: &Found,
        reach: Reach,
        paths: &[&Path],
        change: impl Fn(&mut Entry),
    ) -> Fact<Vec<PathBuf>> {
        let mut places = Vec::new();
        for path in paths {
            let real = found.settled_among(path, &self.entries)?;
            // Somebody who was given a part of it can link anything there.
            let roots = || {
                let mut inside = self.entries.iter().filter(|it| it.0.starts_with(real));
                found.is_whole(real) && inside.all(|(_, entry)| entry.uid == 0)
            };
            if reach == Reach::Below && !roots() {
                return Err(format!(
                    "Others than root may have put something in {}.",
                    real.display()
                ));
            }
            for (path, entry) in &mut self.entries {
                if path == real || (reach == Reach::Below && path.starts_with(real)) {
                    change(entry);
                }
            }
            places.push(real.to_path_buf());
        }
        if reach == Reach::Below {
            for (_, entry) in &mut self.below {
                change(entry);
            }
        }
        Ok(places)
    }

    /// What stops a service in `groups` from doing what `need` says, if
    /// anything does.
    fn lacks(&self, found: &Found, need: &Need, groups: &[u32]) -> Option<PathBuf> {
        let Some(Way { real, passed, .. }) = found.ways.get(need.path) else {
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
/// the last they can do all in `needs`. And whatever anybody but root does
/// between the check and the command, or while it runs, it changes nothing but
/// what was looked at.
pub(super) fn command(
    found: &Found,
    user: &Fact<ServiceUser>,
    needs: &[Need],
    steps: &[Step],
) -> Fact<String> {
    let user = user
        .as_ref()
        .map_err(|why| format!("It is not certain which user the services run as: {why}."))?;
    let arguments = |paths: &[PathBuf]| -> Fact<String> {
        paths
            .iter()
            .map(|path| {
                let word = shell::path(path).ok_or_else(|| {
                    format!(
                        "There is a character in the name of {} that a terminal could take for something else.",
                        path.display()
                    )
                })?;
                Ok(format!(" {word}"))
            })
            .collect()
    };
    let named = |name: &str| {
        shell::word(name)
            .filter(|_| !name.is_empty())
            .ok_or("A user or group has a name that no command takes.".to_string())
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
                let paths = trial.change(found, *reach, paths, |entry| {
                    entry.mode = changed(entry.mode, entry.directory, change);
                })?;
                let paths = arguments(&paths)?;
                format!("sudo chmod{} {change}{paths}", recursive(*reach))
            }
            Step::Own(change, path) => {
                let unseen = || format!("{} could not be looked at.", path.display());
                let real = &found.ways.get(*path).ok_or_else(unseen)?.real;
                let entry = trial.entries.get_mut(real).ok_or_else(unseen)?;
                found.unmounted(path)?;
                // Without an account, the name is the number.
                if entry.uid != user.uid || user.uid == 0 || user.name.parse::<u32>().is_ok() {
                    return Err(format!(
                        "{} is not an account's that could do it.",
                        path.display()
                    ));
                }
                entry.mode = changed(entry.mode, entry.directory, change);
                let paths = arguments(std::slice::from_ref(real))?;
                format!("sudo -u {} chmod {change}{paths}", named(&user.name)?)
            }
            Step::Owner(reach, paths) => {
                let paths = trial.change(found, *reach, paths, |entry| entry.uid = user.uid)?;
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
                let paths =
                    trial.change(found, Reach::Itself, &[path], |entry| entry.gid = *gid)?;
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
        let mut found = Self {
            mounts: Some(BTreeSet::new()),
            ..Self::default()
        };
        let folder = Entry {
            uid: 0,
            gid: 0,
            mode: 0o755,
            directory: true,
            listed: false,
            single: true,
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
                single: true,
            };
            found.entries.insert(path.clone(), entry);
            let way = Way {
                real: path.clone(),
                passed,
                links: Vec::new(),
            };
            found.ways.insert(path, way);
        }
        found.groups = [(0, "root"), (990, "rmail"), (42, "ssl-cert"), (50, "staff")]
            .map(|(gid, name)| (gid, name.to_string()))
            .into();
        found
    }

    /// As if root had made a copy of `folder`.
    pub(super) fn all_roots(&mut self, folder: &Path) {
        for (path, entry) in &mut self.entries {
            if path.starts_with(folder) {
                entry.uid = 0;
            }
        }
        self.whole.insert(folder.to_path_buf());
    }

    /// Whatever is above `root` on the machine the tests run on, let it be
    /// root's, which everybody can pass.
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
    use std::time::{Duration, Instant};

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
        /// Where links lead, and who made them.
        links: BTreeMap<PathBuf, (PathBuf, u32)>,
        /// Files that are another one under a second name.
        twins: BTreeMap<PathBuf, PathBuf>,
        /// Where something else is mounted.
        mounts: BTreeSet<PathBuf>,
        user: ServiceUser,
        /// The groups of the services that run.
        running: Vec<u32>,
    }

    impl World {
        fn new(user: &ServiceUser) -> Self {
            let mut world = Self {
                files: BTreeMap::new(),
                links: BTreeMap::new(),
                twins: BTreeMap::new(),
                mounts: BTreeSet::new(),
                user: user.clone(),
                running: user.groups.clone(),
            };
            world.put("/", 0, 0, 0o755, true);
            world.put(SECRET, 0, 0, 0o755, true);
            world.put("/secret/folder", 0, 0, 0o755, true);
            world.put("/secret/file", 0, 0, 0o644, false);
            world
        }

        fn put(&mut self, path: &str, uid: u32, gid: u32, mode: u32, directory: bool) {
            let entry = Entry {
                uid,
                gid,
                mode,
                directory,
                listed: false,
                single: true,
            };
            self.files.insert(path.into(), entry);
        }

        fn lead(&self, path: &Path) -> Way {
            let mut way = Way {
                real: "/".into(),
                ..Way::default()
            };
            for name in path.iter().skip(1) {
                way.passed.push(way.real.clone());
                let next = way.real.join(name);
                way.real = match self.links.get(&next) {
                    None => next,
                    Some((target, uid)) => {
                        let mut on = self.lead(target);
                        way.passed.append(&mut on.passed);
                        way.links.push((next, *uid));
                        way.links.append(&mut on.links);
                        on.real
                    }
                };
            }
            way
        }

        fn found(&self, paths: &[&Path]) -> Found {
            let mut found = Found {
                entries: self.files.clone(),
                ways: paths
                    .iter()
                    .map(|path| (path.to_path_buf(), self.lead(path)))
                    .collect(),
                groups: GROUPS
                    .iter()
                    .map(|(gid, name)| (*gid, name.to_string()))
                    .collect(),
                mounts: Some(self.mounts.clone()),
                folders: self
                    .files
                    .keys()
                    .filter(|path| path.ends_with("rmail.db"))
                    .filter_map(|db| db.parent())
                    .chain([Path::new(MAIL)])
                    .map(Path::to_path_buf)
                    .collect(),
                ..Found::default()
            };
            for way in found.ways.values() {
                let inside = |it: &PathBuf| *it != way.real && it.starts_with(&way.real);
                if self.mounts.iter().any(inside) {
                    continue;
                }
                let roots = |(path, entry): (&PathBuf, &Entry)| {
                    !path.starts_with(&way.real)
                        || (entry.uid == 0 && entry.mode & 0o022 == 0 && entry.single)
                };
                if self.files[&way.real].directory && self.files.iter().all(roots) {
                    found.whole.insert(way.real.clone());
                }
            }
            found
        }

        /// Whoever is not root puts a link to what is none of their business,
        /// or another name of it, wherever they can.
        fn strike(&mut self, second_name: bool) {
            let theirs = self
                .files
                .iter()
                .filter(|(_, it)| it.directory && (it.uid != 0 || it.mode & 0o022 != 0))
                .map(|(path, _)| path.clone())
                .collect::<BTreeSet<_>>();
            let taken = self
                .files
                .iter()
                .filter(|(path, _)| path.parent().is_some_and(|it| theirs.contains(it)))
                .map(|(path, entry)| (path.clone(), entry.directory))
                .collect::<Vec<_>>();
            for (path, directory) in taken {
                self.files.retain(|it, _| !it.starts_with(&path));
                if directory || !second_name {
                    let name = if directory { "folder" } else { "file" };
                    self.links
                        .insert(path, (Path::new(SECRET).join(name), OTHER));
                } else {
                    let file = Path::new(SECRET).join("file");
                    self.files.insert(path.clone(), self.files[&file]);
                    self.twins.insert(path, file);
                }
            }
        }

        fn secret(&self) -> Vec<(&PathBuf, &Entry)> {
            let files = self.files.iter();
            files.filter(|it| it.0.starts_with(SECRET)).collect()
        }

        /// Whenever anybody strikes, `command` leaves alone what is not rMail's.
        fn withstand(&self, command: &str) {
            for second_name in [false, true] {
                for from in 0..command.split(" && ").count() {
                    let mut world = self.clone();
                    for (number, step) in command.split(" && ").enumerate() {
                        if number >= from {
                            world.strike(second_name);
                        }
                        if !world.run(step) {
                            break;
                        }
                    }
                    assert_eq!(
                        world.secret(),
                        self.secret(),
                        "{command}: {:?} {:?}",
                        self.files,
                        self.links
                    );
                }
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

        /// Whether `step` succeeds.
        fn run(&mut self, step: &str) -> bool {
            let mut words = step
                .strip_prefix("sudo ")
                .unwrap()
                .split(' ')
                .map(|word| word.trim_matches('\''))
                .collect::<Vec<_>>();
            let as_user = words[0] == "-u";
            if as_user {
                assert_eq!(words[1], self.user.name);
                assert_ne!(self.user.uid, 0);
                words.drain(..2);
                assert_eq!(words[0], "chmod");
            }
            if words.starts_with(&["rmail_ctl", "service", "restart"]) {
                self.running = self.user.groups.clone();
                return true;
            }
            let below = words[1] == "-R";
            let the_link = words.contains(&"-h");
            words.retain(|word| !matches!(*word, "-R" | "-h" | "-aG"));
            let gid = |name: &str| GROUPS.iter().find(|it| it.1 == name).unwrap().0;
            if words[0] == "usermod" {
                assert_eq!(words[2], self.user.name);
                self.user.groups.push(gid(words[1]));
                return true;
            }
            let mut given = Vec::new();
            for path in words[2..].iter().map(Path::new) {
                let above = self.lead(path.parent().unwrap()).real;
                let place = above.join(path.file_name().unwrap());
                if the_link && self.links.contains_key(&place) {
                    continue;
                }
                let real = self.lead(path).real;
                let Some(entry) = self.files.get(&real) else {
                    return false;
                };
                if as_user && entry.uid != self.user.uid {
                    return false;
                }
                given.push(real);
            }
            let twins = self
                .twins
                .iter()
                .filter(|(path, _)| {
                    given
                        .iter()
                        .any(|it| *path == it || (below && path.starts_with(it)))
                })
                .map(|(_, file)| file.clone())
                .collect::<Vec<_>>();
            for (path, entry) in &mut self.files {
                if !twins.contains(path)
                    && !given
                        .iter()
                        .any(|given| path == given || (below && path.starts_with(given)))
                {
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
            true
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
            self.withstand(command);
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
                assert!(self.run(step), "{command}: {step}");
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
            assert_eq!(self.secret(), before.secret(), "{command}");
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
    /// What is none of rMail's, as everything else on a machine.
    const SECRET: &str = "/secret";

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
                (0, SHARED, 0o775),
                // As /tmp: the bit that makes it special helps nobody here.
                (0, 0, 0o777),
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
                                    let root = command_of(&check).starts_with("sudo chmod");
                                    let only_roots = (folder_owner, folder_mode & 0o022) == (0, 0);
                                    assert!(only_roots || (!root && owner == user.uid));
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
    const DOMAIN: &str = "/srv/mail/example.com";
    const ALICE: &str = "/srv/mail/example.com/alice";

    /// What the check finds in `world`, as `files` in `local.rs` does.
    fn data_check(world: &World, user: Fact<ServiceUser>) -> Option<Check> {
        let mail = Path::new(MAIL);
        let db = world
            .files
            .keys()
            .find(|path| path.ends_with("rmail.db"))
            .unwrap();
        let owner = user.as_ref().map_or(world.files[db].uid, |it| it.uid);
        let entry = |path: &Path| world.files.get(&world.lead(path).real);
        let open = |path: &Path| {
            let way = world.lead(path);
            world.files[&way.real].mode & 0o004 != 0
                && way
                    .passed
                    .iter()
                    .all(|directory| world.files[directory].mode & 0o001 != 0)
        };
        let mut files = Files::default();
        let folders = BTreeSet::from([mail, db.parent().unwrap()]);
        let mut looked_at = folders.iter().copied().collect::<Vec<_>>();
        let outbound = Path::new("/srv/mail/outbound");
        for path in [db, outbound, Path::new(DOMAIN), Path::new(ALICE)] {
            let Some(it) = entry(path) else {
                continue;
            };
            looked_at.push(path);
            let through = path
                .ancestors()
                .find_map(|it| Some((it.to_path_buf(), world.links.get(it)?.0.clone())));
            let foreign = it.uid != owner && owner != 0;
            let elsewhere = foreign && through.is_some();
            let exposed = (path == db || path.ends_with("alice")) && !elsewhere && open(path);
            if let Some(link) = through.filter(|_| foreign || exposed) {
                let link = (link.0, Some(link.1));
                files.links.insert(path.into(), link);
            }
            if foreign {
                files.foreign.push(path.into());
            }
            if exposed {
                files.exposed.push(path.into());
            }
        }
        for folder in folders {
            match &user {
                Ok(user) if user.uid == 0 => {}
                Ok(user) => {
                    if !world.files[folder].lets(user.uid, &user.groups, 0o7) {
                        files.closed.push(folder.into());
                    }
                }
                Err(_) => {
                    if world.files[folder].uid != owner {
                        files.foreign.push(folder.into());
                    }
                }
            }
        }
        files.found = world.found(&looked_at);
        let mut local = healthy();
        local.config.global.mail_root = MAIL.into();
        local.config.global.db_path = db.display().to_string();
        local.user = user;
        local.files = Ok(files);
        let check = server::files(&local);
        (check.result != Outcome::Ok).then_some(check)
    }

    fn mail(user: &ServiceUser, root: (u32, u32, u32), inside: (u32, u32, u32)) -> World {
        let mut world = World::new(user);
        world.put("/srv", 0, 0, 0o755, true);
        world.put(MAIL, root.0, root.1, root.2, true);
        let (uid, gid, mode) = inside;
        world.put(DB, uid, gid, mode & 0o666, false);
        for folder in ["/srv/mail/outbound", DOMAIN] {
            world.put(folder, uid, gid, mode, true);
        }
        world
    }

    #[test]
    fn no_command_takes_the_data_from_the_services() {
        let (mut given, mut recursive, mut withheld) = (0, 0, 0);
        let owners = [0, RMAIL, OTHER];
        let modes = [0o755, 0o700, 0o711, 0o057, 0o775];
        let mut check_one = |world: &mut World| {
            let user = Ok(world.user.clone());
            let Some(check) = data_check(world, user.clone()) else {
                return;
            };
            if !world.follow(&check, &[]) {
                withheld += 1;
                return;
            }
            given += 1;
            let command = &check.fix.as_ref().unwrap().commands[0];
            recursive += usize::from(command.contains(" -R "));
            // All that can be done was done at once.
            let left = data_check(world, user);
            assert!(
                left.is_none_or(|left| left.fix.unwrap().commands.is_empty()),
                "{command}: {:?}",
                world.files
            );
        };
        for user in users() {
            for above in [0o755, 0o700, 0o777] {
                for (root, inside) in owners.iter().flat_map(|a| owners.map(|b| (*a, b))) {
                    for (root_mode, mode) in modes.iter().flat_map(|a| modes.map(|b| (*a, b))) {
                        for deep in owners {
                            let mut world =
                                mail(&user, (root, root, root_mode), (inside, OTHER, mode));
                            world.files.get_mut(Path::new("/srv")).unwrap().mode = above;
                            world.put(ALICE, deep, RMAIL, mode, true);
                            // What nobody looked at.
                            let message = "/srv/mail/example.com/alice/1.eml";
                            world.put(message, deep, RMAIL, mode & 0o644, false);
                            world.put("/srv/mail/outbound/1.eml", deep, deep, mode & 0o644, false);
                            let mut second = world.clone();
                            second.files.get_mut(Path::new(message)).unwrap().single = false;
                            check_one(&mut world.clone());
                            check_one(&mut second);
                            // Somebody made links, or root did when it copied
                            // what somebody made.
                            for (link, uid) in [DOMAIN, ALICE]
                                .iter()
                                .flat_map(|link| [0, RMAIL].map(|uid| (*link, uid)))
                            {
                                let mut planted = world.clone();
                                planted.files.retain(|path, _| !path.starts_with(link));
                                let target = (PathBuf::from("/secret/folder"), uid);
                                planted.links.insert(link.into(), target);
                                check_one(&mut planted);
                            }
                        }
                    }
                }
            }
        }
        assert!(
            given > 500 && recursive > 100 && withheld > 500,
            "{given} {recursive} {withheld}"
        );
    }

    fn command_of(check: &Check) -> &str {
        let commands = &check.fix.as_ref().unwrap().commands;
        commands.first().map_or("", String::as_str)
    }

    #[test]
    fn a_copy_by_root_is_given_with_all_that_is_in_it() {
        let user = users()[0].clone();
        let copy = || {
            let mut world = mail(&user, (0, 0, 0o755), (0, 0, 0o755));
            world.put(ALICE, 0, 0, 0o755, true);
            world
        };
        let mut world = copy();
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(check.result, Outcome::Problem);
        assert_eq!(
            command_of(&check),
            "sudo chmod -R u+rwX /srv/mail && sudo chown -R -h rmail /srv/mail && sudo chmod o-rwx /srv/mail"
        );
        assert!(world.follow(&check, &[(Path::new(ALICE), "rwx")]));
        assert!(data_check(&world, Ok(user.clone())).is_none());

        // As soon as somebody else can have put something in there, only what
        // was looked at is given, and what is in a folder comes before it.
        for mode in [0o775, 0o757] {
            let mut world = copy();
            world.files.get_mut(Path::new(ALICE)).unwrap().mode = mode;
            let check = data_check(&world, Ok(user.clone())).unwrap();
            assert!(
                !command_of(&check).contains("-R -h rmail /srv/mail "),
                "{check:?}"
            );
            assert!(world.follow(&check, &[(Path::new(ALICE), "rwx")]));
            let text = &check.fix.unwrap().text;
            let told = format!("Of {DOMAIN} and {ALICE} only the folder itself");
            assert!(text.contains(&told), "{text}");
        }
        let mut world = copy();
        world.put(
            "/srv/mail/example.com/alice/1.eml",
            RMAIL,
            RMAIL,
            0o600,
            false,
        );
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(
            command_of(&check).split(" && ").nth(1),
            Some("sudo chown -h rmail /srv/mail/example.com/alice")
        );
        let last = "sudo chown -h rmail /srv/mail && sudo chmod o-rwx /srv/mail";
        assert!(command_of(&check).ends_with(last), "{check:?}");

        // It was not possible to look at all of it.
        let mut found = copy().found(&[Path::new(DOMAIN)]);
        found.whole.clear();
        found.unsure.insert(DOMAIN.into());
        let mut local = healthy();
        local.user = Ok(user);
        local.files = Ok(Files {
            foreign: vec![DOMAIN.into()],
            found,
            ..Files::default()
        });
        let check = server::files(&local);
        assert_eq!(command_of(&check), "");
        let text = &check.fix.unwrap().text;
        assert!(text.contains("too much in /srv/mail/example.com"), "{text}");
    }

    #[test]
    fn a_link_in_the_mail_folder_is_only_spoken_of() {
        let user = users()[0].clone();
        for (link, uid) in [(DOMAIN, RMAIL), (DOMAIN, 0), (ALICE, RMAIL), (ALICE, OTHER)] {
            for root in [0, RMAIL] {
                let mut world = mail(&user, (root, root, 0o755), (root, root, 0o755));
                world.files.retain(|path, _| !path.starts_with(link));
                let target = PathBuf::from("/secret/folder");
                world.links.insert(link.into(), (target, uid));
                let check = data_check(&world, Ok(user.clone())).unwrap();
                assert!(!command_of(&check).contains("secret"), "{check:?}");
                let text = &check.fix.as_ref().unwrap().text;
                let told = format!("{link} leads to /secret/folder. Find out who made them");
                assert!(text.contains(&told), "{text}");
                world.follow(&check, &[]);
            }
        }
    }

    #[test]
    fn a_link_that_only_root_can_change_is_followed() {
        let user = users()[0].clone();
        let mut world = World::new(&user);
        for folder in ["/etc", "/etc/live", "/etc/keys"] {
            world.put(folder, 0, 0, 0o755, true);
        }
        world.put(KEY, 0, 0, 0o644, false);
        let live = Path::new("/etc/live/key.pem");
        let check = |world: &World| {
            let mut local = healthy();
            local.user = Ok(user.clone());
            local.certificate.key_exposed = true;
            local.certificate.key_path = live.into();
            local.certificate.key_files = world.found(&[live]);
            server::certificate_key(&local).remove(0)
        };
        world.links.insert(live.into(), (KEY.into(), 0));
        let found = check(&world);
        assert_eq!(command_of(&found).matches(KEY).count(), 3, "{found:?}");
        assert!(world.clone().follow(&found, &[(Path::new(KEY), "r")]));
        // One that somebody else made or could replace, also further on.
        let mut theirs = world.clone();
        theirs.links.insert(live.into(), (KEY.into(), RMAIL));
        let mut open = world.clone();
        open.put("/etc/live", 0, SHARED, 0o775, true);
        let mut like_tmp = world.clone();
        like_tmp.put("/etc/live", 0, 0, 0o777, true);
        let mut further = world.clone();
        further.put("/etc/keys", RMAIL, RMAIL, 0o755, true);
        let mut twice = world.clone();
        twice.files.get_mut(Path::new(KEY)).unwrap().single = false;
        for (mut world, why) in [
            (theirs, "a link that root did not make"),
            (open, "Others than root can change what is in /etc/live"),
            (like_tmp, "Others than root can change what is in /etc/live"),
            (further, "Others than root can change what is in /etc/keys"),
            (twice, "under another name"),
        ] {
            let found = check(&world);
            assert!(!world.follow(&found, &[]), "{found:?}");
            let text = found.fix.unwrap().text;
            assert!(text.contains(why), "{text}");
        }
    }

    /// As the package has it: everything is in a folder of the services.
    #[test]
    fn in_a_folder_of_the_services_they_close_it_themselves() {
        let user = users()[0].clone();
        let mut world = mail(&user, (RMAIL, RMAIL, 0o755), (RMAIL, RMAIL, 0o755));
        world.put("/srv", RMAIL, RMAIL, 0o755, true);
        world.put(ALICE, RMAIL, RMAIL, 0o755, true);
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(command_of(&check), "sudo -u rmail chmod o-rwx /srv/mail");
        let text = &check.fix.as_ref().unwrap().text;
        assert!(
            text.contains("run as the account rmail, which can"),
            "{text}"
        );
        assert!(world.follow(&check, &[(Path::new(ALICE), "rwx")]));
        assert!(data_check(&world, Ok(user.clone())).is_none());

        // A name that is no word, and a folder that somebody else has.
        let found = world.found(&[Path::new(MAIL)]);
        let own = [Step::Own("o-rwx", Path::new(MAIL))];
        let user_named = |uid, name: &str| Ok(ServiceUser::made(uid, name, &[]));
        assert!(command(&found, &user_named(RMAIL, "rmail"), &[], &own).is_ok());
        for (uid, name) in [(RMAIL, "a\\"), (RMAIL, "990"), (OTHER, "x"), (0, "root")] {
            assert!(
                command(&found, &user_named(uid, name), &[], &own).is_err(),
                "{name}"
            );
        }

        // A new disk there is root's, and cannot be given by a command.
        world.put(MAIL, 0, 0, 0o700, true);
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(command_of(&check), "");
        let text = check.fix.unwrap().text;
        for part in [
            "For /srv/mail no command is given. Others than root can change what is in /srv,",
            "in this order: stop the services (sudo rmail_ctl service stop); look there for links",
            "give /srv/mail to the account rmail (user id 990), with what is in there and belongs to somebody else;",
            "; start the services again (sudo rmail_ctl service start).",
            "rmail_backup.timer",
        ] {
            assert!(text.contains(part), "{text}");
        }

        // Of all that is on it, the outermost says enough.
        for path in ["/srv/mail/outbound", DOMAIN, ALICE, DB] {
            world.files.get_mut(Path::new(path)).unwrap().uid = 0;
        }
        let check = data_check(&world, Ok(user.clone())).unwrap();
        let text = check.fix.unwrap().text;
        assert!(
            text.contains("For /srv/mail no command is given."),
            "{text}"
        );
        assert!(text.contains("give /srv/mail to the account"), "{text}");
        assert!(!text.contains("/srv/mail/"), "{text}");

        // Whoever does it by hand must not go into what is not rMail's.
        let mut said = |mounts: &[&str]| {
            world.mounts = mounts.iter().map(PathBuf::from).collect();
            let check = data_check(&world, Ok(user.clone())).unwrap();
            assert!(!world.follow(&check, &[]));
            check.fix.unwrap().text
        };
        let text = said(&[MAIL, DOMAIN, ALICE, "/srv/mail/a b"]);
        for part in [
            "Something else is mounted at /srv/mail/example.com: another disk",
            "on a disk of its own, give it to the account rmail (user id 990) by hand",
            "service stop); unmount what is mounted in there (sudo umount /srv/mail/example.com/alice /srv/mail/example.com '/srv/mail/a b'); check with findmnt that nothing is left in there, and unmount again what is; look there",
            "belongs to somebody else; ",
            "; mount again what is meant to be there; start the services",
        ] {
            assert!(text.contains(part), "{text}");
        }
        // In words where a name is no word, or there are many.
        let many = (0..20).map(|number| format!("{MAIL}/{number}"));
        let many = many.collect::<Vec<_>>();
        let many = many.iter().map(String::as_str).collect::<Vec<_>>();
        for mounts in [&["/srv/mail/a\\b"][..], &many] {
            let text = said(mounts);
            assert!(
                text.contains("(sudo umount and the place): /srv/mail/"),
                "{text}"
            );
        }
        assert!(!said(&["/", "/srv", MAIL]).contains("mount "));

        let mut local = healthy();
        local.user = Ok(user);
        let mut found = world.found(&[Path::new(MAIL)]);
        found.mounts = None;
        local.files = Ok(Files {
            closed: vec![MAIL.into()],
            found,
            ..Files::default()
        });
        let text = server::files(&local).fix.unwrap().text;
        for part in [
            "service stop); look for what is mounted in there (findmnt), and unmount all of it",
            "; mount again what is meant to be there; start the services",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }

    /// It is another disk, or in another place as well, as after
    /// `mount --bind` of a folder of the system.
    #[test]
    fn what_is_mounted_in_the_mail_folder_is_only_spoken_of() {
        let user = users()[0].clone();
        for (mount, uid) in [(DOMAIN, 0), (DOMAIN, OTHER), (ALICE, 0), (ALICE, RMAIL)] {
            for (root, directory) in [(0, true), (0, false), (RMAIL, true)] {
                let mut world = mail(&user, (root, root, 0o755), (0, 0, 0o755));
                world.put(ALICE, 0, 0, 0o755, true);
                world.files.retain(|path, _| !path.starts_with(mount));
                world.put(mount, uid, uid, 0o755, directory);
                world.mounts = ["/", MAIL, mount].map(PathBuf::from).into();
                let check = data_check(&world, Ok(user.clone())).unwrap();
                let command = command_of(&check);
                assert!(!command.contains(mount), "{command}");
                assert!(!command.contains("-R -h rmail /srv/mail "), "{command}");
                let text = &check.fix.as_ref().unwrap().text;
                let told = format!("Something else is mounted at {mount}: another disk");
                assert_eq!(text.contains(&told), uid != RMAIL, "{text}");
                world.follow(&check, &[]);
            }
        }
    }

    #[test]
    fn no_step_names_a_mount_or_what_is_in_it() {
        let user = users()[0].clone();
        let mut world = mail(&user, (0, 0, 0o755), (0, 0, 0o755));
        let (spaced, file) = ("/srv/mail/a b", "/srv/mail/example.com/file");
        let within = "/srv/mail/a b/c";
        for path in [spaced, within] {
            world.put(path, 0, 0, 0o755, true);
        }
        world.put(file, 0, 0, 0o644, false);
        let known = [MAIL, DOMAIN, spaced, within, file, DB].map(Path::new);
        // For each step, whether there is no command because of a mount.
        let refused = |world: &World, path: &str, uid: u32| {
            let path = Path::new(path);
            let mut found = world.found(&known);
            found.entries.get_mut(path).unwrap().uid = uid;
            let user = Ok(user.clone());
            let steps = [
                Step::Mode("u+rwX", Reach::Itself, vec![path]),
                Step::Mode("u+rwX", Reach::Below, vec![path]),
                Step::Owner(Reach::Itself, vec![path]),
                Step::Owner(Reach::Below, vec![path]),
                Step::Group(path),
                Step::Own("o-rwx", path),
            ];
            steps.map(|step| match command(&found, &user, &[], &[step]) {
                Ok(_) => false,
                Err(why) => why.contains("is mounted at"),
            })
        };
        for path in [spaced, within, file] {
            assert_eq!(refused(&world, path, 0), [false; 6], "{path}");
        }
        // Where the mail folder is, and that itself.
        world.mounts = ["/", "/srv", MAIL].map(PathBuf::from).into();
        for path in [MAIL, DOMAIN, spaced, within, file, DB] {
            assert_eq!(refused(&world, path, 0), [false; 6], "{path}");
            assert_eq!(refused(&world, path, RMAIL), [false; 6], "{path}");
        }
        world.mounts.extend([spaced, file].map(PathBuf::from));
        for path in [spaced, within, file] {
            assert_eq!(refused(&world, path, 0), [true; 6], "{path}");
            assert_eq!(refused(&world, path, RMAIL), [true; 6], "{path}");
        }
        assert_eq!(refused(&world, DB, 0), [false; 6]);

        // The folder of the database may be such a place, and one further in.
        world.put("/srv/mail/a b/c/rmail.db", 0, 0, 0o600, false);
        world.mounts.insert(within.into());
        let found = world.found(&known);
        assert_eq!(found.mounted(Path::new(within)), Ok(None));
        let mounted = |path: &str| found.mounted(Path::new(path)).unwrap().map(Path::to_owned);
        assert_eq!(mounted("/srv/mail/a b/c/x"), None);
        assert_eq!(mounted("/srv/mail/a b/d/x"), Some(spaced.into()));
        assert_eq!(mounted("/srv/mail/a bc"), None);

        // Not to know is no reason to think there is none.
        let mut found = world.found(&known);
        found.mounts = None;
        assert!(found.settled(Path::new(MAIL)).is_ok());
        let why = found.settled(Path::new(DOMAIN)).unwrap_err();
        assert!(why.contains("could not be found out"), "{why}");
    }

    /// As containers are given one.
    #[test]
    fn a_key_that_is_mounted_gets_no_command() {
        for owner in [0, RMAIL] {
            for (mount, given) in [("/etc", true), ("/etc/keys", true), (KEY, false)] {
                let mut world = World::new(&users()[0]);
                world.put("/etc", 0, 0, 0o755, true);
                world.put("/etc/keys", 0, 0, 0o755, true);
                world.put(KEY, owner, owner, 0o644, false);
                world.mounts = ["/", mount].map(PathBuf::from).into();
                let check = key_check(&world, Ok(world.user.clone()));
                assert_eq!(world.follow(&check, &[]), given, "{mount}");
                let text = check.fix.unwrap().text;
                assert_eq!(text.contains("is mounted at"), !given, "{text}");
            }
        }
    }

    /// The shell of whoever copies the command must not read it in another way.
    #[test]
    fn a_name_that_a_shell_may_misread_gets_no_command() {
        let user = users()[0].clone();
        for name in ["a\\'; touch pwned; echo #", "a\nb", "a\u{1b}b", "a\\\\"] {
            let domain = PathBuf::from(MAIL).join(name);
            let mut world = mail(&user, (0, 0, 0o755), (RMAIL, RMAIL, 0o700));
            world.put(domain.to_str().unwrap(), 0, 0, 0o755, true);
            let mut local = healthy();
            local.user = Ok(user.clone());
            local.config.global.mail_root = MAIL.into();
            local.config.global.db_path = DB.into();
            local.files = Ok(Files {
                closed: vec![MAIL.into()],
                foreign: vec![domain.clone()],
                found: world.found(&[Path::new(MAIL), &domain]),
                ..Files::default()
            });
            let check = server::files(&local);
            assert!(!command_of(&check).contains("/srv/mail/"), "{check:?}");
            let text = &check.fix.as_ref().unwrap().text;
            assert!(text.contains("take for something else"), "{text}");
            assert!(world.follow(&check, &[(Path::new(MAIL), "rwx")]));

            // The mail folder itself.
            local.config.global.mail_root = domain.display().to_string();
            local.files = Ok(Files {
                closed: vec![domain.clone()],
                found: world.found(&[&domain, Path::new(MAIL)]),
                ..Files::default()
            });
            assert_eq!(command_of(&server::files(&local)), "");
        }
    }

    #[test]
    fn thousands_of_paths_get_no_command_and_take_no_time() {
        let user = users()[0].clone();
        let mut world = mail(&user, (0, 0, 0o755), (0, 0, 0o755));
        world.files.get_mut(Path::new(DOMAIN)).unwrap().uid = OTHER;
        let mut foreign = Vec::new();
        for number in 0..20_000 {
            foreign.push(PathBuf::from(format!("/srv/mail/{number}.example.com")));
        }
        foreign.sort();
        for path in &foreign[..=MAX_HANDED_OVER] {
            world.put(path.to_str().unwrap(), 0, 0, 0o755, true);
        }
        let mut looked_at = vec![Path::new(MAIL)];
        looked_at.extend(foreign[..=MAX_HANDED_OVER].iter().map(PathBuf::as_path));
        looked_at.sort();
        let check = |many: usize| {
            let mut local = healthy();
            local.user = Ok(user.clone());
            local.config.global.mail_root = MAIL.into();
            local.config.global.db_path = DB.into();
            local.files = Ok(Files {
                closed: vec![MAIL.into()],
                foreign: foreign[..many].to_vec(),
                found: world.found(&looked_at),
                ..Files::default()
            });
            server::files(&local)
        };
        let some = check(MAX_HANDED_OVER - 1);
        assert_eq!(
            command_of(&some).matches("example.com").count(),
            2 * (MAX_HANDED_OVER - 1)
        );
        let start = Instant::now();
        let many = check(foreign.len());
        assert_eq!(command_of(&many), "");
        let text = many.fix.unwrap().text;
        assert!(
            text.contains("For /srv/mail no command is given. These are too many"),
            "{text}"
        );
        // It took a minute for a quarter of them.
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    /// Those that run go on without it for a while, but once the last has gone
    /// and SQLite's files with it, none starts.
    #[test]
    fn the_folder_of_the_database_has_to_be_the_services() {
        let user = users()[0].clone();
        let mut world = mail(&user, (RMAIL, RMAIL, 0o700), (RMAIL, RMAIL, 0o700));
        world.files.remove(Path::new(DB));
        world.put("/srv/db", 0, 0, 0o755, true);
        world.put("/srv/db/rmail.db", RMAIL, RMAIL, 0o600, false);
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert_eq!(check.result, Outcome::Problem);
        assert!(check.detail.contains("none can start again"), "{check:?}");
        assert_eq!(
            command_of(&check),
            "sudo chmod u+rwX /srv/db && sudo chown -h rmail /srv/db"
        );
        assert!(world.follow(&check, &[(Path::new("/srv/db"), "rwx")]));
        assert!(data_check(&world, Ok(user.clone())).is_none());
        // Root's, and open to the group of the services, will do.
        world.put("/srv/db", 0, RMAIL, 0o770, true);
        assert!(data_check(&world, Ok(user.clone())).is_none());
        // It was restored by root, folder and all.
        world.put("/srv/db", 0, 0, 0o700, true);
        world.put("/srv/db/rmail.db", 0, 0, 0o600, false);
        let check = data_check(&world, Ok(user.clone())).unwrap();
        assert!(world.follow(&check, &[(Path::new("/srv/db/rmail.db"), "rw")]));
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
        // The database is in there too.
        assert_eq!(check.result, Outcome::Problem);
        assert!(
            check.detail.contains("cannot make files in /srv/mail."),
            "{check:?}"
        );
        assert_eq!(
            check.fix.as_ref().unwrap().commands,
            ["sudo chmod u+rwX /srv/mail && sudo chown -h rmail /srv/mail"]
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
        let mut world = mail(&user, (0, 0, 0o755), (0, 0, 0o700));
        let path = Path::new(DOMAIN);
        let steps = [Step::Owner(Reach::Itself, vec![path])];
        let found = world.found(&[path]);
        assert!(command(&found, &Ok(user.clone()), &[], &steps).is_ok());
        // Root's own link leads there.
        world.files.retain(|it, _| !it.starts_with(path));
        world.links.insert(path.into(), ("/srv".into(), 0));
        let refused = command(&world.found(&[path]), &Ok(user.clone()), &[], &steps).unwrap_err();
        assert!(refused.contains("/srv belongs to the system"), "{refused}");
        // Nor is anything given to somebody with a name like an option.
        world.user.name = "-R".into();
        assert!(command(&found, &Ok(world.user), &[], &steps).is_err());
    }

    /// Whoever is given a folder may have put a link in it by the next step.
    #[test]
    fn what_is_in_a_folder_is_not_given_after_it() {
        let user = Ok(users()[0].clone());
        let world = mail(&users()[0], (0, 0, 0o755), (0, 0, 0o700));
        let (inside, folder) = (Path::new(DOMAIN), Path::new(MAIL));
        let mut found = world.found(&[inside, folder]);
        for reach in [Reach::Itself, Reach::Below] {
            let together = |paths: [_; 2]| {
                command(&found, &user, &[], &[Step::Owner(reach, paths.to_vec())]).is_ok()
            };
            let apart = |paths: [_; 2]| {
                let steps = paths.map(|path| Step::Owner(reach, vec![path]));
                command(&found, &user, &[], &steps).is_ok()
            };
            let ways: [&dyn Fn([&'static Path; 2]) -> bool; 2] = [&together, &apart];
            for given in ways {
                assert!(!given([folder, inside]));
                // Nor is a folder gone through that has a part of theirs.
                assert_eq!(given([inside, folder]), reach == Reach::Itself);
            }
        }
        found.whole.clear();
        let below = [Step::Mode("u+rwX", Reach::Below, vec![inside])];
        assert!(command(&found, &user, &[], &below).is_err());
    }

    #[test]
    fn only_what_is_all_of_one_user_is_whole() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("mail");
        let inside = root.join("example.com");
        std::fs::create_dir_all(&inside).unwrap();
        let message = inside.join("1.eml");
        std::fs::write(&message, "mail").unwrap();
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for (path, wanted) in [(&root, 0o755), (&inside, 0o755), (&message, 0o644)] {
            mode(path, wanted);
        }
        let me = std::fs::metadata(&root).unwrap().uid();
        let none = BTreeSet::new();
        let all = |owner| {
            is_all_of(
                owner,
                &root,
                Some(&none),
                &mut Patience::until(Deadline::far()),
            )
        };
        // Links are not followed, so it does not matter where they lead.
        symlink("/", inside.join("link")).unwrap();
        assert_eq!(all(me), Some(true));
        assert_eq!(all(me + 1), Some(false));
        for (path, open, closed) in [
            (&inside, 0o775, 0o755),
            (&inside, 0o1757, 0o755),
            (&message, 0o664, 0o644),
        ] {
            mode(path, open);
            assert_eq!(all(me), Some(false), "{open:o}");
            mode(path, closed);
        }
        let second = dir.path().join("second");
        std::fs::hard_link(&message, &second).unwrap();
        assert_eq!(all(me), Some(false));
        std::fs::remove_file(&second).unwrap();
        assert_eq!(all(me), Some(true));
        // Something is mounted in there, or on the folder itself, which only
        // the mail folder is asked for with.
        for (mount, whole) in [(&inside, false), (&root, true)] {
            let mounts = [PathBuf::from("/"), mount.clone()].into();
            let all = is_all_of(
                me,
                &root,
                Some(&mounts),
                &mut Patience::until(Deadline::far()),
            );
            assert_eq!(all, Some(whole));
        }
        assert_eq!(
            is_all_of(me, &root, None, &mut Patience::until(Deadline::far())),
            None
        );
        // Giving up is not the same as finding nothing.
        for entries in [0, 1, 3] {
            let mut patience = Patience {
                entries,
                ..Patience::until(Deadline::far())
            };
            assert_eq!(is_all_of(me, &root, Some(&none), &mut patience), None);
        }
        let mut late = Patience {
            deadline: Deadline::of(Duration::ZERO),
            ..Patience::until(Deadline::far())
        };
        assert_eq!(is_all_of(me, &root, Some(&none), &mut late), None);
        assert_eq!(
            is_all_of(
                me,
                &root.join("no"),
                Some(&none),
                &mut Patience::until(Deadline::far())
            ),
            None
        );
        std::os::unix::net::UnixListener::bind(inside.join("s")).unwrap();
        mode(&inside.join("s"), 0o700);
        assert_eq!(all(me), Some(true));
        let pipe = CString::new(inside.join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: the path ends in NUL.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        assert_eq!(all(me), Some(false));
    }

    /// Whoever can mount something may do so while the folders are looked
    /// through.
    #[test]
    fn what_was_mounted_meanwhile_counts() {
        let set = |mounts: &[&str]| mounts.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
        let after = |now: Option<BTreeSet<PathBuf>>| {
            let mut found = Found {
                mounts: Some(set(&["/", MAIL, "/srv/mail/old"])),
                whole: set(&[MAIL, DOMAIN]),
                ..Found::default()
            };
            found.mounted_since(now);
            (found.mounts, found.whole)
        };
        let same = set(&["/", MAIL, "/srv/mail/old"]);
        let (mounts, whole) = after(Some(set(&["/", MAIL])));
        assert_eq!(mounts, Some(same.clone()));
        assert_eq!(whole, set(&[DOMAIN]));
        let (mounts, whole) = after(Some(set(&["/", MAIL, ALICE])));
        assert!(mounts.unwrap().contains(Path::new(ALICE)));
        assert!(whole.is_empty());
        // No telling any more.
        assert_eq!(after(None), (None, BTreeSet::new()));
    }

    /// A subvolume has a number of its own as well, and is no mount.
    #[test]
    fn another_device_is_only_another_place_when_it_is_mounted() {
        let name =
            "checkup::access::tests::another_device_is_only_another_place_when_it_is_mounted";
        if !super::super::tests::in_a_namespace(name) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("mail");
        let alice = root.join("example.com/a b");
        std::fs::create_dir_all(&alice).unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", "mode=755", "none"])
            .arg(&alice)
            .status();
        assert!(mounted.unwrap().success());
        std::fs::write(alice.join("1.eml"), "mail").unwrap();
        let device = |path: &Path| std::fs::metadata(path).unwrap().dev();
        assert_ne!(device(&root), device(&alice));

        let look = |path: &Path, listed: bool| {
            let mut found = Found::among(&[&root]);
            let mounts = found.mounts.as_mut().unwrap();
            assert!(mounts.contains(&alice));
            if !listed {
                mounts.remove(&alice);
            }
            found.add(path);
            found.open_above(dir.path());
            let whole = found.look_through(path, &mut Patience::until(Deadline::far()));
            (whole, found.settled(path).is_ok())
        };
        for path in [&root, &alice] {
            assert_eq!(look(path, false), (true, true), "{}", path.display());
        }
        assert_eq!(look(&root, true), (false, true));
        assert!(!look(&alice, true).1);
        let unmounted = std::process::Command::new("umount").arg(&alice).status();
        assert!(unmounted.unwrap().success());
    }

    #[test]
    fn mounts_are_read_with_any_name() {
        let text = b"22 1 0:21 / / rw - ext4 /dev/a rw\n\
            30 22 0:22 / /srv/big\\040disk\\134\\012x rw,nosuid shared:1 - ext4 /dev/b rw\n\
            31 22 0:23 / /srv/\xff\\9 rw - tmpfs t rw\nshort\n";
        let expected = [&b"/"[..], b"/srv/big disk\\\nx", b"/srv/\xff\\9"];
        let expected = expected.map(|path| PathBuf::from(OsString::from_vec(path.to_vec())));
        assert_eq!(mounts(text), expected.into());
        assert!(Found::among(&[]).mounts.unwrap().contains(Path::new("/")));
        // One that is cut off is as good as none.
        assert_eq!(all_mounts(text), Some(mounts(text)));
        let rest = text.iter().position(|byte| *byte == b'\n').unwrap();
        assert_eq!(all_mounts(&text[rest..]), None);
        assert_eq!(all_mounts(b""), None);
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
        let way = follow(&root.join("a/keys/key")).unwrap();
        let passed = way.passed;
        let me = std::fs::metadata(&root).unwrap().uid();
        assert_eq!(
            way.links,
            [(root.join("a/keys"), me), (root.join("live/key"), me)]
        );
        assert_eq!(way.real, root.join("archive/one/key"));
        for folder in ["a", "live", "archive", "archive/one"] {
            assert!(passed.contains(&root.join(folder)), "{folder}: {passed:?}");
        }
        assert!(passed.contains(&PathBuf::from("/")));
        symlink("circle", root.join("circle")).unwrap();
        assert!(follow(&root.join("circle")).is_err());
        let mut found = Found::among(&[]);
        found.add(&root.join("nothing"));
        assert!(found.entry(&root.join("nothing")).is_none());
        found.add(&root.join("live/key"));
        assert!(!found.entry(&root.join("live/key")).unwrap().directory);
    }

    /// Certificate and key may be one file, also under two names.
    #[test]
    fn a_second_name_that_is_known_does_not_matter() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let names = ["key.pem", "cert.pem", "other.pem"].map(|name| root.join(name));
        std::fs::write(&names[0], "both").unwrap();
        let settled = || {
            let mut found = Found::among(&[]);
            for name in &names[..2] {
                found.add(name);
            }
            found.know_names(&[&names[0], &names[1]]);
            found.open_above(&root);
            found.settled(&names[0]).map(Path::to_path_buf)
        };
        assert_eq!(settled(), Ok(names[0].clone()));
        std::fs::hard_link(&names[0], &names[1]).unwrap();
        assert_eq!(settled(), Ok(names[0].clone()));
        // One that nobody knows of.
        std::fs::hard_link(&names[0], &names[2]).unwrap();
        assert!(settled().unwrap_err().contains("under another name"));
        std::fs::remove_file(&names[1]).unwrap();
        std::fs::write(&names[1], "certificate").unwrap();
        assert!(settled().is_err());
    }
}
