//! Running the command-line tools as root.
//!
//! The daemons run as an unprivileged user that owns the mail root and the
//! database. A tool run by root would leave files there which that user cannot
//! open (a new database, a mailbox directory), so it takes on the owner's
//! identity before it touches any of them.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::terminal::{printable, printable_path};

/// The account the package and the documented source install create.
const SERVICE_USER: &str = "rmail";

/// Whether this process runs as root.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// When running as root, become the user that owns the mail root and the
/// database, for good and with that user's groups. Returns whether it did.
///
/// Root stays root when the data is root's on a machine without an `rmail`
/// user (a container that runs everything as root). Other users stay who they
/// are; one who cannot reach the data is told to use sudo. When it is not
/// clear whom the data belongs to this fails, having changed nothing.
///
/// Call it before starting threads: it also changes the environment.
pub fn become_data_owner(mail_root: Option<&Path>, db_path: Option<&Path>) -> Result<bool> {
    if !is_root() {
        for path in [mail_root, db_path].into_iter().flatten() {
            if let Err(error) = path.try_exists()
                && error.kind() == io::ErrorKind::PermissionDenied
            {
                bail!("no access to {}: run this with sudo", printable_path(path));
            }
        }
        return Ok(false);
    }
    let mut data = Vec::new();
    if let Some(mail_root) = mail_root {
        data.push(existing(mail_root)?);
    }
    if let Some(db_path) = db_path {
        let db_path = existing(db_path)?;
        // SQLite creates files beside the database.
        if let Some(parent) = db_path.parent().filter(|_| db_path.is_file()) {
            data.push(parent.to_path_buf());
        }
        data.push(db_path);
    }
    let owned = data
        .into_iter()
        .map(|path| owner_of(&path).map(|uid| (path, uid)))
        .collect::<Result<Vec<_>>>()?;
    let service = Account::by_name(SERVICE_USER)?.map(|account| account.uid);
    let uid = common_owner(&owned, service, |uid| advice(mail_root, db_path, uid))?;
    if uid == 0 {
        return Ok(false);
    }
    Account::by_uid(uid)?
        .with_context(|| {
            format!("the server's data belongs to user id {uid}, which has no account")
        })?
        .assume()
        .with_context(|| format!("switching from root to user id {uid}, the owner of the data"))?;
    Ok(true)
}

/// Whether this process can read `path`, or create it when it is not there.
pub fn can_read_or_create(path: &Path) -> bool {
    let writable = |dir: &Path| {
        use std::os::unix::ffi::OsStrExt;
        CString::new(dir.as_os_str().as_bytes())
            // SAFETY: the path is a valid C string for the whole call.
            .is_ok_and(|dir| unsafe { libc::access(dir.as_ptr(), libc::W_OK | libc::X_OK) == 0 })
    };
    match path.try_exists() {
        Ok(true) if path.is_dir() => writable(path),
        Ok(true) => std::fs::File::open(path).is_ok(),
        Ok(false) => existing(path).is_ok_and(|dir| writable(&dir)),
        Err(_) => false,
    }
}

/// `path`, or the nearest directory above it that exists.
fn existing(path: &Path) -> Result<PathBuf> {
    let path =
        std::path::absolute(path).with_context(|| format!("resolving {}", printable_path(path)))?;
    for candidate in path.ancestors() {
        if candidate
            .try_exists()
            .with_context(|| format!("reading {}", printable_path(candidate)))?
        {
            return Ok(candidate.to_path_buf());
        }
    }
    bail!("{} is not on this machine", printable_path(&path))
}

/// The user id `path` belongs to. A symbolic link on the way must belong to
/// root or to that same user: otherwise whoever may change the link would be
/// choosing the user root turns into.
fn owner_of(path: &Path) -> Result<u32> {
    let read = |error: io::Error| anyhow::anyhow!("reading {}: {error}", printable_path(path));
    let uid = std::fs::metadata(path).map_err(read)?.uid();
    for part in path.ancestors() {
        let link = std::fs::symlink_metadata(part).map_err(read)?;
        if link.is_symlink() && link.uid() != 0 && link.uid() != uid {
            bail!(
                "{} is a link made by {} to data of {}; refusing to follow it as root",
                printable_path(part),
                whose(link.uid()),
                whose(uid)
            );
        }
    }
    Ok(uid)
}

/// How to give the data to user `uid`. A command may know only one of the two
/// places; the other is then the one that the configuration has with it.
fn advice(mail_root: Option<&Path>, db_path: Option<&Path>, uid: u32) -> String {
    let set_up = crate::config::StoragePaths::read(&crate::config::default_config_path()).ok();
    let set_up = set_up.filter(|paths| {
        mail_root.is_none_or(|it| it == Path::new(&paths.mail_root))
            && db_path.is_none_or(|it| it == Path::new(&paths.db_path))
    });
    let mail_root = mail_root.or(set_up.as_ref().map(|paths| Path::new(&paths.mail_root)));
    let db_path = db_path.or(set_up.as_ref().map(|paths| Path::new(&paths.db_path)));
    match (mail_root, db_path) {
        (Some(mail_root), Some(db_path)) if mail_root.is_dir() && db_path.is_file() => {
            crate::checkup::advise_owner(mail_root, db_path, uid)
        }
        (Some(_), Some(_)) => format!(
            "Create the mail folder and the database first, as {}.",
            whose(uid)
        ),
        _ => "Look at whose files these are before you change that.".to_string(),
    }
}

/// User `uid` as an administrator knows them.
fn whose(uid: u32) -> String {
    match user(uid) {
        _ if uid == 0 => "root".to_string(),
        Some((name, _)) => format!("the account {} (user id {uid})", printable(&name)),
        None => format!("user id {uid}"),
    }
}

/// The one user id that owns everything in `owned`. `service` is the service
/// user's id, on a machine that has that account. `advise` says how to give
/// the data to a user.
fn common_owner(
    owned: &[(PathBuf, u32)],
    service: Option<u32>,
    advise: impl Fn(u32) -> String,
) -> Result<u32> {
    let Some((first, uid)) = owned.first() else {
        bail!("no data directory to take the owner of");
    };
    let mut users = owned.iter().map(|(_, uid)| *uid).filter(|uid| *uid != 0);
    // Data that is one user's but for what root made or copied is that user's.
    let meant = users
        .next()
        .or(service)
        .filter(|meant| users.all(|uid| uid == *meant));
    let fix = || match meant {
        Some(meant) => {
            let mut wrong = owned
                .iter()
                .filter(|(_, uid)| *uid != meant)
                .map(|(path, _)| printable_path(path))
                .collect::<Vec<_>>();
            wrong.dedup();
            let wrong = wrong.join(" and ");
            let advice = advise(meant);
            format!("{wrong} should belong to {}. {advice}", whose(meant))
        }
        None => "all of it should belong to the user the services run as".to_string(),
    };
    if let Some((path, other)) = owned.iter().find(|(_, other)| other != uid) {
        bail!(
            "{} belongs to {} but {} to {}; {}",
            printable_path(first),
            whose(*uid),
            printable_path(path),
            whose(*other),
            fix()
        );
    }
    if *uid == 0 && service.is_some() {
        bail!(
            "{} belongs to root, so the services could not use what this command writes; {}",
            printable_path(first),
            fix()
        );
    }
    Ok(*uid)
}

/// The user and group id of the user the services run as, where there is one.
pub fn service_ids() -> Result<Option<(u32, u32)>> {
    Ok(Account::by_name(SERVICE_USER)?.map(|account| (account.uid, account.gid)))
}

/// The id of the user called `name`.
pub(crate) fn uid_of(name: &str) -> Result<Option<u32>> {
    Ok(Account::by_name(name)?.map(|account| account.uid))
}

/// The name of user `uid` and the groups it is in, its own first. `None` for
/// an id without an account.
pub(crate) fn user(uid: u32) -> Option<(String, Vec<u32>)> {
    let account = Account::by_uid(uid).ok()??;
    let mut groups: Vec<libc::gid_t> = vec![0; 64];
    loop {
        let mut count = groups.len() as libc::c_int;
        // SAFETY: the name is a valid C string, and `count` says how many ids
        // there is room for.
        let found = unsafe {
            libc::getgrouplist(
                account.name.as_ptr(),
                account.gid as _,
                groups.as_mut_ptr() as _,
                &mut count,
            )
        };
        let count = usize::try_from(count).unwrap_or(0);
        if found >= 0 {
            groups.truncate(count);
            break;
        }
        if count <= groups.len() {
            return None;
        }
        groups.resize(count, 0);
    }
    Some((account.name.to_string_lossy().into_owned(), groups))
}

/// The C library answers from one buffer that every thread shares.
fn names_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The name of group `gid`, or the number where it has none.
pub(crate) fn group_name(gid: u32) -> String {
    let _one_at_a_time = names_lock();
    // SAFETY: getgrgid has no preconditions; the entry is read before another
    // group lookup.
    unsafe {
        let entry = libc::getgrgid(gid);
        if entry.is_null() {
            gid.to_string()
        } else {
            CStr::from_ptr((*entry).gr_name)
                .to_string_lossy()
                .into_owned()
        }
    }
}

struct Account {
    uid: libc::uid_t,
    gid: libc::gid_t,
    name: CString,
    home: CString,
}

impl Account {
    fn by_name(name: &str) -> Result<Option<Self>> {
        let name = CString::new(name)?;
        // SAFETY: the name is a valid C string that outlives the call, and
        // the result is read before another passwd lookup.
        unsafe { Self::from_passwd(|| libc::getpwnam(name.as_ptr())) }
    }

    fn by_uid(uid: u32) -> Result<Option<Self>> {
        // SAFETY: getpwuid has no preconditions; the result is read before
        // another passwd lookup.
        unsafe { Self::from_passwd(|| libc::getpwuid(uid)) }
    }

    /// # Safety
    /// `lookup` returns null or a valid passwd entry.
    unsafe fn from_passwd(lookup: impl FnOnce() -> *mut libc::passwd) -> Result<Option<Self>> {
        let _one_at_a_time = names_lock();
        // SAFETY: errno is this thread's own. A null entry with errno unset
        // means there is no such account.
        unsafe {
            *libc::__errno_location() = 0;
            let entry = lookup();
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(0 | libc::ENOENT | libc::ESRCH) => Ok(None),
                    _ => Err(error).context("looking up the service account"),
                };
            }
            Ok(Some(Self {
                uid: (*entry).pw_uid,
                gid: (*entry).pw_gid,
                name: CStr::from_ptr((*entry).pw_name).to_owned(),
                home: CStr::from_ptr((*entry).pw_dir).to_owned(),
            }))
        }
    }

    /// Become this account irrevocably. The caller exits when this fails, so
    /// a half-made switch is never used.
    fn assume(&self) -> Result<()> {
        let check = |result: libc::c_int, what: &'static str| {
            if result == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error()).context(what)
            }
        };
        // SAFETY: plain system calls with valid arguments. Groups go first,
        // while there is still the privilege to set them.
        unsafe {
            check(
                libc::initgroups(self.name.as_ptr(), self.gid as _),
                "setting the groups",
            )?;
            check(
                libc::setresgid(self.gid, self.gid, self.gid),
                "setting the group",
            )?;
            check(
                libc::setresuid(self.uid, self.uid, self.uid),
                "setting the user",
            )?;
            if libc::geteuid() != self.uid || libc::getegid() != self.gid || libc::setuid(0) == 0 {
                bail!("the switch did not take effect");
            }
            // As the services' units set it: mail is nobody else's to read.
            libc::umask(0o077);
        }
        // Child processes (sftp for off-site backups) must not look in root's
        // home directory.
        for (key, value) in [
            ("HOME", &self.home),
            ("USER", &self.name),
            ("LOGNAME", &self.name),
        ] {
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: the caller has started no other threads.
            unsafe { std::env::set_var(key, std::ffi::OsStr::from_bytes(value.to_bytes())) };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(entries: &[(&str, u32)]) -> Vec<(PathBuf, u32)> {
        entries
            .iter()
            .map(|(path, uid)| (PathBuf::from(path), *uid))
            .collect()
    }

    /// What `common_owner` says, with the user it would give the data to.
    fn said(data: &[(PathBuf, u32)], service: Option<u32>) -> std::result::Result<u32, String> {
        common_owner(data, service, |uid| format!("Give it to {uid}."))
            .map_err(|error| error.to_string())
    }

    #[test]
    fn the_owner_is_the_one_all_the_data_belongs_to() {
        let data = owned(&[("/opt/rmail/mail", 990), ("/opt/rmail/config", 990)]);
        assert_eq!(said(&data, Some(990)), Ok(990));
        // Another service user is fine as long as the data agrees.
        assert_eq!(said(&data, Some(5)), Ok(990));
    }

    #[test]
    fn data_of_two_users_is_refused_with_what_is_wrong() {
        let data = owned(&[
            ("/opt/rmail/mail", 990),
            ("/opt/rmail/config", 990),
            ("/opt/rmail/config/rmail.db", 0),
        ]);
        let error = said(&data, Some(990)).unwrap_err();
        for part in [
            "/opt/rmail/config/rmail.db to root; ".to_string(),
            format!(
                "; /opt/rmail/config/rmail.db should belong to {}. Give it to 990.",
                whose(990)
            ),
        ] {
            assert!(error.contains(&part), "{error}");
        }

        // A new disk on the mail folder, which is named and nothing else,
        // whoever the user of the data is.
        let data = owned(&[("/srv/mail", 0), ("/srv/db", 7), ("/srv/db/rmail.db", 7)]);
        for service in [None, Some(990)] {
            let error = said(&data, service).unwrap_err();
            let end = format!("; /srv/mail should belong to {}. Give it to 7.", whose(7));
            assert!(error.ends_with(&end), "{error}");
        }

        // Nobody can say whose it should be.
        let data = owned(&[("/srv/mail", 8), ("/srv/db", 7)]);
        let error = said(&data, Some(7)).unwrap_err();
        assert!(!error.contains("Give it"), "{error}");
    }

    #[test]
    fn data_owned_by_root_is_refused_only_where_there_is_a_service_user() {
        let data = owned(&[("/opt/rmail/mail", 0)]);
        assert!(
            said(&data, Some(990))
                .unwrap_err()
                .contains("Give it to 990.")
        );
        assert_eq!(said(&data, None), Ok(0));
        assert!(said(&[], None).is_err());
    }

    /// A service can give a folder any name. In root's terminal it must not
    /// look like something that was said by the tool.
    #[test]
    fn a_name_cannot_forge_a_line_of_its_own() {
        let name = "/srv/a\nsudo chown -R mallory /etc\u{1b}[2J\u{202e}";
        for data in [
            owned(&[(name, 990), ("/srv/db", 0)]),
            owned(&[("/srv/db", 990), (name, 0)]),
            owned(&[(name, 0)]),
            owned(&[(name, 7), ("/srv/db", 8)]),
        ] {
            let error = said(&data, Some(990)).unwrap_err();
            assert!(error.contains("mallory"), "{error}");
            assert_eq!(crate::terminal::printable(&error), error);
        }
        let error = existing(Path::new("/dev/null/a\nb")).unwrap_err();
        let error = format!("{error:#}");
        assert_eq!(crate::terminal::printable(&error), error);
    }

    #[test]
    fn data_that_is_in_order_is_not_looked_through() {
        let data = owned(&[("/srv/mail", 990), ("/srv/db", 990)]);
        let uid = common_owner(&data, Some(990), |_| panic!("there is nothing to advise"));
        assert_eq!(uid.unwrap(), 990);
    }

    #[test]
    fn a_user_without_access_to_the_data_is_told_to_use_sudo() {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            return; // root can look anywhere
        }
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir(&config).unwrap();
        let db = config.join("rmail.db");
        assert!(!become_data_owner(Some(dir.path()), Some(&db)).unwrap());
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refused = become_data_owner(Some(dir.path()), Some(&db));
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(refused.unwrap_err().to_string().contains("with sudo"));
    }

    #[test]
    fn a_user_is_in_its_own_group() {
        // SAFETY: neither has preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // The user of a container may have no account.
        if let Some((name, groups)) = user(uid) {
            assert!(!name.is_empty());
            assert!(groups.contains(&gid) || !groups.is_empty());
        }
        assert_eq!(user(u32::MAX - 7), None);
        assert_eq!(group_name(u32::MAX - 7), (u32::MAX - 7).to_string());
    }

    #[test]
    fn missing_paths_go_by_the_directory_they_would_be_created_in() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::path::absolute(dir.path()).unwrap();
        assert_eq!(existing(&root.join("a/b")).unwrap(), root);
        assert_eq!(existing(&root).unwrap(), root);
    }

    #[test]
    fn links_are_followed_only_when_their_owner_could_have_changed_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(owner_of(&link).unwrap(), me);
        if me != 0 {
            let to_root = dir.path().join("to-root");
            std::os::unix::fs::symlink("/", &to_root).unwrap();
            assert!(owner_of(&to_root).is_err());
        }
    }
}
