//! Backup and restore: the whole server's data, or one account, as a
//! zstd-compressed tar archive (`.tar.zst`).
//!
//! - A full backup holds the configuration file, the main database
//!   (mailboxes, settings, DKIM keys, ACME state), the TLS certificate and
//!   key files when they are configured, and the mail root: every
//!   account's mail and its own databases, and the outbound queue.
//! - SQLite databases are copied with `VACUUM INTO`, a consistent snapshot
//!   taken while the services keep running; their `-wal`/`-shm`/`-journal`
//!   side files are not needed and left out, as are maildir `tmp/`
//!   directories (messages still being written).
//! - A backup is read back in full before it gets its name, so that whatever
//!   is called one can be restored, and older ones go only after that.
//! - A restore refuses to write over existing data unless forced, and then
//!   moves what is there aside (`<database>.before-restore-<time>`, and
//!   `.before-restore-<time>` in the mail root) instead of deleting it. One
//!   that fails leaves the data as it was, and one that is killed leaves
//!   nothing worth keeping under these names or `….restoring-…`. Archive paths
//!   are checked, so an archive cannot write outside its targets.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::backup_rotation;
use crate::leftovers;
use crate::replace_dir::{self, ASIDE, Replacement, UNFINISHED, step, unused};
use crate::restored::{self, Renewed};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const MANIFEST: &str = "rmail-backup.json";
/// The main database, in a full backup.
const DATABASE: &str = "db/accounts.sqlite";
const FORMAT: u32 = 1;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// What a backup was made from, and what a restore writes to.
#[derive(Debug, Clone)]
pub struct Sources {
    /// The configuration file, when there is one.
    pub config: Option<PathBuf>,
    pub db: PathBuf,
    pub mail_root: PathBuf,
    /// TLS certificate and key files, by position (an empty path is a
    /// file not configured).
    pub tls: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    /// `full` or `account`.
    pub kind: String,
    /// Unix seconds.
    pub created: i64,
    /// The rMail version that made it.
    pub version: String,
    #[serde(default)]
    pub account: Option<String>,
    /// The configuration file's name, for a full backup that has one.
    #[serde(default)]
    pub config_name: Option<String>,
    /// Where the TLS files were, in the order stored (`tls/0`, `tls/1`...).
    #[serde(default)]
    pub tls: Vec<String>,
}

/// How much a backup or restore wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub files: usize,
    pub bytes: u64,
    /// Files a restore could not put where they belong, and where they are
    /// instead.
    pub set_aside: Vec<(PathBuf, PathBuf)>,
    /// Where a restore moved the data that was in place.
    pub moved_aside: Vec<PathBuf>,
}

/// What a backup or a restore is busy with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Copying,
    /// Reading back what was written.
    Checking,
    Uploading,
    Restoring,
}

/// Told the phase and how many bytes of it are done; an error stops the work.
pub type Watch<'a> = &'a mut dyn FnMut(Phase, u64) -> Result<()>;

/// A backup that could not be read back after it was written.
#[derive(Debug)]
pub struct Damaged;

impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the backup could not be read back, and was deleted")
    }
}

/// An account on legal hold is not replaced.
#[derive(Debug)]
pub struct OnHold(pub String);

impl std::fmt::Display for OnHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is on legal hold, so its mail is not exchanged",
            self.0
        )
    }
}

impl std::error::Error for OnHold {}

/// For work nobody looks at.
fn unwatched(_: Phase, _: u64) -> Result<()> {
    Ok(())
}

/// A backup being written.
struct Making<'a> {
    /// For copies of databases.
    scratch: &'a Path,
    summary: Summary,
    watch: Watch<'a>,
}

type Archive = tar::Builder<zstd::stream::write::Encoder<'static, File>>;
type Reader = Box<dyn Read>;

/// zstd level 3: about gzip's ratio or better, several times faster.
const ZSTD_LEVEL: i32 = 3;

/// Whether `path` is a SQLite database (by its header). Not for one that this
/// process has open: it would lose its locks.
fn is_sqlite(path: &Path) -> bool {
    let mut magic = [0u8; 16];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok()
        && &magic == SQLITE_MAGIC
}

fn skipped_name(name: &str) -> bool {
    name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal")
}

/// What a restore adds to the name of what it replaces while the exchange is
/// not complete, in the place of [`ASIDE`]: neither name says that anything can
/// be deleted, should the restore be killed then.
const SWAPPING_OLD: &str = ".swapping-old-";
const SWAPPING_NEW: &str = ".swapping-new-";

/// Entries of the mail root that are no part of the server's data: what
/// earlier restores moved aside or left when they were killed, and the directory a file system keeps at its
/// top, which only root can read.
fn not_data(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        name == "lost+found"
            || [ASIDE, UNFINISHED, SWAPPING_OLD, SWAPPING_NEW]
                .iter()
                .any(|prefix| name.starts_with(prefix))
    })
}

/// A consistent copy of a SQLite database, in `scratch`.
fn snapshot(path: &Path, scratch: &Path) -> Result<PathBuf> {
    let copy = scratch.join(format!("{:016x}.sqlite", rand::random::<u64>()));
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    conn.execute(
        "VACUUM INTO ?1",
        [copy.to_str().context("scratch path is not UTF-8")?],
    )
    .with_context(|| format!("copying {}", path.display()))?;
    Ok(copy)
}

/// Add `path` (a file) under `name`, snapshotting databases.
fn add_file(
    archive: &mut Archive,
    path: &Path,
    name: &Path,
    making: &mut Making<'_>,
) -> Result<()> {
    let source = if is_sqlite(path) {
        snapshot(path, making.scratch)?
    } else {
        path.to_path_buf()
    };
    let file = File::open(&source).with_context(|| format!("reading {}", path.display()))?;
    let metadata = file.metadata()?;
    let mut header = tar::Header::new_gnu();
    header.set_metadata(&fs::metadata(path).unwrap_or(metadata.clone()));
    header.set_size(metadata.len());
    // A file still being written to (a log) may have grown since, or been cut
    // short: more or less than the size in its header would garble the rest of
    // the archive.
    archive
        .append_data(
            &mut header,
            name,
            file.chain(std::io::repeat(0)).take(metadata.len()),
        )
        .with_context(|| format!("archiving {}", path.display()))?;
    if source != path {
        let _ = fs::remove_file(&source);
    }
    making.summary.files += 1;
    making.summary.bytes += metadata.len();
    (making.watch)(Phase::Copying, making.summary.bytes)
}

/// Add the tree under `dir` as `prefix/...`.
fn add_tree(
    archive: &mut Archive,
    dir: &Path,
    prefix: &Path,
    making: &mut Making<'_>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        let kind = entry.file_type()?;
        // Messages still being written, and links (never followed).
        if kind.is_symlink() || (kind.is_dir() && text == "tmp") || skipped_name(text) {
            continue;
        }
        if prefix == Path::new("mail") && not_data(&name) {
            continue;
        }
        let path = entry.path();
        let target = prefix.join(text);
        // Nor an account that is being restored, or that a restore moved
        // aside: with them, every backup would be larger by a whole account
        // for each restore there ever was. `mail/<domain>/<user>/…`, only
        // there, because users choose names further down.
        let beside = prefix.components().count() == 3
            && (replace_dir::is_unfinished(text) || replace_dir::is_aside(text))
            && kind.is_dir();
        if path == making.scratch || beside {
            continue;
        }
        if kind.is_dir() {
            add_tree(archive, &path, &target, making)?;
        } else if kind.is_file() {
            // A message moved or expunged while the backup ran is skipped.
            match add_file(archive, &path, &target, making) {
                Ok(()) => {}
                Err(_) if !path.exists() => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn add_manifest(archive: &mut Archive, manifest: &Manifest) -> Result<()> {
    let data = serde_json::to_vec_pretty(manifest)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(manifest.created.max(0) as u64);
    archive.append_data(&mut header, MANIFEST, data.as_slice())?;
    Ok(())
}

/// Write an archive to `out` through a `.partial` file and a scratch
/// directory beside it, which are removed whatever happens. It gets its name
/// once it was read back.
fn write_archive(
    out: &Path,
    watch: Watch<'_>,
    fill: impl FnOnce(&mut Archive, &mut Making<'_>) -> Result<()>,
) -> Result<Summary> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    leftovers::sweep_backups(parent);
    let partial = out.with_extension("partial");
    let scratch = parent.join(format!(
        "{}{:016x}",
        leftovers::SCRATCH,
        rand::random::<u64>()
    ));
    // Snapshots hold password hashes and keys: owner only, whatever the umask.
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&scratch)
        .with_context(|| format!("writing in {}", parent.display()))?;
    let _scratch = leftovers::claim(&scratch);
    let result = (|| {
        let file =
            File::create(&partial).with_context(|| format!("creating {}", partial.display()))?;
        let _partial = leftovers::claim(&partial);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o600))?;
        }
        let mut encoder = zstd::stream::write::Encoder::new(file, ZSTD_LEVEL)?;
        // A checksum per frame, so a corrupted backup fails to restore
        // rather than restoring wrong bytes.
        encoder.include_checksum(true)?;
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        encoder.multithread(threads as u32)?;
        let mut archive = tar::Builder::new(encoder);
        archive.follow_symlinks(false);
        let mut making = Making {
            scratch: &scratch,
            summary: Summary::default(),
            watch,
        };
        fill(&mut archive, &mut making)?;
        let file = archive.into_inner()?.finish()?;
        file.sync_all()?;
        forget_cached(&file);
        read_back(&partial, &mut making).map_err(|error| error.context(Damaged))?;
        fs::rename(&partial, out)?;
        Ok(making.summary)
    })();
    let _ = fs::remove_dir_all(&scratch);
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}

/// Have the file read from the disk the next time, not from memory: what is
/// to be found out is whether the disk has it.
fn forget_cached(file: &File) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: a descriptor we own; this is advice and touches no memory.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

/// Read the archive at `path` from beginning to end, and see that all that
/// was put in is there and that the server's database is whole.
fn read_back(path: &Path, making: &mut Making<'_>) -> Result<()> {
    let manifest = read_manifest(path)?;
    let mut archive = open_archive(path)?;
    let mut read = Summary::default();
    let mut has_db = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = safe(&entry.path()?)?;
        if name == Path::new(MANIFEST) {
            continue;
        }
        if name == Path::new(DATABASE) {
            let copy = making.scratch.join("accounts.sqlite");
            unpack(&mut entry, &copy, &mut read)?;
            let conn = rusqlite::Connection::open(&copy)?;
            let found: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
            if found != "ok" {
                bail!("the database in it is damaged: {found}");
            }
            has_db = true;
        } else {
            read.bytes += std::io::copy(&mut entry, &mut std::io::sink())?;
            read.files += 1;
        }
        (making.watch)(Phase::Checking, read.bytes)?;
    }
    read_to_end(archive)?;
    if manifest.kind == "full" && !has_db {
        bail!("there is no database in it");
    }
    if (read.files, read.bytes) != (making.summary.files, making.summary.bytes) {
        bail!(
            "{} files were put in and {} are there",
            making.summary.files,
            read.files
        );
    }
    Ok(())
}

/// Read what is left behind the last entry: the checksum of it all is there.
fn read_to_end(archive: tar::Archive<Reader>) -> Result<()> {
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())
        .context("the backup is damaged")?;
    Ok(())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Back up the whole server to `out`.
pub fn create_full(sources: &Sources, out: &Path) -> Result<Summary> {
    create_full_watched(sources, out, &mut unwatched)
}

pub fn create_full_watched(sources: &Sources, out: &Path, watch: Watch<'_>) -> Result<Summary> {
    let manifest = Manifest {
        format: FORMAT,
        kind: "full".into(),
        created: now(),
        version: env!("CARGO_PKG_VERSION").into(),
        account: None,
        config_name: sources
            .config
            .as_ref()
            .and_then(|c| c.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string),
        tls: sources
            .tls
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
    };
    write_archive(out, watch, |archive, making| {
        add_manifest(archive, &manifest)?;
        if let (Some(config), Some(name)) = (&sources.config, &manifest.config_name) {
            add_file(archive, config, &Path::new("config").join(name), making)?;
        }
        add_file(archive, &sources.db, Path::new(DATABASE), making)?;
        // The index is the file's position in the configuration, so a
        // missing or unreadable file leaves a gap rather than shifting others.
        for (index, path) in sources.tls.iter().enumerate() {
            if path.is_file() && File::open(path).is_ok() {
                add_file(
                    archive,
                    path,
                    &Path::new("tls").join(index.to_string()),
                    making,
                )?;
            }
        }
        add_tree(archive, &sources.mail_root, Path::new("mail"), making)
    })
}

fn account_dir(mail_root: &Path, address: &str) -> Result<PathBuf> {
    let address = crate::domain::canonicalize_mailbox_address(address)?;
    let (local, domain) = address.split_once('@').context("invalid address")?;
    Ok(crate::maildir::account_maildir(mail_root, domain, local))
}

/// Back up one account's mail and data (its folders, calendars, contacts,
/// notes, settings) to `out`.
pub fn create_account(mail_root: &Path, address: &str, out: &Path) -> Result<Summary> {
    let dir = account_dir(mail_root, address)?;
    if !dir.is_dir() {
        bail!("{address} has no mail here");
    }
    let manifest = Manifest {
        format: FORMAT,
        kind: "account".into(),
        created: now(),
        version: env!("CARGO_PKG_VERSION").into(),
        account: Some(address.to_string()),
        config_name: None,
        tls: Vec::new(),
    };
    write_archive(out, &mut unwatched, |archive, making| {
        add_manifest(archive, &manifest)?;
        add_tree(archive, &dir, Path::new("account"), making)
    })
}

/// A backup for reading.
fn open_archive(path: &Path) -> Result<tar::Archive<Reader>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let decoder = zstd::stream::read::Decoder::new(file).context("not an rMail backup")?;
    Ok(tar::Archive::new(Box::new(decoder) as Reader))
}

/// The manifest of a backup.
pub fn read_manifest(path: &Path) -> Result<Manifest> {
    let mut archive = open_archive(path)?;
    let mut entries = archive.entries()?;
    let mut first = entries.next().context("the archive is empty")??;
    if first.path()?.as_ref() != Path::new(MANIFEST) {
        bail!("not an rMail backup");
    }
    let mut data = Vec::new();
    first.read_to_end(&mut data)?;
    let manifest: Manifest = serde_json::from_slice(&data).context("unreadable manifest")?;
    if manifest.format > FORMAT {
        bail!(
            "this backup is from a newer rMail ({}); upgrade first",
            manifest.version
        );
    }
    Ok(manifest)
}

/// A relative archive path made only of normal components.
fn safe(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => bail!("unsafe path in the archive: {}", path.display()),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("empty path in the archive");
    }
    Ok(out)
}

/// Whether there is data at `path` that a restore must not write over.
fn has_data(path: &Path) -> Result<bool> {
    let reading = || format!("reading {}", path.display());
    if !path.is_dir() {
        return path.try_exists().with_context(reading);
    }
    for entry in fs::read_dir(path).with_context(reading)? {
        if !not_data(&entry.with_context(reading)?.file_name()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn refuse_data(path: &Path) -> Result<()> {
    match has_data(path)? {
        true => Err(has_data_already(path)),
        false => Ok(()),
    }
}

fn has_data_already(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{} already has data; restore with --force to move it aside first",
        path.display()
    )
}

/// What a restore has done so far, to take it all back when it fails.
#[derive(Default)]
struct Undo(Vec<Change>);

enum Change {
    Moved {
        from: PathBuf,
        to: PathBuf,
    },
    /// Made by the restore, with everything in it.
    Made(PathBuf),
    /// Made by the restore, but others may have put something there since.
    Directory(PathBuf),
}

/// Writes to a file in pieces, any of which the tests can make fail, as on a
/// full disk.
struct Writing<'a>(&'a mut File);

impl Write for Writing<'_> {
    fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
        step()?;
        self.0.write(piece)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Undo {
    fn rename(&mut self, from: &Path, to: &Path) -> Result<()> {
        step()
            .and_then(|()| fs::rename(from, to))
            .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
        self.0.push(Change::Moved {
            from: from.into(),
            to: to.into(),
        });
        Ok(())
    }

    /// Create `path` and what is missing above it.
    fn create_dir_all(&mut self, path: &Path) -> Result<()> {
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .collect();
        for dir in missing.into_iter().rev() {
            step()
                .and_then(|()| fs::create_dir(dir))
                .with_context(|| format!("creating {}", dir.display()))?;
            self.0.push(Change::Directory(dir.into()));
        }
        Ok(())
    }

    /// Create a directory of the restore's own, for `made` to say what becomes
    /// of it.
    fn create_private(&mut self, path: &Path, made: fn(PathBuf) -> Change) -> Result<()> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        step()
            .and_then(|()| builder.create(path))
            .with_context(|| format!("creating {}", path.display()))?;
        self.0.push(made(path.into()));
        Ok(())
    }

    /// Take everything back, latest first. The returned error says what
    /// failed and what state the data is in.
    fn back(self, error: anyhow::Error) -> anyhow::Error {
        let mut stuck = Vec::new();
        for change in self.0.into_iter().rev() {
            crate::folder_sync::hooks::at("restore:undo");
            match change {
                Change::Moved { from, to } => {
                    if let Err(error) = fs::rename(&to, &from) {
                        stuck.push(format!(
                            "{} is still in {} ({error})",
                            from.display(),
                            to.display()
                        ));
                    }
                }
                Change::Made(path) if path.is_dir() => drop(fs::remove_dir_all(path)),
                Change::Made(path) => drop(fs::remove_file(path)),
                Change::Directory(path) => drop(fs::remove_dir(path)),
            }
        }
        if stuck.is_empty() {
            error.context("nothing was restored, and the data in place is as it was")
        } else {
            error.context(format!(
                "the restore failed and could not be undone; move these back: {}",
                stuck.join(", ")
            ))
        }
    }
}

fn unpack(entry: &mut tar::Entry<'_, Reader>, target: &Path, summary: &mut Summary) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let kind = entry.header().entry_type();
    if kind.is_dir() {
        fs::create_dir_all(target)?;
        return Ok(());
    }
    if !kind.is_file() {
        // Links and devices are never restored.
        return Ok(());
    }
    let writing = || format!("writing {}", target.display());
    let mut file = step()
        .and_then(|()| {
            // Never into a file that is there: a service that is still running
            // could have created and opened it.
            let mut options = File::options();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(target)
        })
        .with_context(writing)?;
    let bytes = std::io::copy(entry, &mut Writing(&mut file)).with_context(writing)?;
    file.flush().with_context(writing)?;
    // The time a message arrived.
    let modified = entry.header().mtime().ok().and_then(|seconds| {
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
    });
    if let Some(modified) = modified {
        let _ = file.set_modified(modified);
    }
    #[cfg(unix)]
    if let Ok(mode) = entry.header().mode() {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(target, fs::Permissions::from_mode(mode & 0o700))?;
    }
    summary.files += 1;
    summary.bytes += bytes;
    Ok(())
}

/// Restore a full backup into `targets` (the services should be stopped).
/// Existing data is moved aside with `force`; without it, the restore
/// refuses to start. The configuration and TLS files are restored only
/// where none exist yet; an existing configuration gets the backup's
/// beside it as `<config>.from-backup`. The services' user, who runs a
/// restore, often cannot write where those two belong (`/etc`): they then go
/// next to the database, as [`Summary::set_aside`] says.
///
/// Everything is unpacked beside its place first. What is there moves only
/// once that has worked, by renames, and moves back should one of them fail:
/// the server never ends up without its data, or with half of the backup's.
/// Until the last of them, what was there has a name of [`SWAPPING_OLD`].
pub fn restore_full(archive_path: &Path, targets: &Sources, force: bool) -> Result<Summary> {
    let manifest = read_manifest(archive_path)?;
    if manifest.kind != "full" {
        bail!(
            "this is a backup of {}; restore it as an account",
            manifest.account.unwrap_or_default()
        );
    }
    if !force {
        refuse_data(&targets.db)?;
        refuse_data(&targets.mail_root)?;
    }
    let mut undo = Undo::default();
    replace_server(&mut undo, archive_path, &manifest, targets).map_err(|error| undo.back(error))
}

/// `path` relative to `root`, when it is inside it.
fn inside(path: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(relative) = path.strip_prefix(root) {
        return Some(relative.to_path_buf());
    }
    // One may be written through a symbolic link.
    let parent = fs::canonicalize(path.parent()?).ok()?;
    let relative = parent.strip_prefix(fs::canonicalize(root).ok()?).ok()?;
    Some(relative.join(path.file_name()?))
}

fn replace_server(
    undo: &mut Undo,
    archive_path: &Path,
    manifest: &Manifest,
    targets: &Sources,
) -> Result<Summary> {
    let mail_root = &targets.mail_root;
    undo.create_dir_all(mail_root)?;
    // Inside the mail root, so that it is on the same file system and no
    // more than the mail root has to be writable. That can be a mount point,
    // or be in a directory of root's.
    let unique = format!("{UNFINISHED}{:016x}", rand::random::<u64>());
    let stage = mail_root.join(&unique);
    undo.create_private(&stage, Change::Made)?;
    let _claim = leftovers::claim(&stage);
    // What belongs in the mail root arrives with the rest of it.
    let staged = |path: &Path| inside(path, mail_root).map(|relative| stage.join(relative));
    let separate_db = match staged(&targets.db) {
        Some(_) => None,
        None => {
            if let Some(parent) = targets.db.parent() {
                undo.create_dir_all(parent)?;
            }
            let path = unused(&targets.db, &unique);
            undo.0.push(Change::Made(path.clone()));
            Some(path)
        }
    };
    // What belongs elsewhere waits beside its place, where a restore that is
    // killed must not leave half a certificate.
    let mut outside: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut unpack_beside = |undo: &mut Undo, entry: &mut _, target: &Path, summary: &mut _| {
        if outside.iter().any(|(_, other)| other == target) {
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            undo.create_dir_all(parent)?;
        }
        let waiting = unused(target, &unique);
        undo.0.push(Change::Made(waiting.clone()));
        unpack(entry, &waiting, summary)?;
        outside.push((waiting, target.to_path_buf()));
        anyhow::Ok(())
    };
    // Files of the archive's own parts that belong in the mail root, which can
    // be in its copy of the mail root as well.
    let mut placed: Vec<PathBuf> = Vec::new();
    let mut has_db = false;
    let mut summary = Summary::default();
    let mut archive = open_archive(archive_path)?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = safe(&entry.path()?)?;
        let mut parts = path.components();
        let top = parts
            .next()
            .and_then(|c| c.as_os_str().to_str())
            .unwrap_or_default()
            .to_string();
        let rest = parts.as_path().to_path_buf();
        let belongs = match top.as_str() {
            MANIFEST => continue,
            "db" if rest == Path::new("accounts.sqlite") => {
                has_db = true;
                let target = separate_db.clone().or_else(|| staged(&targets.db));
                let target = target.context("no database path")?;
                unpack(&mut entry, &target, &mut summary)?;
                placed.push(target);
                continue;
            }
            "mail" => {
                let first = rest.components().next().map(|part| part.as_os_str());
                let target = stage.join(&rest);
                if first.is_some_and(|name| !not_data(name)) && !placed.contains(&target) {
                    unpack(&mut entry, &target, &mut summary)?;
                }
                continue;
            }
            "config" => match &targets.config {
                Some(config) => config.clone(),
                None => continue,
            },
            "tls" => {
                let index: usize = rest
                    .to_str()
                    .and_then(|r| r.parse().ok())
                    .unwrap_or(usize::MAX);
                let Some(original) = targets
                    .tls
                    .get(index)
                    .filter(|p| !p.as_os_str().is_empty())
                    .cloned()
                    .or_else(|| {
                        manifest
                            .tls
                            .get(index)
                            .filter(|p| !p.is_empty())
                            .map(PathBuf::from)
                    })
                else {
                    continue;
                };
                original
            }
            _ => continue,
        };
        if let Some(target) = staged(&belongs) {
            if !placed.contains(&target) {
                unpack(&mut entry, &target, &mut summary)?;
                placed.push(target);
            }
            continue;
        }
        // Outside the mail root nothing is replaced. Certificates in place
        // are kept, and a configuration too: it names the paths being
        // restored to. The backup's goes beside it.
        let target = match belongs.exists() {
            true if top == "tls" => continue,
            true => {
                let mut beside = belongs.into_os_string();
                beside.push(".from-backup");
                PathBuf::from(beside)
            }
            false => belongs,
        };
        match unpack_beside(undo, &mut entry, &target, &mut summary) {
            Err(error) if not_writable(&error) => {
                let mut name = std::ffi::OsString::new();
                if top == "tls" {
                    // The certificate and the key can have the same name.
                    name.push(format!("tls-{}-", rest.display()));
                }
                name.push(target.file_name().unwrap_or_default());
                if target.extension().is_none_or(|e| e != "from-backup") {
                    name.push(".from-backup");
                }
                let instead = targets.db.with_file_name(name);
                match staged(&instead) {
                    Some(place) => {
                        unpack(&mut entry, &place, &mut summary)?;
                        placed.push(place);
                    }
                    None => unpack_beside(undo, &mut entry, &instead, &mut summary)?,
                }
                summary.set_aside.push((target, instead));
            }
            unpacked => unpacked?,
        }
    }
    read_to_end(archive)?;
    if !has_db {
        bail!("the backup holds no database");
    }
    for user in restored::user_dirs(&stage) {
        let account = user.context("reading what was unpacked")?.join("Maildir");
        if !account.is_dir() {
            continue;
        }
        let present = mail_root.join(account.strip_prefix(&stage)?);
        let present = present.is_dir().then_some(present);
        Renewed::new(&account, present.as_deref())?;
        // Set since the backup was made, it is not taken off by a restore.
        if let Some(present) = present
            && restored::is_held(&present)?
        {
            restored::hold(&account)?;
        }
    }

    // A disk can turn out to be full or broken only when the data gets there.
    replace_dir::sync_tree(&stage)?;
    for path in outside.iter().map(|(path, _)| path).chain(&separate_db) {
        step()
            .and_then(|()| File::open(path)?.sync_all())
            .with_context(|| format!("writing {} to disk", path.display()))?;
    }

    // All of it is here: exchange it with what is in place. From now on
    // neither side is left under a name that says it can be deleted.
    let stamp = now();
    let old_name = format!("{SWAPPING_OLD}{stamp}");
    let new_name = format!("{SWAPPING_NEW}{stamp}");
    let entries = |dir: &Path| -> Result<Vec<PathBuf>> {
        let list = || -> std::io::Result<Vec<PathBuf>> {
            fs::read_dir(dir)?.map(|entry| Ok(entry?.path())).collect()
        };
        list().with_context(|| format!("reading {}", dir.display()))
    };
    let mut current = entries(mail_root)?;
    current.retain(|path| path.file_name().is_some_and(|name| !not_data(name)));
    let arriving = unused(&mail_root.join(&new_name), "");
    undo.rename(&stage, &arriving)?;
    let mut changed = vec![mail_root.clone()];
    let mut replaced = Vec::new();
    if !current.is_empty() {
        let old = unused(&mail_root.join(&old_name), "");
        // Not to be deleted with what is in it when that cannot move back.
        undo.create_private(&old, Change::Directory)?;
        for path in current {
            undo.rename(&path, &old.join(path.file_name().unwrap_or_default()))?;
        }
        changed.push(old.clone());
        replaced.push((old, mail_root.join(format!("{ASIDE}{stamp}"))));
    }
    for path in entries(&arriving)? {
        undo.rename(&path, &mail_root.join(path.file_name().unwrap_or_default()))?;
    }
    let with_suffix = |path: &Path, suffix: &str| {
        let mut path = path.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    };
    if let Some(new) = separate_db {
        let arriving = unused(&targets.db, &new_name);
        undo.rename(&new, &arriving)?;
        // SQLite side files left by a crash would be replayed into the
        // restored database: they go aside too, with or without one, and
        // under names by which they still belong to the old database.
        let old = unused(&targets.db, &old_name);
        let aside = unused(&targets.db, &format!("{ASIDE}{stamp}"));
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = with_suffix(&targets.db, suffix);
            if path.exists() {
                let old = with_suffix(&old, suffix);
                undo.rename(&path, &old)?;
                replaced.push((old, with_suffix(&aside, suffix)));
            }
        }
        undo.rename(&arriving, &targets.db)?;
        changed.extend(targets.db.parent().map(Path::to_path_buf));
    }
    let mut superseded = Vec::new();
    for (waiting, target) in outside {
        // Only the copy of a configuration that an earlier restore left.
        if target.exists() {
            let old = unused(&target, &old_name);
            undo.rename(&target, &old)?;
            superseded.push(old);
        }
        undo.rename(&waiting, &target)?;
        changed.extend(target.parent().map(Path::to_path_buf));
    }
    changed.retain(|dir| !dir.as_os_str().is_empty());
    changed.dedup();
    for dir in &changed {
        replace_dir::sync_directory(dir)?;
    }

    // What was there is not needed any more: say so by its name.
    for (old, aside) in replaced {
        let aside = unused(&aside, "");
        undo.rename(&old, &aside)?;
        // One line for the database and its side files.
        let of_listed = |listed: &PathBuf| {
            let name = aside.as_os_str().to_string_lossy();
            name.strip_prefix(&*listed.as_os_str().to_string_lossy())
                .is_some_and(skipped_name)
        };
        if !summary.moved_aside.iter().any(of_listed) {
            summary.moved_aside.push(aside);
        }
    }
    for old in superseded {
        let _ = fs::remove_file(old);
    }
    let _ = fs::remove_dir(&arriving);
    Ok(summary)
}

/// Whether a file could not be created for want of permission. ([`unpack`]
/// has then read nothing of the entry yet.)
fn not_writable(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{PermissionDenied, ReadOnlyFilesystem};
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| matches!(error.kind(), PermissionDenied | ReadOnlyFilesystem))
}

/// Restore an account backup, as its own account or as `address`. The
/// account's current data is moved aside with `force`. The services may be
/// running; if the restore fails, nothing has changed.
pub fn restore_account(
    archive_path: &Path,
    mail_root: &Path,
    address: Option<&str>,
    force: bool,
) -> Result<Summary> {
    let manifest = read_manifest(archive_path)?;
    if manifest.kind != "account" {
        bail!("this is a full backup; say which account to take from it");
    }
    let account = manifest.account.or(address.map(str::to_string));
    let account = account.context("the backup names no account")?;
    let to = address.unwrap_or(&account);
    restore_account_from(archive_path, mail_root, &account, to, force, &mut unwatched)
}

/// Where the files of `account` are in a backup.
fn account_in(manifest: &Manifest, account: &str) -> Result<PathBuf> {
    match (manifest.kind.as_str(), &manifest.account) {
        ("full", _) => account_dir(Path::new("mail"), account),
        ("account", Some(own)) if !own.eq_ignore_ascii_case(account) => {
            bail!("this is a backup of {own}")
        }
        ("account", _) => Ok("account".into()),
        (kind, _) => bail!("unknown kind of backup: {kind:?}"),
    }
}

/// Restore `account` out of a full backup or its own one to the account `to`,
/// as [`restore_account`] does.
pub fn restore_account_from(
    archive_path: &Path,
    mail_root: &Path,
    account: &str,
    to: &str,
    force: bool,
    watch: Watch<'_>,
) -> Result<Summary> {
    let manifest = read_manifest(archive_path)?;
    let source = account_in(&manifest, account)?;
    let dir = account_dir(mail_root, to)?;
    // Not `refuse_data`: a user's folders can have any name.
    if !force && dir.is_dir() && fs::read_dir(&dir)?.next().is_some() {
        return Err(has_data_already(&dir));
    }
    // Filled out of sight and swapped in at the end: sessions may use the
    // account all the while, and a backup that turns out to be damaged must
    // not cost the data that is there.
    let replacement = Replacement::begin(&dir)?;
    let mut summary = Summary::default();
    let mut archive = open_archive(archive_path)?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = safe(&entry.path()?)?;
        let Ok(rest) = path.strip_prefix(&source) else {
            continue;
        };
        if rest.as_os_str().is_empty() {
            continue;
        }
        unpack(&mut entry, &replacement.path().join(rest), &mut summary)?;
        watch(Phase::Restoring, summary.bytes)?;
    }
    read_to_end(archive)?;
    if manifest.kind == "full" && summary.files == 0 {
        // An empty account in the place of a full one helps nobody.
        bail!("{account} is not in this backup");
    }
    // Most of it before others have to wait, and what they do meanwhile is
    // looked at once they do.
    let mut renewed = Renewed::new(replacement.path(), dir.is_dir().then_some(&dir))?;
    let aside = format!("{ASIDE}{}", now());
    summary.moved_aside = replacement.finish(force.then_some(&aside), &mut |present| {
        if restored::is_held(present)? {
            // The mark is in what would be moved aside, which is in no backup
            // and may be deleted.
            return Err(OnHold(to.to_string()).into());
        }
        renewed.check(present)
    })?;
    Ok(summary)
}

/// How much of an account there is, in a backup or in place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Held {
    pub messages: u64,
    /// When the newest of the messages arrived (Unix seconds).
    pub newest: Option<i64>,
    pub files: u64,
    pub bytes: u64,
}

impl Held {
    /// The file of a message has the time it arrived; one after `upto` is
    /// wrong.
    fn add(&mut self, path: &Path, bytes: u64, modified: i64, upto: i64) {
        let folder = path.parent().and_then(Path::file_name);
        if folder.is_some_and(|name| name == "cur" || name == "new") {
            self.messages += 1;
            if modified <= upto {
                self.newest = self.newest.max(Some(modified));
            }
        }
        self.files += 1;
        self.bytes += bytes;
    }
}

/// What a backup holds of `account`; `watch` is told how much was read.
/// Nothing is written.
pub fn look_for_account(
    archive_path: &Path,
    account: &str,
    watch: Watch<'_>,
) -> Result<(Manifest, Held)> {
    let manifest = read_manifest(archive_path)?;
    let source = account_in(&manifest, account)?;
    let mut held = Held::default();
    let mut read = 0;
    let mut archive = open_archive(archive_path)?;
    for entry in archive.entries()? {
        let entry = entry?;
        read += entry.size();
        watch(Phase::Checking, read)?;
        let path = safe(&entry.path()?)?;
        match path.strip_prefix(&source) {
            Ok(rest) if entry.header().entry_type().is_file() => {
                let modified = entry.header().mtime()?.try_into().unwrap_or(i64::MAX);
                held.add(rest, entry.size(), modified, manifest.created);
            }
            Ok(_) => {}
            // An account's files are one after the other.
            Err(_) if held.files > 0 => break,
            Err(_) => {}
        }
    }
    Ok((manifest, held))
}

/// What there is of `account` now.
pub fn account_in_place(mail_root: &Path, account: &str) -> Result<Held> {
    fn count(dir: &Path, held: &mut Held, now: i64) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            // A message moved or expunged in the meantime.
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                count(&entry.path(), held, now)?;
            } else if meta.is_file() {
                held.add(
                    &entry.path(),
                    meta.len(),
                    std::os::unix::fs::MetadataExt::mtime(&meta),
                    now,
                );
            }
        }
        Ok(())
    }
    let dir = account_dir(mail_root, account)?;
    let mut held = Held::default();
    if dir.is_dir() {
        count(&dir, &mut held, now()).with_context(|| format!("reading {}", dir.display()))?;
    }
    Ok(held)
}

/// What a restore has put in the place of something else, and nobody has
/// deleted since.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MovedAside {
    /// The account, or `None` for the whole server.
    pub account: Option<String>,
    pub path: PathBuf,
    /// When the restore was (Unix seconds).
    pub at: i64,
}

/// All that restores have moved aside in the mail root, the latest first.
pub fn moved_aside(mail_root: &Path) -> Vec<MovedAside> {
    let time = |name: &str, before: &str| -> Option<i64> {
        // With a number after the time when there were two in a second.
        let rest = name.strip_prefix(before)?.strip_prefix(ASIDE)?;
        rest.split('-').next()?.parse().ok()
    };
    let look = |dir: &Path, before: &str, account: Option<&str>, found: &mut Vec<MovedAside>| {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let at = entry
                .file_name()
                .to_str()
                .and_then(|name| time(name, before));
            if let Some(at) = at.filter(|_| entry.file_type().is_ok_and(|kind| kind.is_dir())) {
                found.push(MovedAside {
                    account: account.map(str::to_string),
                    path: entry.path(),
                    at,
                });
            }
        }
    };
    let mut found = Vec::new();
    look(mail_root, "", None, &mut found);
    for user in restored::user_dirs(mail_root).into_iter().flatten() {
        let mut names = user.iter().rev().filter_map(OsStr::to_str);
        if let (Some(user_name), Some(domain)) = (names.next(), names.next()) {
            let account = format!("{user_name}@{domain}");
            look(&user, "Maildir", Some(&account), &mut found);
        }
    }
    found.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.path.cmp(&b.path)));
    found
}

/// The backups in `dir`, newest first: name, when it was written and size.
/// Only files of ours count, and no links.
pub fn list(dir: &Path) -> std::io::Result<Vec<(String, i64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if crate::offsite::is_backup_name(&name)
            && let Ok(meta) = entry.path().symlink_metadata()
            && meta.is_file()
        {
            found.push((name, meta.mtime(), meta.len()));
        }
    }
    found.sort_by(|a, b| b.cmp(a));
    Ok(found)
}

/// A dated full backup in `dir` (`rmail-YYYYMMDD-HHMMSS.tar.zst`), keeping
/// the newest of each of the last `keep` days (see [`backup_rotation`]).
pub fn create_in_dir(
    sources: &Sources,
    dir: &Path,
    keep: usize,
    watch: Watch<'_>,
) -> Result<(PathBuf, Summary)> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = format!(
        "rmail-{}.tar.zst",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    let out = dir.join(&name);
    let summary = create_full_watched(sources, &out, watch)?;
    let there: Vec<String> = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    for old in backup_rotation::surplus(&there, &name, keep) {
        let _ = fs::remove_file(dir.join(old));
    }
    Ok((out, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap_state;

    /// A copy of `dir` beside it. `crate::db` and `imap_state` keep their
    /// connections, which another process replacing the files would not see:
    /// what is restored over is a copy they never opened.
    fn copy_of(dir: &Path) -> PathBuf {
        let copy = unused(dir, "-copy");
        for (path, contents) in tree(dir) {
            let to = copy.join(path.strip_prefix(dir).unwrap());
            if path.is_dir() {
                fs::create_dir_all(to).unwrap();
            } else {
                fs::create_dir_all(to.parent().unwrap()).unwrap();
                fs::write(to, contents).unwrap();
            }
        }
        copy
    }

    /// Read from the file now at `db`: `crate::db` keeps connections, and with
    /// them the file that was there before a restore.
    fn has_mailbox(db: &Path, address: &str) -> bool {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM mailboxes WHERE address = ?1",
            [address],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    fn server(root: &Path) -> Sources {
        fs::create_dir_all(root).unwrap();
        let db = root.join("accounts.sqlite");
        crate::db::init_db(&db).unwrap();
        crate::db::add_mailbox(&db, "user@example.test", Some("plain:pw"), None, None).unwrap();
        let mail_root = root.join("mail");
        imap_state::init_account(&mail_root, "example.test", "user").unwrap();
        imap_state::deliver_message(
            &mail_root,
            "example.test",
            "user",
            b"Subject: kept\r\n\r\nbody",
        )
        .unwrap();
        // A message being written, which a backup leaves out.
        let tmp = crate::maildir::account_maildir(&mail_root, "example.test", "user").join("tmp");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("partial"), b"half").unwrap();
        let config = root.join("rmail.toml");
        fs::write(&config, "[global]\n").unwrap();
        Sources {
            config: Some(config),
            db,
            mail_root,
            tls: Vec::new(),
        }
    }

    /// The same as a [`copy_of`].
    fn unopened_server(root: &Path) -> Sources {
        server(root);
        let root = copy_of(root);
        Sources {
            config: Some(root.join("rmail.toml")),
            db: root.join("accounts.sqlite"),
            mail_root: root.join("mail"),
            tls: Vec::new(),
        }
    }

    fn add_mailbox(db: &rusqlite::Connection, address: &str) {
        db.execute("INSERT INTO mailboxes (address) VALUES (?1)", [address])
            .unwrap();
    }

    #[test]
    fn a_full_backup_restores_into_an_empty_server() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let out = td.path().join("backups/full.tar.zst");
        let summary = create_full(&sources, &out).unwrap();
        assert!(summary.files >= 3, "{summary:?}");
        assert_eq!(read_manifest(&out).unwrap().kind, "full");

        let target_root = td.path().join("new");
        let targets = Sources {
            config: Some(target_root.join("rmail.toml")),
            db: target_root.join("accounts.sqlite"),
            mail_root: target_root.join("mail"),
            tls: Vec::new(),
        };
        restore_full(&out, &targets, false).unwrap();
        assert!(crate::db::mailbox_exists(&targets.db, "user@example.test").unwrap());
        let (_, messages) =
            imap_state::load_folder(&targets.mail_root, "example.test", "user", "INBOX").unwrap();
        assert_eq!(messages.len(), 1);
        assert!(
            fs::read_to_string(targets.config.as_ref().unwrap())
                .unwrap()
                .contains("[global]")
        );
        fs::write(targets.config.as_ref().unwrap(), "# this server's own\n").unwrap();
        let account = crate::maildir::account_maildir(&targets.mail_root, "example.test", "user");
        assert!(
            !account.join("tmp/partial").exists(),
            "unfinished writes are left out"
        );

        // A crash's leftover WAL would be replayed into the restored database.
        let mut wal = targets.db.as_os_str().to_owned();
        wal.push("-wal");
        fs::write(&wal, b"stale").unwrap();
        // Over existing data: refused, unless forced, which moves it aside.
        assert!(restore_full(&out, &targets, false).is_err());
        restore_full(&out, &targets, true).unwrap();
        let aside = |dir: &Path| {
            fs::read_dir(dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(ASIDE))
                .count()
        };
        assert_eq!(aside(&target_root), 2, "the database and its stale WAL");
        assert_eq!(aside(&targets.mail_root), 1, "what was in the mail root");
        assert!(!PathBuf::from(&wal).exists());
        assert_eq!(
            fs::read_to_string(targets.config.as_ref().unwrap()).unwrap(),
            "# this server's own\n",
            "the configuration in place is kept"
        );
        assert!(target_root.join("rmail.toml.from-backup").exists());
    }

    /// Every file under `dir` with its contents.
    fn tree(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut files = std::collections::BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                files.insert(entry.path(), Vec::new());
                files.extend(tree(&entry.path()));
            } else {
                files.insert(entry.path(), fs::read(entry.path()).unwrap());
            }
        }
        files
    }

    /// Run `restore` with a failure at its first step, its second, and so on,
    /// until it gets through. After each failure `dir` is as it was.
    fn fails_cleanly_at_every_step(dir: &Path, restore: impl Fn() -> Result<Summary>) -> Summary {
        let before = tree(dir);
        for steps in 0.. {
            replace_dir::tests::STEPS_LEFT.set(steps);
            let result = restore();
            replace_dir::tests::STEPS_LEFT.set(usize::MAX);
            match result {
                Ok(summary) => {
                    assert!(steps >= 4, "hardly anything was made to fail");
                    return summary;
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    assert!(error.contains("injected"), "{error}");
                    let after = tree(dir);
                    let changed: Vec<_> = before
                        .iter()
                        .filter(|(path, data)| after.get(*path) != Some(data))
                        .chain(after.iter().filter(|(path, _)| !before.contains_key(*path)))
                        .map(|(path, _)| path)
                        .collect();
                    assert!(changed.is_empty(), "failing at step {steps}: {changed:?}");
                }
            }
        }
        unreachable!()
    }

    #[test]
    fn a_failed_restore_changes_nothing_and_can_be_repeated() {
        let td = tempfile::tempdir().unwrap();
        let mut sources = server(&td.path().join("live"));
        for name in ["cert.pem", "key.pem"] {
            let path = td.path().join("live").join(name);
            fs::write(&path, name).unwrap();
            sources.tls.push(path);
        }
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();

        // Over a server with other data, its certificates gone.
        let targets = unopened_server(&td.path().join("fixture"));
        let other = targets.db.parent().unwrap().to_path_buf();
        add_mailbox(
            &rusqlite::Connection::open(&targets.db).unwrap(),
            "late@example.test",
        );
        let targets = Sources {
            tls: ["cert.pem", "key.pem"]
                .map(|name| other.join(name))
                .to_vec(),
            ..targets
        };
        fs::write(targets.mail_root.join("marker"), "old").unwrap();
        let summary = fails_cleanly_at_every_step(&other, || restore_full(&out, &targets, true));
        assert!(!has_mailbox(&targets.db, "late@example.test"));
        assert!(!targets.mail_root.join("marker").exists());
        assert_eq!(fs::read_to_string(&targets.tls[1]).unwrap(), "key.pem");
        let aside = &summary.moved_aside[0];
        assert_eq!(fs::read_to_string(aside.join("marker")).unwrap(), "old");
        let old_db = summary.moved_aside.iter().find(|p| is_sqlite(p)).unwrap();
        assert!(has_mailbox(old_db, "late@example.test"));

        // Where there is nothing yet, nothing is left either.
        let empty = td.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let targets = Sources {
            config: Some(empty.join("etc/rmail.toml")),
            db: empty.join("db/accounts.sqlite"),
            mail_root: empty.join("srv/mail"),
            tls: Vec::new(),
        };
        fails_cleanly_at_every_step(&empty, || restore_full(&out, &targets, false));
        assert!(has_mailbox(&targets.db, "user@example.test"));
    }

    /// A server with a message and a mailbox of its own, and a backup of
    /// another to restore over it.
    fn two_servers(dir: &Path) -> (PathBuf, Sources) {
        let mut sources = server(&dir.join("live"));
        let certificate = dir.join("live/cert.pem");
        fs::write(&certificate, "certificate").unwrap();
        sources.tls.push(certificate);
        let backup = dir.join("full.tar.zst");
        create_full(&sources, &backup).unwrap();
        let targets = unopened_server(&dir.join("fixture"));
        add_mailbox(
            &rusqlite::Connection::open(&targets.db).unwrap(),
            "late@example.test",
        );
        fs::write(targets.mail_root.join("marker"), "old").unwrap();
        (backup, targets)
    }

    fn in_dir(dir: &Path) -> Sources {
        Sources {
            config: Some(dir.join("rmail.toml")),
            db: dir.join("accounts.sqlite"),
            mail_root: dir.join("mail"),
            tls: vec![dir.join("cert.pem")],
        }
    }

    /// Whether all of the backup is in its place.
    fn is_restored(dir: &Path) -> bool {
        let server = in_dir(dir);
        server.db.exists()
            && !has_mailbox(&copy_of(dir).join("accounts.sqlite"), "late@example.test")
            && !server.mail_root.join("marker").exists()
            && fs::read(&server.tls[0]).is_ok_and(|data| data == b"certificate")
            && !tree(&server.mail_root.join("example.test")).is_empty()
    }

    /// Whether the previous database and mail are somewhere in `dir`, not
    /// counting what the guide says can be deleted.
    fn previous_data_is_safe(dir: &Path) -> bool {
        let deletable = |path: &Path| {
            path.strip_prefix(dir).unwrap().components().any(|part| {
                let name = part.as_os_str().to_str().unwrap();
                name.contains(UNFINISHED) || name.contains(ASIDE)
            })
        };
        let files = tree(dir);
        let mut kept = files.iter().filter(|(path, _)| !deletable(path));
        let marker = kept.clone().any(|(_, data)| data == b"old");
        marker
            && kept.any(|(path, data)| {
                data.starts_with(SQLITE_MAGIC)
                    && path.to_str().unwrap().contains("accounts.sqlite")
                    && has_mailbox(path, "late@example.test")
            })
    }

    #[test]
    fn a_restore_killed_at_any_point_leaves_nothing_good_under_a_name_to_delete() {
        use std::{cell::RefCell, rc::Rc};
        let td = tempfile::tempdir().unwrap();
        let (backup, targets) = two_servers(td.path());
        let live = targets.db.parent().unwrap().to_path_buf();
        // What is on disk each time something is about to change.
        let killed: Rc<RefCell<Vec<PathBuf>>> = Rc::default();
        let run = |dir: &Path, steps: usize, when: &'static str| {
            let (seen, dir_now) = (killed.clone(), dir.to_path_buf());
            crate::folder_sync::hooks::set(move |at| {
                if at == when {
                    seen.borrow_mut().push(copy_of(&dir_now));
                }
            });
            replace_dir::tests::STEPS_LEFT.set(steps);
            let result = restore_full(&backup, &in_dir(dir), true);
            replace_dir::tests::STEPS_LEFT.set(usize::MAX);
            crate::folder_sync::hooks::clear();
            result
        };
        run(&copy_of(&live), usize::MAX, "replace:step").unwrap();
        let total = killed.borrow().len();
        // Also while a restore that failed takes everything back.
        for failing in (0..total).rev().step_by(3) {
            run(&copy_of(&live), failing, "restore:undo").unwrap_err();
        }
        let killed = killed.take();
        assert!(total > 20 && killed.len() > 2 * total, "{}", killed.len());
        let mut swapping = 0;
        for (point, dir) in killed.iter().enumerate() {
            let restored = is_restored(dir);
            assert!(
                restored || previous_data_is_safe(dir),
                "at {point}: {dir:?}"
            );
            swapping += usize::from(!restored);
            // As the guide says to go on.
            restore_full(&backup, &in_dir(dir), true).unwrap();
            assert!(is_restored(dir), "again after {point}: {dir:?}");
        }
        assert!(swapping > 0);
    }

    #[test]
    fn what_cannot_be_moved_back_is_kept_and_named() {
        let td = tempfile::tempdir().unwrap();
        let (backup, targets) = two_servers(td.path());
        let live = targets.db.parent().unwrap().to_path_buf();
        let steps = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = steps.clone();
        crate::folder_sync::hooks::set(move |at| {
            count.set(count.get() + usize::from(at == "replace:step"));
        });
        restore_full(&backup, &in_dir(&copy_of(&live)), true).unwrap();

        // Something takes the place of a file before it is back.
        let marker = targets.mail_root.join("marker");
        crate::folder_sync::hooks::set(move |at| {
            if at == "restore:undo" && !marker.exists() {
                fs::create_dir(&marker).unwrap();
            }
        });
        replace_dir::tests::STEPS_LEFT.set(steps.get() - 1);
        let result = restore_full(&backup, &in_dir(&live), true);
        replace_dir::tests::STEPS_LEFT.set(usize::MAX);
        crate::folder_sync::hooks::clear();
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("move these back"), "{error}");
        assert!(error.contains(SWAPPING_OLD), "{error}");
        assert!(previous_data_is_safe(&live));
        assert!(has_mailbox(&targets.db, "late@example.test"));
    }

    #[test]
    fn the_database_moved_aside_keeps_its_latest_changes() {
        let td = tempfile::tempdir().unwrap();
        let sources = unopened_server(&td.path().join("live"));
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        // As a crash leaves it: the last change only in the WAL.
        let conn = rusqlite::Connection::open(&sources.db).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        add_mailbox(&conn, "late@example.test");
        let summary = restore_full(&out, &sources, true).unwrap();
        assert!(!has_mailbox(&sources.db, "late@example.test"));
        let old = summary.moved_aside.iter().find(|p| is_sqlite(p)).unwrap();
        assert!(has_mailbox(old, "late@example.test"));
    }

    #[test]
    fn a_failed_account_restore_changes_nothing_and_can_be_repeated() {
        let td = tempfile::tempdir().unwrap();
        let live = td.path().join("live");
        let made = server(&live);
        let out = td.path().join("user.tar.zst");
        create_account(&made.mail_root, "user@example.test", &out).unwrap();
        imap_state::deliver_message(&made.mail_root, "example.test", "user", b"\r\nlater").unwrap();
        let count = |root: &Path| {
            let mail_root = copy_of(root).join("mail");
            let (_, messages) =
                imap_state::load_folder(&mail_root, "example.test", "user", "INBOX").unwrap();
            messages.len()
        };
        for no_exchange in [false, true] {
            replace_dir::tests::NO_EXCHANGE.set(no_exchange);
            let root = copy_of(&live);
            assert_eq!(count(&root), 2);
            fails_cleanly_at_every_step(&root, || {
                restore_account(&out, &root.join("mail"), None, true)
            });
            assert_eq!(count(&root), 1);
        }
    }

    #[test]
    fn a_mail_root_in_a_directory_of_roots_is_restored_in_place() {
        use std::os::unix::fs::PermissionsExt;
        if crate::privileges::is_root() {
            return; // root can write anywhere
        }
        let td = tempfile::tempdir().unwrap();
        let out = td.path().join("full.tar.zst");
        create_full(&server(&td.path().join("live")), &out).unwrap();

        // As /srv/mail: the service user's, in a directory of root's.
        let srv = td.path().join("srv");
        let made = unopened_server(&td.path().join("fixture"));
        fs::create_dir(&srv).unwrap();
        fs::rename(&made.mail_root, srv.join("mail")).unwrap();
        let targets = Sources {
            mail_root: srv.join("mail"),
            ..made
        };
        let lost = targets.mail_root.join("lost+found");
        fs::create_dir(&lost).unwrap();
        fs::set_permissions(&lost, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&srv, fs::Permissions::from_mode(0o555)).unwrap();
        let restored = restore_full(&out, &targets, true);
        let again = restore_full(&out, &targets, true);
        let backup = create_full(&targets, &td.path().join("again.tar.zst"));
        let files = |summary: &Summary| summary.files;
        let sizes = backup.as_ref().map(files).unwrap_or_default();
        fs::set_permissions(&srv, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&lost, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(sizes, restored.unwrap().files, "without what is aside");
        again.unwrap();
        backup.unwrap();
        assert!(has_mailbox(&targets.db, "user@example.test"));
        assert!(lost.exists());
    }

    #[test]
    fn a_database_and_certificates_in_a_linked_mail_root_are_restored_with_it() {
        let td = tempfile::tempdir().unwrap();
        let disk = td.path().join("disk");
        let link = td.path().join("mail");
        fs::create_dir(&disk).unwrap();
        std::os::unix::fs::symlink(&disk, &link).unwrap();
        let mut sources = server(&td.path().join("live"));
        let certificate = td.path().join("live/cert.pem");
        fs::write(&certificate, "certificate").unwrap();
        sources.tls.push(certificate);
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        let targets = Sources {
            config: None,
            // Named by its real path, the mail root through the link.
            db: disk.join("accounts.sqlite"),
            mail_root: link.clone(),
            tls: vec![link.join("tls/fullchain.pem")],
        };
        for force in [false, true] {
            restore_full(&out, &targets, force).unwrap();
            assert!(has_mailbox(&targets.db, "user@example.test"));
            assert!(disk.join("tls/fullchain.pem").exists());
            assert!(link.is_symlink());
        }
    }

    #[test]
    fn files_that_belong_where_the_user_cannot_write_do_not_stop_a_restore() {
        use std::os::unix::fs::PermissionsExt;
        if crate::privileges::is_root() {
            return; // root can write anywhere
        }
        let td = tempfile::tempdir().unwrap();
        let mut sources = server(&td.path().join("live"));
        for name in ["cert.pem", "key.pem"] {
            let path = td.path().join("live").join(name);
            fs::write(&path, name).unwrap();
            sources.tls.push(path);
        }
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();

        // As installed: /etc/rmail is root's, the data the service user's.
        let etc = td.path().join("etc");
        let data = td.path().join("data");
        fs::create_dir_all(&etc).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(etc.join("config.toml"), "# in place\n").unwrap();
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o555)).unwrap();
        let targets = Sources {
            config: Some(etc.join("config.toml")),
            db: data.join("rmail.db"),
            mail_root: data.join("mail"),
            tls: vec![etc.join("tls/cert.pem"), etc.join("tls/key.pem")],
        };
        let restored = restore_full(&out, &targets, false);
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o755)).unwrap();
        let summary = restored.unwrap();
        assert!(has_mailbox(&targets.db, "user@example.test"));
        assert_eq!(summary.set_aside.len(), 3, "{summary:?}");
        let read = |name: &str| fs::read_to_string(data.join(name)).unwrap();
        assert_eq!(read("config.toml.from-backup"), "[global]\n");
        assert_eq!(read("tls-0-cert.pem.from-backup"), "cert.pem");
        assert_eq!(read("tls-1-key.pem.from-backup"), "key.pem");
    }

    /// Files under /proc have a length of 0 and contents all the same, as if
    /// they grew between the two being read.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_that_grows_while_it_is_archived_does_not_garble_the_rest() {
        let td = tempfile::tempdir().unwrap();
        let after = td.path().join("after");
        fs::write(&after, "intact").unwrap();
        let out = File::create(td.path().join("out.tar.zst")).unwrap();
        let mut archive = tar::Builder::new(zstd::stream::write::Encoder::new(out, 0).unwrap());
        let mut making = Making {
            scratch: td.path(),
            summary: Summary::default(),
            watch: &mut unwatched,
        };
        for (path, name) in [(Path::new("/proc/self/status"), "grown"), (&after, "after")] {
            add_file(&mut archive, path, Path::new(name), &mut making).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap();

        let mut contents = Vec::new();
        for entry in open_archive(&td.path().join("out.tar.zst"))
            .unwrap()
            .entries()
            .unwrap()
        {
            let mut entry = entry.unwrap();
            let mut text = String::new();
            entry.read_to_string(&mut text).unwrap();
            contents.push((entry.path().unwrap().into_owned(), text));
        }
        assert_eq!(
            contents,
            [
                (PathBuf::from("grown"), String::new()),
                (PathBuf::from("after"), "intact".to_string()),
            ]
        );
    }

    #[test]
    fn an_account_backup_restores_one_mailbox_even_under_another_name() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let out = td.path().join("user.tar.zst");
        create_account(&sources.mail_root, "user@example.test", &out).unwrap();
        assert!(
            restore_full(&out, &sources, true).is_err(),
            "not a full backup"
        );
        restore_account(&out, &sources.mail_root, Some("copy@example.test"), false).unwrap();
        let (_, messages) =
            imap_state::load_folder(&sources.mail_root, "example.test", "copy", "INBOX").unwrap();
        assert_eq!(messages.len(), 1);
        assert!(
            restore_account(&out, &sources.mail_root, None, false).is_err(),
            "the original has data"
        );
    }

    /// A backup that is good up to a point after the manifest.
    fn damaged(backup: &Path) {
        let data = fs::read(backup).unwrap();
        fs::write(backup, &data[..data.len() / 2]).unwrap();
        assert!(read_manifest(backup).is_ok());
    }

    /// A message that does not compress, larger than the archive's blocks.
    fn deliver_large(mail_root: &Path) {
        let data = (0..200_000)
            .flat_map(|_| rand::random::<u128>().to_le_bytes())
            .collect::<Vec<_>>();
        imap_state::deliver_message(mail_root, "example.test", "user", &data).unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_account_restore_changes_nothing() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        deliver_large(&sources.mail_root);
        let out = td.path().join("user.tar.zst");
        create_account(&sources.mail_root, "user@example.test", &out).unwrap();
        damaged(&out);
        let view = || {
            imap_state::load_folder(&sources.mail_root, "example.test", "user", "INBOX").unwrap()
        };
        let before = view();
        assert!(restore_account(&out, &sources.mail_root, None, true).is_err());
        assert_eq!(view(), before);
        let domain = sources.mail_root.join("example.test");
        assert_eq!(names(&domain.join("user")), ["Maildir"]);
        // Nor does it leave half an account.
        let as_other = Some("other@example.test");
        assert!(restore_account(&out, &sources.mail_root, as_other, false).is_err());
        assert_eq!(names(&domain), ["user"]);
    }

    #[test]
    fn a_failed_full_restore_puts_the_old_data_back() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        deliver_large(&sources.mail_root);
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        damaged(&out);
        crate::db::add_mailbox(
            &sources.db,
            "new@example.test",
            Some("plain:pw"),
            None,
            None,
        )
        .unwrap();
        let mut journal = sources.db.as_os_str().to_owned();
        journal.push("-wal");
        fs::write(&journal, b"").unwrap();
        assert!(restore_full(&out, &sources, true).is_err());
        assert!(crate::db::mailbox_exists(&sources.db, "new@example.test").unwrap());
        assert!(Path::new(&journal).exists());
        let (_, messages) =
            imap_state::load_folder(&sources.mail_root, "example.test", "user", "INBOX").unwrap();
        assert_eq!(messages.len(), 2);
        assert!(
            !names(&td.path().join("live"))
                .iter()
                .any(|n| n.contains(ASIDE))
        );
    }

    #[test]
    fn a_restore_never_writes_into_a_file_that_is_there() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        let mut archive = open_archive(&out).unwrap();
        let mut entry = archive.entries().unwrap().nth(1).unwrap().unwrap();
        let taken = td.path().join("taken");
        fs::write(&taken, b"a service's").unwrap();
        assert!(unpack(&mut entry, &taken, &mut Summary::default()).is_err());
        assert_eq!(fs::read(&taken).unwrap(), b"a service's");
    }

    #[test]
    fn a_full_backup_leaves_out_an_account_being_restored() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let count = |name: &str| create_full(&sources, &td.path().join(name)).unwrap().files;
        let before = count("before.tar.zst");
        let account = crate::maildir::account_maildir(&sources.mail_root, "example.test", "user");
        let restoring = Replacement::begin(&account).unwrap();
        fs::write(restoring.path().join("half"), b"").unwrap();
        assert_eq!(count("during.tar.zst"), before);
        // A user's own directory of that name is not one.
        let name = restoring.path().file_name().unwrap();
        fs::create_dir(account.join(name)).unwrap();
        fs::write(account.join(name).join("kept"), b"").unwrap();
        assert_eq!(count("after.tar.zst"), before + 1);
    }

    #[test]
    fn archives_cannot_write_outside_their_targets() {
        assert!(safe(Path::new("mail/../../etc/passwd")).is_err());
        assert!(safe(Path::new("/etc/passwd")).is_err());
        assert_eq!(
            safe(Path::new("./mail/a")).unwrap(),
            PathBuf::from("mail/a")
        );
    }

    #[test]
    fn dated_backups_keep_the_newest() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let dir = td.path().join("nightly");
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "rmail-20200101-000000.tar.zst",
            "rmail-20200102-000000.tar.zst",
            "notes.txt",
        ] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let (made, _) = create_in_dir(&sources, &dir, 2, &mut unwatched).unwrap();
        assert!(made.exists());
        let mut left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left.len(), 3, "{left:?}");
        assert!(
            left.contains(&"notes.txt".to_string())
                && left.contains(&"rmail-20200102-000000.tar.zst".to_string())
        );
        // Another one on the same day takes its place, and nothing else's.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (again, _) = create_in_dir(&sources, &dir, 2, &mut unwatched).unwrap();
        assert!(again.exists() && !made.exists());
        assert!(dir.join("rmail-20200102-000000.tar.zst").exists());
    }

    /// One account of a full backup, by its messages and what was moved aside.
    #[test]
    fn one_account_comes_back_out_of_a_full_backup() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        imap_state::init_account(mail, "example.test", "other").unwrap();
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        let deliver = |user: &str| {
            imap_state::deliver_message(mail, "example.test", user, b"Subject: later\r\n\r\nx")
                .unwrap();
        };
        deliver("user");
        deliver("other");
        let count = |user: &str| {
            let (_, messages) =
                imap_state::load_folder(mail, "example.test", user, "INBOX").unwrap();
            messages.len()
        };

        let address = "user@example.test";
        let (manifest, held) = look_for_account(&out, address, &mut unwatched).unwrap();
        assert_eq!((manifest.kind.as_str(), held.messages), ("full", 1));
        assert_eq!(account_in_place(mail, address).unwrap().messages, 2);
        assert_eq!(count("user"), 2, "looking changes nothing");

        let restore = |to: &str, force, watch: Watch<'_>| {
            restore_account_from(&out, mail, address, to, force, watch)
        };
        assert!(restore(address, false, &mut unwatched).is_err());
        // Given up on the way.
        assert!(restore(address, true, &mut |_, _| bail!("stop")).is_err());
        assert_eq!(count("user"), 2);
        let mut seen = 0;
        let restored = restore(address, true, &mut |phase, done| {
            assert_eq!(phase, Phase::Restoring);
            seen = done;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, restored.bytes);
        assert_eq!((count("user"), count("other")), (1, 1));
        assert_eq!(restored.moved_aside.len(), 1);
        assert!(restored.moved_aside[0].is_dir());
        // And to another address.
        restore("copy@example.test", false, &mut unwatched).unwrap();
        assert_eq!(count("copy"), 1);
    }

    #[test]
    fn an_account_that_is_not_in_the_backup_is_not_emptied() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        // One whose name begins like that of another.
        for user in ["use", "new"] {
            imap_state::init_account(mail, "example.test", user).unwrap();
            imap_state::deliver_message(mail, "example.test", user, b"Subject: a\r\n\r\nx")
                .unwrap();
            let address = format!("{user}@example.test");
            let (_, held) = look_for_account(&out, &address, &mut unwatched).unwrap();
            assert_eq!(held, Held::default());
            let error = restore_account_from(&out, mail, &address, &address, true, &mut unwatched);
            assert!(format!("{:#}", error.unwrap_err()).contains("not in this backup"));
            assert_eq!(account_in_place(mail, &address).unwrap().messages, 1);
        }
        // Nothing leads out of the folder of the mail.
        for bad in ["user", "user@.."] {
            assert!(
                look_for_account(&out, bad, &mut unwatched).is_err(),
                "{bad}"
            );
        }
        let (_, held) = look_for_account(&out, "../user@example.test", &mut unwatched).unwrap();
        assert_eq!(held, Held::default());
        // The backup of one account is not one of another.
        let own = td.path().join("own.tar.zst");
        create_account(mail, "new@example.test", &own).unwrap();
        assert!(look_for_account(&own, "user@example.test", &mut unwatched).is_err());
        assert!(look_for_account(&own, "new@example.test", &mut unwatched).is_ok());
    }

    /// A backup only gets its name when it can be read back, and older ones
    /// only go then.
    #[test]
    fn what_cannot_be_read_back_is_no_backup() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let dir = td.path().join("nightly");
        create_in_dir(&sources, &dir, 1, &mut unwatched).unwrap();
        let before = names(&dir);
        // The disk goes wrong between writing and reading.
        let error = create_in_dir(&sources, &dir, 1, &mut |phase, _| {
            if phase == Phase::Checking {
                bail!("read error");
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.is::<Damaged>(), "{error:#}");
        assert_eq!(names(&dir), before);
        assert!(!names(&dir).iter().any(|name| name.ends_with(".partial")));
    }

    #[test]
    fn a_flipped_bit_is_found_when_reading_back() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        deliver_large(&sources.mail_root);
        let out = td.path().join("full.tar.zst");
        let summary = create_full(&sources, &out).unwrap();
        let check = |expected: Summary| {
            let scratch = tempfile::tempdir().unwrap();
            let mut making = Making {
                scratch: scratch.path(),
                summary: expected,
                watch: &mut unwatched,
            };
            read_back(&out, &mut making)
        };
        check(summary.clone()).unwrap();
        // Something is missing.
        let more = Summary {
            files: summary.files + 1,
            ..summary.clone()
        };
        assert!(check(more).is_err());
        let whole = fs::read(&out).unwrap();
        // In a message that does not compress, only the checksum knows.
        let mut data = whole.clone();
        let middle = data.len() / 2;
        data[middle] ^= 1;
        fs::write(&out, &data).unwrap();
        assert!(check(summary.clone()).is_err());
        let error = restore_account_from(
            &out,
            &sources.mail_root,
            "user@example.test",
            "user@example.test",
            true,
            &mut unwatched,
        );
        assert!(error.is_err());
        fs::write(&out, &whole[..whole.len() - 1]).unwrap();
        assert!(check(summary).is_err());
    }

    #[test]
    fn only_backups_are_listed_the_newest_first() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path();
        for name in [
            "rmail-20260101-031500.tar.zst",
            "rmail-20260102-031500.tar.zst",
            "rmail-20260103-031500.partial",
            "notes.txt",
        ] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        fs::create_dir(dir.join("rmail-dir.tar.zst")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.join("rmail-link.tar.zst")).unwrap();
        let listed = list(dir).unwrap();
        let names: Vec<_> = listed.iter().map(|(name, ..)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "rmail-20260102-031500.tar.zst",
                "rmail-20260101-031500.tar.zst"
            ]
        );
        assert!(list(&dir.join("none")).is_err());
    }

    const DOMAIN: &str = "example.test";
    const USER: &str = "user@example.test";

    fn deliver(mail: &Path, subject: &str) -> (u64, u64) {
        let message = format!("Subject: {subject}\r\n\r\nabout {subject}");
        imap_state::deliver_message(mail, DOMAIN, "user", message.as_bytes()).unwrap()
    }

    fn add_event(mail: &Path, name: &str) {
        use crate::dav::store::{self, Kind};
        let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
        let calendar = store::collections(&conn, Kind::Calendar).unwrap().remove(0);
        let event = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:{name}\r\n\
             DTSTAMP:20260101T000000Z\r\nDTSTART:20260101T000000Z\r\nSUMMARY:{name}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        store::put(&conn, &calendar, name, &event, &|_| true)
            .unwrap()
            .unwrap();
    }

    /// What programs that use the account remember of it.
    struct Known {
        /// By the UIDVALIDITY and UID, whose folder it is of and its subject.
        messages: Vec<((u64, u64), String)>,
        validities: std::collections::BTreeMap<String, u64>,
        state: u64,
        /// Of calendars and address books, by id.
        collections: std::collections::BTreeMap<i64, i64>,
    }

    fn known(mail: &Path) -> Known {
        use crate::dav::store::{self, Kind};
        let mut messages = Vec::new();
        let mut validities = std::collections::BTreeMap::new();
        for folder in imap_state::list_folders(mail, DOMAIN, "user").unwrap() {
            let (folder, there) =
                imap_state::load_folder(mail, DOMAIN, "user", &folder.name).unwrap();
            validities.insert(folder.name.clone(), folder.uidvalidity);
            for message in there {
                let text = fs::read_to_string(&message.path).unwrap();
                let subject = text.lines().next().unwrap().to_string();
                messages.push(((folder.uidvalidity, message.uid), subject));
            }
        }
        let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
        let collections = [Kind::Calendar, Kind::AddressBook]
            .into_iter()
            .flat_map(|kind| store::collections(&conn, kind).unwrap())
            .map(|collection| (collection.id, collection.sync_seq))
            .collect();
        Known {
            messages,
            validities,
            state: crate::jmap::store::state(&conn).unwrap(),
            collections,
        }
    }

    /// Nothing that a program remembers names something else now, and it is
    /// told that it has to load everything again.
    fn nothing_is_mistaken(mail: &Path, before: &Known) {
        use crate::dav::store::{self, Kind};
        let after = known(mail);
        for (id, subject) in &after.messages {
            let same = before.messages.iter().find(|(known, _)| known == id);
            assert!(same.is_none(), "{id:?} was {same:?} and is {subject}");
        }
        for (folder, validity) in &after.validities {
            assert!(
                before
                    .validities
                    .get(folder)
                    .is_none_or(|old| validity > old),
                "{folder}"
            );
        }
        let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
        let known_up_to = |last: i64| {
            (0..20)
                .chain(last - 20..=last)
                .filter(move |one| *one <= last)
        };
        for state in known_up_to(before.state as i64) {
            let state = u64::try_from(state).unwrap_or(0);
            for kind in ["Email", "Mailbox", "Thread"] {
                let changes = crate::jmap::store::changes(&conn, kind, state, None).unwrap();
                assert!(changes.is_err(), "{kind} since {state}: {changes:?}");
            }
        }
        for kind in [Kind::Calendar, Kind::AddressBook] {
            for collection in store::collections(&conn, kind).unwrap() {
                // One that was made since then has another id, and a token names it.
                if !before.collections.contains_key(&collection.id) {
                    assert!(before.collections.keys().all(|id| *id < collection.id));
                    continue;
                }
                let last = before.collections.values().copied().max().unwrap();
                for since in known_up_to(last).filter(|since| *since > 0) {
                    let changes = store::changes_since(&conn, &collection, since).unwrap();
                    assert_eq!(changes, None, "{} since {since}", collection.name);
                }
            }
        }
        // One made now has no id that another one had.
        let new = store::create(&conn, Kind::Calendar, "made-later", None, &["VEVENT"]).unwrap();
        assert!(before.collections.keys().all(|known| *known < new.id));
        store::delete_collection(&conn, &new).unwrap();
    }

    /// A phone that knows a message by its number deletes the one that has
    /// that number after the restore: so none may have it.
    #[test]
    fn programs_mistake_nothing_after_a_restore() {
        use crate::dav::store::{self, Kind};
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        deliver(mail, "both know");
        imap_state::append_message(
            mail,
            DOMAIN,
            "user",
            "Drafts",
            b"Subject: d\r\n\r\n",
            vec![],
        )
        .unwrap();
        add_event(mail, "a");
        crate::jmap::store::sync_account(mail, DOMAIN, "user").unwrap();
        // One that is not in the index of what is new yet.
        deliver(mail, "not indexed");
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();

        // The phone goes on for a while.
        let lost = deliver(mail, "came after the backup");
        add_event(mail, "b");
        {
            let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
            store::create(&conn, Kind::Calendar, "after", None, &["VEVENT"]).unwrap();
        }
        let before = known(mail);
        assert!(before.messages.iter().any(|(id, _)| *id == lost));
        // The other way to restore, on a copy that this process never opened.
        let whole = in_dir(&copy_of(&td.path().join("live")));

        let once = restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();
        assert_eq!(once.moved_aside.len(), 1);
        nothing_is_mistaken(mail, &before);
        let new = deliver(mail, "new");
        assert_eq!(new.1, lost.1, "the UID is given again");
        add_event(mail, "c");
        nothing_is_mistaken(mail, &before);
        // It goes on as it should: what is new is found, also what was before.
        crate::jmap::store::sync_account(mail, DOMAIN, "user").unwrap();
        let conn = crate::jmap::store::open(mail, DOMAIN, "user").unwrap();
        let indexed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM jmap_emails WHERE subject IN ('new', 'not indexed')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexed, 2);
        let now = crate::jmap::store::state(&conn).unwrap();
        deliver(mail, "newer");
        let changes = crate::jmap::store::changes(&conn, "Email", now, None)
            .unwrap()
            .unwrap();
        assert_eq!(changes.created.len(), 1);
        drop(conn);

        // Again, from the same backup.
        let between = known(mail);
        restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();
        deliver(mail, "newest");
        nothing_is_mistaken(mail, &between);
        nothing_is_mistaken(mail, &before);

        // A whole server, over one that is there and onto an empty disk.
        restore_full(&out, &whole, true).unwrap();
        deliver(&whole.mail_root, "new");
        add_event(&whole.mail_root, "c");
        nothing_is_mistaken(&whole.mail_root, &before);
        let empty = in_dir(&td.path().join("empty"));
        restore_full(&out, &empty, false).unwrap();
        deliver(&empty.mail_root, "new");
        let after = known(&empty.mail_root);
        for (id, subject) in &after.messages {
            assert!(
                before.messages.iter().all(|(known, _)| known != id),
                "{subject}"
            );
        }
    }

    /// What the server keeps by the numbers of messages is still about them.
    #[test]
    fn what_is_known_of_messages_stays_with_them() {
        use crate::classifier_store::{self as classifier, Watermark};
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let (validity, first) = deliver(mail, "a");
        let index = crate::search_index::SearchIndex::open(mail, DOMAIN, "user").unwrap();
        let (_, there) = imap_state::load_folder(mail, DOMAIN, "user", "INBOX").unwrap();
        let files: Vec<_> = there.into_iter().map(|one| (one.uid, one.path)).collect();
        index.sync("INBOX", validity, &files, 100).unwrap();
        drop(index);
        {
            let store = classifier::open_or_create(mail, DOMAIN, "user").unwrap();
            let mark = |last_uid| Watermark {
                uidvalidity: validity,
                last_uid,
            };
            // Copied a moment later, it can know of messages that the backup
            // does not have.
            classifier::set_watermark(&store, "INBOX", mark(first + 3)).unwrap();
            classifier::set_label_mark(&store, mark(first)).unwrap();
            classifier::put_search_vector(&store, "INBOX", validity, first, "m", &[1.0]).unwrap();
            classifier::put_search_vector(&store, "INBOX", validity, first + 3, "m", &[1.0])
                .unwrap();
            let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE draft_choices (uidvalidity INTEGER, uid INTEGER, choice TEXT,
                     closed_uidvalidity INTEGER, closed_uid INTEGER);
                 INSERT INTO draft_choices VALUES ({validity}, {first}, 'encrypt', {validity}, 9);"
            ))
            .unwrap();
        }
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();

        let now = known(mail).validities["INBOX"];
        assert_ne!(now, validity);
        let conn = imap_state::open_account(mail, DOMAIN, "user").unwrap();
        let chosen: (u64, u64) = conn
            .query_row(
                "SELECT uidvalidity, closed_uidvalidity FROM draft_choices",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )
            .unwrap();
        assert_eq!(chosen, (now, now));
        let store = classifier::open_existing(mail, DOMAIN, "user")
            .unwrap()
            .unwrap();
        let mark = classifier::watermarks(&store).unwrap()["INBOX"];
        assert_eq!((mark.uidvalidity, mark.last_uid), (now, first));
        let mark = classifier::label_mark(&store).unwrap().unwrap();
        assert_eq!((mark.uidvalidity, mark.last_uid), (now, first));
        let known = classifier::search_indexed(&store, "INBOX", now, "m").unwrap();
        assert_eq!(known.into_iter().collect::<Vec<_>>(), [first]);
        let index = crate::search_index::SearchIndex::open(mail, DOMAIN, "user").unwrap();
        let hits = index
            .query("INBOX", now, crate::search_index::Field::Text, "about a")
            .unwrap()
            .unwrap();
        assert_eq!(hits.covered.len(), files.len());
        assert_eq!(hits.hits.into_iter().collect::<Vec<_>>(), [first]);
    }

    /// Mail that arrives while the backup is unpacked moves the numbers on.
    #[test]
    fn what_happens_during_a_restore_is_not_said_again_either() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        let account = crate::maildir::account_maildir(mail, DOMAIN, "user");
        // The copy that is to take its place.
        let other = in_dir(&copy_of(&td.path().join("live"))).mail_root;
        let copy = crate::maildir::account_maildir(&other, DOMAIN, "user");
        let mut renewed = Renewed::new(&copy, Some(&account)).unwrap();
        let first = known(&other).validities;
        deliver(mail, "changes no validity");
        renewed.check(&account).unwrap();
        assert_eq!(known(&other).validities, first, "nothing to do");
        // Far ahead, as after another restore.
        imap_state::open_account(mail, DOMAIN, "user")
            .unwrap()
            .execute_batch(
                "UPDATE folders SET uidvalidity = MIN(uidvalidity + 5000000, 4294900000);
                 UPDATE jmap_state SET seq = seq + 5000000000",
            )
            .unwrap();
        let was = known(mail);
        renewed.check(&account).unwrap();
        let now = known(&other);
        assert!(now.state > was.state);
        for (folder, validity) in &now.validities {
            assert!(
                !was.validities.values().any(|old| old == validity),
                "{folder}"
            );
        }
    }

    #[test]
    fn a_legal_hold_that_comes_during_a_restore_stops_it() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        deliver(mail, "later");
        let hold = |on| imap_state::set_legal_hold(mail, DOMAIN, "user", on).unwrap();
        let error = restore_account_from(&out, mail, USER, USER, true, &mut |_, _| {
            hold(true);
            Ok(())
        });
        assert!(error.unwrap_err().is::<OnHold>());
        assert!(imap_state::legal_hold(mail, DOMAIN, "user").unwrap());
        assert_eq!(account_in_place(mail, USER).unwrap().messages, 2);
        assert_eq!(names(&mail.join(DOMAIN).join("user")), ["Maildir"]);
        // With the whole server, the account is held as before.
        let whole = in_dir(&copy_of(&td.path().join("live")));
        restore_full(&out, &whole, true).unwrap();
        assert!(imap_state::legal_hold(&whole.mail_root, DOMAIN, "user").unwrap());
        assert_eq!(
            account_in_place(&whole.mail_root, USER).unwrap().messages,
            1
        );
        hold(false);
        restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();
    }

    /// The checksum is at the very end, after the last file.
    #[test]
    fn one_changed_byte_stops_a_full_restore() {
        let td = tempfile::tempdir().unwrap();
        let (backup, targets) = two_servers(td.path());
        let good = fs::read(&backup).unwrap();
        for from_the_end in [1, 2, 3, 4] {
            let mut data = good.clone();
            let at = data.len() - from_the_end;
            data[at] ^= 1;
            fs::write(&backup, data).unwrap();
            let error = restore_full(&backup, &targets, true).unwrap_err();
            assert!(format!("{error:#}").contains("damaged"), "{error:#}");
            assert!(targets.mail_root.join("marker").exists());
            assert_eq!(moved_aside(&targets.mail_root), []);
        }
        fs::write(&backup, good).unwrap();
        restore_full(&backup, &targets, true).unwrap();
        let aside = moved_aside(&targets.mail_root);
        assert_eq!(aside.len(), 1);
        assert_eq!(aside[0].account, None);
        assert!(aside[0].path.join("marker").exists());
    }

    /// Or every restore would make all later backups larger by an account.
    #[test]
    fn what_was_moved_aside_is_in_no_backup() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let out = td.path().join("full.tar.zst");
        let first = create_full(&sources, &out).unwrap();
        for _ in 0..3 {
            restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();
        }
        let aside = moved_aside(mail);
        assert_eq!(aside.len(), 3);
        for one in &aside {
            assert_eq!(one.account.as_deref(), Some(USER));
            assert!(one.path.is_dir() && one.at <= now());
        }
        let later = create_full(&sources, &td.path().join("later.tar.zst")).unwrap();
        assert_eq!(later.files, first.files);
        // What a restore was killed with is all there is of the account.
        let user = mail.join(DOMAIN).join("user");
        fs::rename(user.join("Maildir"), user.join("Maildir.swapping-old")).unwrap();
        let killed = create_full(&sources, &td.path().join("killed.tar.zst")).unwrap();
        assert_eq!(killed.files, first.files);
    }

    #[test]
    fn the_newest_message_is_known_before_and_after_a_restore() {
        let td = tempfile::tempdir().unwrap();
        let sources = server(&td.path().join("live"));
        let mail = &sources.mail_root;
        let made = now();
        let inbox = crate::maildir::account_maildir(mail, DOMAIN, "user").join("new");
        let date = |name: &str, at: i64| {
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at as u64);
            let file = File::options().write(true).open(inbox.join(name)).unwrap();
            file.set_modified(time).unwrap();
        };
        let first = names(&inbox).remove(0);
        date(&first, made - 86_400);
        // By a clock that was wrong.
        deliver(mail, "wrong");
        let second = names(&inbox).into_iter().find(|name| *name != first);
        date(&second.unwrap(), made + 86_400);
        let out = td.path().join("full.tar.zst");
        create_full(&sources, &out).unwrap();
        let (_, held) = look_for_account(&out, USER, &mut unwatched).unwrap();
        assert_eq!((held.messages, held.newest), (2, Some(made - 86_400)));
        restore_account_from(&out, mail, USER, USER, true, &mut unwatched).unwrap();
        let there = account_in_place(mail, USER).unwrap();
        assert_eq!((there.messages, there.newest), (2, Some(made - 86_400)));
        assert_eq!(
            account_in_place(mail, "nobody@example.test")
                .unwrap()
                .newest,
            None
        );
    }
}
