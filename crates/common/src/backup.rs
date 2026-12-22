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
//! - A restore refuses to write over existing data unless forced, and then
//!   moves what is there aside (`<path>.before-restore-<time>`) instead of
//!   deleting it. A restore that fails puts it back. Archive paths are
//!   checked, so an archive cannot write outside its targets.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::replace_dir::{self, Replacement};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const MANIFEST: &str = "rmail-backup.json";
const FORMAT: u32 = 1;
/// What a restore adds to the name of what it replaces, followed by the time.
const ASIDE: &str = ".before-restore-";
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
}

type Archive = tar::Builder<zstd::stream::write::Encoder<'static, File>>;
type Reader = Box<dyn Read>;

/// zstd level 3: about gzip's ratio or better, several times faster.
const ZSTD_LEVEL: i32 = 3;

/// Whether `path` is a SQLite database (by its header).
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
    scratch: &Path,
    summary: &mut Summary,
) -> Result<()> {
    let source = if is_sqlite(path) {
        snapshot(path, scratch)?
    } else {
        path.to_path_buf()
    };
    let file = File::open(&source).with_context(|| format!("reading {}", path.display()))?;
    let metadata = file.metadata()?;
    let mut header = tar::Header::new_gnu();
    header.set_metadata(&fs::metadata(path).unwrap_or(metadata.clone()));
    header.set_size(metadata.len());
    // A file still being written to (a log) may have grown since: anything past
    // the size in its header would garble the rest of the archive.
    archive
        .append_data(&mut header, name, file.take(metadata.len()))
        .with_context(|| format!("archiving {}", path.display()))?;
    if source != path {
        let _ = fs::remove_file(&source);
    }
    summary.files += 1;
    summary.bytes += metadata.len();
    Ok(())
}

/// Add the tree under `dir` as `prefix/...`.
fn add_tree(
    archive: &mut Archive,
    dir: &Path,
    prefix: &Path,
    scratch: &Path,
    summary: &mut Summary,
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
        let path = entry.path();
        let target = prefix.join(text);
        // Nor an account that is being restored: `mail/<domain>/<user>/…`,
        // only there, because users choose names further down.
        let restoring =
            prefix.components().count() == 3 && replace_dir::is_unfinished(text) && kind.is_dir();
        if path == scratch || restoring {
            continue;
        }
        if kind.is_dir() {
            add_tree(archive, &path, &target, scratch, summary)?;
        } else if kind.is_file() {
            // A message moved or expunged while the backup ran is skipped.
            match add_file(archive, &path, &target, scratch, summary) {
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
/// directory beside it, which are removed whatever happens.
fn write_archive(
    out: &Path,
    fill: impl FnOnce(&mut Archive, &Path) -> Result<Summary>,
) -> Result<Summary> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let partial = out.with_extension("partial");
    let scratch = parent.join(format!(".rmail-backup-{:016x}", rand::random::<u64>()));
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
    let result = (|| {
        let file =
            File::create(&partial).with_context(|| format!("creating {}", partial.display()))?;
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
        let summary = fill(&mut archive, &scratch)?;
        archive.into_inner()?.finish()?.sync_all()?;
        fs::rename(&partial, out)?;
        Ok(summary)
    })();
    let _ = fs::remove_dir_all(&scratch);
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Back up the whole server to `out`.
pub fn create_full(sources: &Sources, out: &Path) -> Result<Summary> {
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
    write_archive(out, |archive, scratch| {
        let mut summary = Summary::default();
        add_manifest(archive, &manifest)?;
        if let (Some(config), Some(name)) = (&sources.config, &manifest.config_name) {
            add_file(
                archive,
                config,
                &Path::new("config").join(name),
                scratch,
                &mut summary,
            )?;
        }
        add_file(
            archive,
            &sources.db,
            Path::new("db/accounts.sqlite"),
            scratch,
            &mut summary,
        )?;
        // The index is the file's position in the configuration, so a
        // missing or unreadable file leaves a gap rather than shifting others.
        for (index, path) in sources.tls.iter().enumerate() {
            if path.is_file() && File::open(path).is_ok() {
                add_file(
                    archive,
                    path,
                    &Path::new("tls").join(index.to_string()),
                    scratch,
                    &mut summary,
                )?;
            }
        }
        add_tree(
            archive,
            &sources.mail_root,
            Path::new("mail"),
            scratch,
            &mut summary,
        )?;
        Ok(summary)
    })
}

fn account_dir(mail_root: &Path, address: &str) -> Result<PathBuf> {
    let address = crate::domain::canonicalize_mailbox_address(address)?.to_ascii_lowercase();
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
        account: Some(address.to_ascii_lowercase()),
        config_name: None,
        tls: Vec::new(),
    };
    write_archive(out, |archive, scratch| {
        let mut summary = Summary::default();
        add_manifest(archive, &manifest)?;
        add_tree(archive, &dir, Path::new("account"), scratch, &mut summary)?;
        Ok(summary)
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

/// Whether `path` is a file, or a directory with something in it.
fn is_present(path: &Path) -> Result<bool> {
    if path.is_dir() {
        Ok(fs::read_dir(path)?.next().is_some())
    } else {
        Ok(path.exists())
    }
}

fn refuse_if_present(path: &Path) -> Result<()> {
    if is_present(path)? {
        bail!(
            "{} already has data; restore with --force to move it aside first",
            path.display()
        );
    }
    Ok(())
}

/// What a full restore moved out of the way.
#[derive(Default)]
struct MovedAside {
    /// Where each was, and is now.
    moves: Vec<(PathBuf, PathBuf)>,
}

impl MovedAside {
    fn add(&mut self, path: &Path, stamp: i64) -> Result<()> {
        let aside = replace_dir::unused(path, &format!("{ASIDE}{stamp}"));
        fs::rename(path, &aside).with_context(|| format!("moving {} aside", path.display()))?;
        self.moves.push((path.to_path_buf(), aside));
        Ok(())
    }

    /// Put everything back. What the restore wrote in its place is kept under
    /// another name, since something else may have written there too.
    fn undo(self, stamp: i64) -> Result<()> {
        for (path, aside) in self.moves {
            if path.exists() {
                fs::rename(
                    &path,
                    replace_dir::unused(&path, &format!(".failed-restore-{stamp}")),
                )?;
            }
            fs::rename(&aside, &path).with_context(|| {
                format!("moving {} back to {}", aside.display(), path.display())
            })?;
        }
        Ok(())
    }
}

fn unpack(entry: &mut tar::Entry<'_, Reader>, target: &Path, summary: &mut Summary) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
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
    // Never into a file that is there: a service that is still running could
    // have created and opened it.
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(target)
        .with_context(|| format!("creating {}", target.display()))?;
    let bytes = std::io::copy(entry, &mut file)?;
    file.flush()?;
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
/// next to the database, as [`Summary::set_aside`] says. If the restore
/// fails, the data that was moved aside is put back.
pub fn restore_full(archive_path: &Path, targets: &Sources, force: bool) -> Result<Summary> {
    let manifest = read_manifest(archive_path)?;
    if manifest.kind != "full" {
        bail!(
            "this is a backup of {}; restore it as an account",
            manifest.account.unwrap_or_default()
        );
    }
    if !force {
        refuse_if_present(&targets.db)?;
        refuse_if_present(&targets.mail_root)?;
    }
    let stamp = now();
    let mut aside = MovedAside::default();
    let restored = replace_all(archive_path, targets, &manifest, stamp, &mut aside);
    if restored.is_err() {
        aside
            .undo(stamp)
            .context("the restore failed, and so did putting the old data back")?;
    }
    restored
}

fn replace_all(
    archive_path: &Path,
    targets: &Sources,
    manifest: &Manifest,
    stamp: i64,
    aside: &mut MovedAside,
) -> Result<Summary> {
    if targets.db.exists() {
        aside.add(&targets.db, stamp)?;
    }
    // SQLite side files left by a crash would be replayed into the restored
    // database: they go aside too, with or without one.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = targets.db.as_os_str().to_owned();
        side.push(suffix);
        let side = PathBuf::from(side);
        if side.exists() {
            aside.add(&side, stamp)?;
        }
    }
    if is_present(&targets.mail_root)? {
        aside.add(&targets.mail_root, stamp)?;
    }
    fs::create_dir_all(&targets.mail_root)?;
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
        let target = match top.as_str() {
            MANIFEST => continue,
            "db" if rest == Path::new("accounts.sqlite") => targets.db.clone(),
            "mail" if !rest.as_os_str().is_empty() => targets.mail_root.join(&rest),
            // A configuration in place is never replaced: it names the
            // paths being restored to. The backup's goes beside it.
            "config" => match &targets.config {
                Some(config) if !config.exists() => config.clone(),
                Some(config) => {
                    let mut beside = config.as_os_str().to_owned();
                    beside.push(".from-backup");
                    let beside = PathBuf::from(beside);
                    // From an earlier restore.
                    if beside.exists() {
                        fs::remove_file(&beside)?;
                    }
                    beside
                }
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
                // Certificates in place are kept.
                if original.exists() {
                    continue;
                }
                original
            }
            _ => continue,
        };
        match unpack(&mut entry, &target, &mut summary) {
            Err(error) if matches!(top.as_str(), "config" | "tls") && not_writable(&error) => {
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
                unpack(&mut entry, &instead, &mut summary)?;
                summary.set_aside.push((target, instead));
            }
            unpacked => unpacked?,
        }
    }
    if targets.db.exists() {
        File::open(&targets.db)?.sync_all()?;
    }
    replace_dir::sync_tree(&targets.mail_root)?;
    Ok(summary)
}

/// What an account restore did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredAccount {
    pub summary: Summary,
    /// Where the account's previous data is now, if there was any.
    pub moved_aside: Vec<PathBuf>,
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
) -> Result<RestoredAccount> {
    let manifest = read_manifest(archive_path)?;
    if manifest.kind != "account" {
        bail!("this is a full backup; restore it with restore_full");
    }
    let address = address
        .map(str::to_string)
        .or(manifest.account.clone())
        .context("the backup names no account")?;
    let dir = account_dir(mail_root, &address)?;
    if !force {
        refuse_if_present(&dir)?;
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
        let Ok(rest) = path.strip_prefix("account") else {
            continue;
        };
        if rest.as_os_str().is_empty() {
            continue;
        }
        unpack(&mut entry, &replacement.path().join(rest), &mut summary)?;
    }
    let aside = format!("{ASIDE}{}", now());
    let moved_aside = replacement.finish(force.then_some(&aside))?;
    Ok(RestoredAccount {
        summary,
        moved_aside,
    })
}

/// A dated full backup in `dir` (`rmail-YYYYMMDD-HHMMSS.tar.zst`), keeping
/// the newest `keep` of them.
pub fn create_in_dir(sources: &Sources, dir: &Path, keep: usize) -> Result<(PathBuf, Summary)> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = format!(
        "rmail-{}.tar.zst",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    let out = dir.join(name);
    let summary = create_full(sources, &out)?;
    let mut existing: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("rmail-") && n.ends_with(".tar.zst"))
        })
        .collect();
    existing.sort();
    if keep > 0 && existing.len() > keep {
        for old in &existing[..existing.len() - keep] {
            let _ = fs::remove_file(old);
        }
    }
    Ok((out, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap_state;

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
        let aside = fs::read_dir(&target_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".before-restore-"))
            .count();
        assert_eq!(
            aside, 3,
            "the database, its stale WAL and the mail root, moved aside"
        );
        assert!(!PathBuf::from(&wal).exists());
        assert_eq!(
            fs::read_to_string(targets.config.as_ref().unwrap()).unwrap(),
            "# this server's own\n",
            "the configuration in place is kept"
        );
        assert!(target_root.join("rmail.toml.from-backup").exists());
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
        assert!(crate::db::mailbox_exists(&targets.db, "user@example.test").unwrap());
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
        let mut summary = Summary::default();
        for (path, name) in [(Path::new("/proc/self/status"), "grown"), (&after, "after")] {
            add_file(&mut archive, path, Path::new(name), td.path(), &mut summary).unwrap();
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
        let (made, _) = create_in_dir(&sources, &dir, 2).unwrap();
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
    }
}
