//! Keeping a folder's index in step with its Maildir.
//!
//! A folder's `new/` and `cur/` directories are shared with other programs:
//! another delivery agent may drop a file in, a script may delete one. The
//! index (the `messages` table) has to notice, without listing a directory of
//! 100,000 files on every command. So each folder row stores the *generation*
//! of both directories, a hash of their size, identity and timestamps, taken
//! when the index was known to match them. While the directories still have
//! that generation, there is nothing to do.
//!
//! # Why no file is ever missed
//!
//! All of rMail's own changes to these directories, in every process, happen
//! while holding the account database's write lock. Only other programs can
//! change them at any moment. A generation is stored in two situations:
//!
//! 1. **After a scan** ([`scan_slice`]). The generation is read *before* the
//!    directories are listed. A file that appears later either changes the
//!    generation, so the next look finds a difference and scans again, or gets
//!    the same timestamp because the file system's clock is coarse. The latter
//!    needs the directory to have changed just before the scan, so a scan
//!    leaves a *recheck* due after [`SETTLE_MS`].
//!
//! 2. **After a change of rMail's own** ([`OwnChange`]): a delivery, APPEND,
//!    COPY, MOVE or expunge. Scanning there would make every delivery cost as
//!    much as the folder is large. Instead the generation is compared with the
//!    stored one before the change and stored again after it, in the
//!    transaction that updates the rows. Another program's file that lands
//!    between those two looks is hidden by the new generation, and nothing
//!    cheap can reveal it. So storing a generation this way always leaves a
//!    recheck due within [`RECHECK_MS`], and later changes never postpone one
//!    that is already due.
//!
//! A recheck lists the directories once, whatever their generation says, the
//! next time anything looks at the folder after it falls due. No further one is
//! needed when a listing at least [`SETTLE_MS`] earlier already saw the same
//! generation: whatever that listing could have missed had arrived by now, and
//! whatever comes from now on gets a later timestamp. Every hidden file is
//! therefore indexed by a later scan, however coarse or equal the timestamps
//! are (up to the 2 seconds of FAT).
//!
//! The timestamps are only compared with each other, never with this machine's
//! clock: the directories may be on a file server whose clock is wrong.
//!
//! When the directories did not match before rMail's own change, the stored
//! generation is left alone, so that the difference is still there for the
//! next look. A crash before the commit does the same: the file is on disk,
//! the old generation is in the database.

use crate::imap_state::{FolderMissing, allocatable_uid, record_expunge, repair_usage};
use crate::maildir::{ensure_maildir, mailbox_dir};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a directory can change again without its timestamps moving. The
/// coarsest file system has steps of 2 seconds (FAT); the rest is a margin.
const SETTLE_MS: i64 = 3_000;
/// How long a file hidden by one of rMail's own changes may stay unnoticed.
/// This also bounds the cost: a busy folder is listed once in this period
/// rather than once per message.
const RECHECK_MS: i64 = 60_000;
/// How long one step of a large import normally holds the write lock, after
/// listing the folder.
const SLICE: Duration = Duration::from_millis(500);
/// The pause between steps. SQLite's busy handler polls at most 100 ms apart,
/// so a waiting delivery always gets a turn.
pub(crate) const SLICE_GAP: Duration = Duration::from_millis(110);

/// What identifies a folder's state: while it is unchanged, so is everything
/// a client can see in the folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderToken {
    pub mailbox_id: String,
    pub uidvalidity: u64,
    pub uidnext: u64,
    pub highest_modseq: u64,
    /// See [`crate::imap_state::Folder::layout`].
    pub layout: u64,
    /// Messages wait for a session to claim `\Recent`.
    pub recent: bool,
}

struct FolderRow {
    id: i64,
    token: FolderToken,
    generations: (i64, i64),
    /// When the directories must be listed again although they look unchanged,
    /// in milliseconds since the epoch; 0 for never.
    recheck_at: i64,
    /// The stored generation has been listed already, at least [`SETTLE_MS`]
    /// before `recheck_at`.
    listed: bool,
}

fn folder_row(conn: &Connection, name: &str) -> Result<Option<FolderRow>> {
    conn.prepare_cached(
        "SELECT id, mailbox_id, uidvalidity, uidnext, highest_modseq, layout,
                new_generation, cur_generation, recheck_at,
                EXISTS(SELECT 1 FROM messages WHERE folder_id = folders.id AND recent != 0),
                listed
         FROM folders WHERE name = ?1",
    )?
    .query_row(params![name], |row| {
        Ok(FolderRow {
            id: row.get(0)?,
            token: FolderToken {
                mailbox_id: row.get(1)?,
                uidvalidity: row.get::<_, i64>(2)? as u64,
                uidnext: row.get::<_, i64>(3)? as u64,
                highest_modseq: row.get::<_, i64>(4)? as u64,
                layout: row.get::<_, i64>(5)? as u64,
                recent: row.get(9)?,
            },
            generations: (row.get(6)?, row.get(7)?),
            recheck_at: row.get(8)?,
            listed: row.get(10)?,
        })
    })
    .optional()
    .map_err(Into::into)
}

/// The generations of `new/` and `cur/`. `None` when a directory is missing:
/// it is not created here, because without the write lock this may be a folder
/// that is just being renamed.
fn generations(dir: &Path) -> Result<Option<(i64, i64)>> {
    let both = || -> std::io::Result<_> {
        Ok((
            directory_generation(&dir.join("new"))?,
            directory_generation(&dir.join("cur"))?,
        ))
    };
    match both() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        result => Ok(Some(result?)),
    }
}

fn directory_generation(path: &Path) -> std::io::Result<i64> {
    use std::hash::{Hash, Hasher};

    let metadata = fs::metadata(path)?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    #[cfg(test)]
    if let Some(stamp) = hooks::coarse_stamp(&metadata) {
        stamp.hash(&mut hasher);
        return Ok(hasher.finish() as i64);
    }
    metadata.len().hash(&mut hasher);
    metadata.modified()?.hash(&mut hasher);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.ino().hash(&mut hasher);
        metadata.ctime().hash(&mut hasher);
        metadata.ctime_nsec().hash(&mut hasher);
    }
    Ok(hasher.finish() as i64)
}

fn millis(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn now_ms() -> i64 {
    let now = millis(SystemTime::now());
    #[cfg(test)]
    let now = now + hooks::clock_offset_ms();
    now
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Nothing,
    /// The generation matches, but may hide a file: list the directories.
    Recheck,
    /// Another program changed the directories.
    Scan,
}

fn need(row: &FolderRow, generations: Option<(i64, i64)>, now: i64) -> Need {
    if Some(row.generations) != generations {
        Need::Scan
    } else if row.recheck_at != 0
        // A recheck further away than one is ever scheduled means that the
        // clock was set back.
        && (now >= row.recheck_at || row.recheck_at > now.saturating_add(RECHECK_MS))
    {
        Need::Recheck
    } else {
        Need::Nothing
    }
}

/// Bring the index of folder `name` in step with its directories.
///
/// Costs two `stat` calls and one query when nothing changed. Must be called
/// outside a transaction: it takes the write lock itself, for at most about
/// [`SLICE`] at a time, so importing a large folder does not starve deliveries.
pub(crate) fn reconcile_folder(
    conn: &Connection,
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    name: &str,
) -> Result<()> {
    reconcile_in_slices(
        conn,
        &mailbox_dir(maildir_root, domain, localpart, name)?,
        name,
        SLICE,
    )
}

fn reconcile_in_slices(conn: &Connection, dir: &Path, name: &str, slice: Duration) -> Result<()> {
    let row = folder_row(conn, name)?.ok_or(FolderMissing)?;
    if need(&row, generations(dir)?, now_ms()) == Need::Nothing {
        return Ok(());
    }
    import_new_files(conn, dir, name, slice)?;
    loop {
        // Listed and compared under the write lock: otherwise a delivery
        // committed between listing the files and reading the rows would look
        // like a row without a file, and its message would be expunged.
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let done = scan_slice(&tx, dir, name, slice)?;
        tx.commit()?;
        if done {
            return Ok(());
        }
        std::thread::sleep(SLICE_GAP);
    }
}

/// Index files without a row in steps, before the scan that completes the
/// index. That scan could do it too, but would list the folder in every step.
///
/// The listing is made without the write lock, so it only says what to look
/// at: under the lock, each step checks that the file is still there and has
/// no row. Whatever this misses is left to the scan, because the generation
/// is not stored here.
///
/// It reads every file's metadata as well, so that reading it again under the
/// lock, to compare the sizes, does not wait for a slow disk.
fn import_new_files(conn: &Connection, dir: &Path, name: &str, slice: Duration) -> Result<()> {
    let row = folder_row(conn, name)?.ok_or(FolderMissing)?;
    let known = conn
        .prepare("SELECT filename FROM messages WHERE folder_id = ?1")?
        .query_map(params![row.id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<HashSet<_>>>()?;
    let mut files = Vec::new();
    for subdir in ["new", "cur"] {
        for entry in fs::read_dir(dir.join(subdir)).into_iter().flatten() {
            let entry = entry?;
            let filename = entry.file_name().to_string_lossy().into_owned();
            if entry.metadata().is_ok_and(|metadata| metadata.is_file())
                && !known.contains(&filename)
            {
                files.push((filename, subdir, entry.path()));
            }
        }
    }
    drop(known);
    // Messages get their UIDs in filename order.
    files.sort();
    let mut files = files.iter();
    while files.len() > 0 {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        // Deleted or renamed meanwhile: the scan reports it.
        let Some(row) = folder_row(&tx, name)? else {
            break;
        };
        let mut progress = Progress::new(&row, slice);
        for (filename, subdir, path) in files.by_ref() {
            insert_file(&tx, row.id, filename, subdir, path, &mut progress)?;
            if progress.is_due() {
                break;
            }
        }
        progress.save(&tx, row.id)?;
        tx.commit()?;
        hooks::at("import:step");
        if files.len() > 0 {
            std::thread::sleep(SLICE_GAP);
        }
    }
    Ok(())
}

/// Give a message file its row, unless it is gone or already has one.
fn insert_file(
    tx: &Transaction<'_>,
    folder_id: i64,
    filename: &str,
    subdir: &str,
    path: &Path,
    progress: &mut Progress,
) -> Result<()> {
    // Gone again already: the directory changed after its generation was
    // read, so there will be another scan.
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    let internaldate = metadata.modified().map_or(0, millis) / 1_000;
    allocatable_uid(progress.uidnext)?;
    let modseq = progress.next_modseq();
    let inserted = tx
        .prepare_cached(
            "INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate, save_date, modseq, recent)
             VALUES(?1, ?2, ?3, ?4, '[]', ?5, ?6, ?6, ?7, ?8)
             ON CONFLICT(folder_id, filename) DO NOTHING",
        )?
        .execute(params![
            folder_id,
            filename,
            subdir,
            progress.uidnext,
            metadata.len() as i64,
            internaldate,
            modseq,
            i64::from(subdir == "new")
        ])?;
    if inserted > 0 {
        progress.uidnext = progress.uidnext.saturating_add(1);
        progress.modseq = modseq;
    }
    Ok(())
}

struct Known {
    uid: u64,
    subdir: String,
    size: i64,
    /// Where the file is now.
    found: Option<&'static str>,
}

/// The folder's counters during one step, written back once at its end.
struct Progress {
    uidnext: i64,
    modseq: i64,
    layout: i64,
    deadline: Instant,
}

impl Progress {
    fn new(row: &FolderRow, slice: Duration) -> Self {
        Self {
            uidnext: row.token.uidnext as i64,
            modseq: row.token.highest_modseq as i64,
            layout: row.token.layout as i64,
            deadline: Instant::now() + slice,
        }
    }

    fn next_modseq(&self) -> i64 {
        self.modseq.saturating_add(1).max(2)
    }

    fn is_due(&self) -> bool {
        Instant::now() >= self.deadline
    }

    fn save(&self, tx: &Transaction<'_>, folder_id: i64) -> Result<()> {
        tx.execute(
            "UPDATE folders SET uidnext = ?1, highest_modseq = ?2, layout = ?3 WHERE id = ?4",
            params![self.uidnext, self.modseq, self.layout, folder_id],
        )?;
        Ok(())
    }
}

/// Compare the directories with the rows once, and apply the differences for
/// about `slice`. Returns whether the index is complete; when it is, the
/// directories' generation from before the listing is stored with it.
fn scan_slice(tx: &Transaction<'_>, dir: &Path, name: &str, slice: Duration) -> Result<bool> {
    let row = folder_row(tx, name)?.ok_or(FolderMissing)?;
    ensure_maildir(dir)?;
    // The clock and the generation are read before the listing: see the
    // module documentation.
    let now = now_ms();
    let seen = generations(dir)?.context("the mailbox directory is gone")?;
    let need = need(&row, Some(seen), now);
    if need == Need::Nothing {
        // Another session scanned while this one waited for the lock.
        return Ok(true);
    }
    hooks::at("scan:stamped");

    let started = Instant::now();
    let mut known = HashMap::new();
    {
        let mut statement =
            tx.prepare("SELECT filename, uid, subdir, size FROM messages WHERE folder_id = ?1")?;
        let mut rows = statement.query(params![row.id])?;
        while let Some(row) = rows.next()? {
            known.insert(
                row.get::<_, String>(0)?,
                Known {
                    uid: row.get::<_, i64>(1)? as u64,
                    subdir: row.get(2)?,
                    size: row.get(3)?,
                    found: None,
                },
            );
        }
    }
    // Sorted, so that messages get their UIDs in filename order.
    let mut added: BTreeMap<String, (&'static str, PathBuf)> = BTreeMap::new();
    // `cur` second: a file another program moves from `new` to `cur`
    // meanwhile is then seen at least once, and its last place counts.
    for subdir in ["new", "cur"] {
        for entry in fs::read_dir(dir.join(subdir))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let filename = entry.file_name().to_string_lossy().into_owned();
            match known.get_mut(&filename) {
                Some(known) => known.found = Some(subdir),
                None => {
                    added.insert(filename, (subdir, entry.path()));
                }
            }
        }
    }
    hooks::at("scan:listed");

    // On a slow or busy machine the listing alone can take longer than the
    // step. Applying for at least twice as long keeps most of the time useful;
    // the cap stays well below the 5 seconds a writer waits for the lock.
    let slice = slice.max((started.elapsed() * 2).min(slice * 4));
    let mut progress = Progress::new(&row, slice);
    let complete = apply_differences(tx, dir, row.id, &known, &added, &mut progress)?;
    progress.save(tx, row.id)?;
    if !complete {
        return Ok(false);
    }
    if need == Need::Scan {
        repair_usage(tx)?;
        crate::folder_view::repair_totals(tx, Some(row.id))?;
    }
    let (recheck_at, listed) = match need {
        Need::Scan => (now + SETTLE_MS, true),
        // This listing confirms an earlier one. Not when the clock was set
        // back, as nothing tells then how long ago that was.
        Need::Recheck if row.listed && now >= row.recheck_at => (0, false),
        // rMail itself changed the folder and may be busy in it. Rechecking
        // as soon as possible would list the folder every few seconds.
        _ => (now + RECHECK_MS, true),
    };
    tx.execute(
        "UPDATE folders
         SET new_generation = ?1, cur_generation = ?2, recheck_at = ?3, listed = ?4,
             reconcile_count = reconcile_count + 1
         WHERE id = ?5",
        params![seen.0, seen.1, recheck_at, listed, row.id],
    )?;
    Ok(true)
}

fn apply_differences(
    tx: &Transaction<'_>,
    dir: &Path,
    folder_id: i64,
    known: &HashMap<String, Known>,
    added: &BTreeMap<String, (&'static str, PathBuf)>,
    progress: &mut Progress,
) -> Result<bool> {
    let mut relocate = tx
        .prepare_cached("UPDATE messages SET subdir = ?1 WHERE folder_id = ?2 AND filename = ?3")?;
    // One step of the layout counter is enough for any number of changes in
    // this transaction.
    let layout = progress.layout.wrapping_add(1);
    for (filename, message) in known {
        // A listing can miss a file that is renamed while it runs, so a
        // message is only gone when its file is in neither directory.
        let found = message.found.or_else(|| {
            ["new", "cur"]
                .into_iter()
                .find(|subdir| fs::symlink_metadata(dir.join(subdir).join(filename)).is_ok())
        });
        match found {
            Some(subdir) if subdir == message.subdir => continue,
            Some(subdir) => {
                relocate.execute(params![subdir, folder_id, filename])?;
                progress.layout = layout;
            }
            None => {
                let modseq = progress.next_modseq();
                progress.modseq = modseq;
                record_expunge(tx, folder_id, message.uid, modseq as u64)?;
                tx.prepare_cached("DELETE FROM messages WHERE folder_id = ?1 AND uid = ?2")?
                    .execute(params![folder_id, message.uid as i64])?;
            }
        }
        if progress.is_due() {
            return Ok(false);
        }
    }

    for (filename, (subdir, path)) in added {
        insert_file(tx, folder_id, filename, subdir, path, progress)?;
        if progress.is_due() {
            return Ok(false);
        }
    }

    // Another program may have replaced a file under the same name, for
    // example to add a header. Looked at in rechecks too: one of rMail's own
    // changes can hide this like it can hide a new file.
    let mut resize =
        tx.prepare_cached("UPDATE messages SET size = ?1 WHERE folder_id = ?2 AND filename = ?3")?;
    for (filename, message) in known {
        let Some(subdir) = message.found else {
            continue;
        };
        if let Ok(metadata) = fs::symlink_metadata(dir.join(subdir).join(filename))
            && metadata.len() as i64 != message.size
        {
            resize.execute(params![metadata.len() as i64, folder_id, filename])?;
            progress.layout = layout;
        }
    }
    Ok(true)
}

/// A change rMail makes to a folder's files itself, inside a transaction that
/// holds the write lock. It keeps the stored generation current without a
/// scan; see the module documentation for why that loses nothing.
#[must_use = "record the change once the files are in place"]
pub(crate) struct OwnChange {
    folder_id: i64,
    dir: PathBuf,
    /// The index matched the directories before the change.
    indexed: bool,
}

impl OwnChange {
    /// Call after taking the write lock, before touching a file.
    pub(crate) fn begin(tx: &Connection, dir: &Path, folder_id: i64) -> Result<Self> {
        let stored = tx
            .prepare_cached("SELECT new_generation, cur_generation FROM folders WHERE id = ?1")?
            .query_row(params![folder_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let indexed = generations(dir)? == Some(stored);
        hooks::at("change:begun");
        Ok(Self {
            folder_id,
            dir: dir.to_path_buf(),
            indexed,
        })
    }

    /// Call after the last file change, before the commit.
    pub(crate) fn record(self, tx: &Connection) -> Result<()> {
        hooks::at("change:made");
        if self.indexed
            && let Some((new, cur)) = generations(&self.dir)?
        {
            let now = now_ms();
            // An earlier recheck stands: a steady stream of deliveries must
            // not keep putting it off.
            tx.prepare_cached(
                "UPDATE folders
                 SET new_generation = ?1, cur_generation = ?2, listed = 0,
                     recheck_at = CASE WHEN recheck_at = 0 THEN ?3 ELSE MIN(recheck_at, ?3) END
                 WHERE id = ?4",
            )?
            .execute(params![new, cur, now + RECHECK_MS, self.folder_id])?;
        }
        hooks::at("change:recorded");
        Ok(())
    }
}

/// The folder's token, if the index is known to match the directories. `None`
/// means the folder has to be loaded to tell what it holds.
///
/// This is what idle sessions poll: it reads one row and two directories'
/// metadata, and never takes the write lock.
pub fn current_token(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    mailbox: &str,
) -> Result<Option<FolderToken>> {
    let name = crate::maildir::normalize_mailbox_name(mailbox)?;
    let dir = mailbox_dir(maildir_root, domain, localpart, &name)?;
    let conn = crate::imap_state::open_account(maildir_root, domain, localpart)?;
    let Some(row) = folder_row(&conn, &name)? else {
        return Ok(None);
    };
    if need(&row, generations(&dir)?, now_ms()) != Need::Nothing {
        return Ok(None);
    }
    Ok(Some(row.token))
}

/// Whether messages in the folder wait for a session to claim `\Recent`.
pub(crate) fn has_recent(conn: &Connection, folder_id: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM messages WHERE folder_id = ?1 AND recent != 0 LIMIT 1")?
        .exists(params![folder_id])?)
}

/// Interruption points for tests: what another program does, or a crash, at
/// the worst possible moment.
#[cfg(not(test))]
pub(crate) mod hooks {
    #[inline(always)]
    pub(crate) fn at(_point: &str) {}
}

#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::{Cell, RefCell};

    type Hook = Box<dyn FnMut(&str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static COARSE: Cell<bool> = const { Cell::new(false) };
        static CLOCK_OFFSET_MS: Cell<i64> = const { Cell::new(0) };
    }

    pub(crate) fn at(point: &str) {
        // Taken out while it runs, so a hook may use the mail store itself.
        let hook = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point);
            HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    pub(crate) fn set(hook: impl FnMut(&str) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    /// Pretend that directories have 2-second timestamps and nothing else to
    /// tell their states apart, as on FAT.
    pub(crate) fn use_coarse_stamps() {
        COARSE.with(|coarse| coarse.set(true));
    }

    pub(crate) fn coarse_stamp(metadata: &std::fs::Metadata) -> Option<i64> {
        use std::os::unix::fs::MetadataExt;
        COARSE
            .with(Cell::get)
            .then(|| metadata.mtime().max(metadata.ctime()) / 2 * 2)
    }

    pub(crate) fn advance_clock_ms(by: i64) {
        CLOCK_OFFSET_MS.with(|offset| offset.set(offset.get() + by));
    }

    pub(crate) fn clock_offset_ms() -> i64 {
        CLOCK_OFFSET_MS.with(Cell::get)
    }
}

#[cfg(test)]
#[path = "folder_sync_tests.rs"]
pub(crate) mod tests;
