use anyhow::{Context, Result};
use moka::sync::Cache;
use once_cell::sync::Lazy;
use r2d2::{Pool, PooledConnection};
use r2d2_sqlite::SqliteConnectionManager;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_DATABASE_POOLS: u64 = 1_024;
const MAX_CONNECTIONS_PER_DATABASE: u32 = 8;
/// How long to wait for another writer.
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

fn busy_timeout() -> Duration {
    // Tests normally wait longer: they run many processes at once, on machines
    // where a single sync can take most of a minute.
    #[cfg(test)]
    return std::env::var("RMAIL_TEST_BUSY_MS")
        .ok()
        .and_then(|milliseconds| milliseconds.parse().ok())
        .map_or(Duration::from_secs(90), Duration::from_millis);
    #[cfg(not(test))]
    BUSY_TIMEOUT
}

type SqlitePool = Pool<SqliteConnectionManager>;
pub type SqliteConnection = PooledConnection<SqliteConnectionManager>;

static POOLS: Lazy<Cache<PathBuf, SqlitePool>> = Lazy::new(|| {
    Cache::builder()
        .max_capacity(MAX_DATABASE_POOLS)
        .time_to_idle(Duration::from_secs(15 * 60))
        .build()
});

/// A larger page cache for a connection while it goes through much of the
/// database, and memory instead of files for what is sorted meanwhile.
pub(crate) struct LargeCache<'a>(&'a rusqlite::Connection);

impl<'a> LargeCache<'a> {
    pub(crate) fn new(connection: &'a rusqlite::Connection, kib: i64) -> Result<Self> {
        let cache = Self(connection);
        // Pages are cached only as they are read: this alone costs nothing.
        connection.execute_batch(&format!(
            "PRAGMA cache_size = -{kib}; PRAGMA temp_store = MEMORY;"
        ))?;
        Ok(cache)
    }
}

impl Drop for LargeCache<'_> {
    fn drop(&mut self) {
        // Nothing may use a database that was replaced (see `state_indexes`),
        // and its connection is not used again.
        if file_replaced(self.0) {
            return;
        }
        // SQLite's defaults. These fail only for a connection that is of no use.
        let _ = self
            .0
            .execute_batch("PRAGMA cache_size = -2000; PRAGMA temp_store = DEFAULT;");
    }
}

/// Every connection to a database is in use and none became free in time.
#[derive(Debug)]
pub struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the database is busy")
    }
}

impl std::error::Error for Busy {}

/// Whether something failed only because a database was in use for longer than
/// anyone waits for it. Nothing is known then about what was asked for: it is
/// neither missing nor wrong, and the same request works a little later. Every
/// service has its own answer for that, and must not give another one.
pub fn is_busy(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<Busy>()
            || cause
                .downcast_ref::<rusqlite::Error>()
                .is_some_and(is_locked)
    })
}

/// [`is_busy`] for an error that comes from SQLite itself. "locking protocol"
/// is one: SQLite says that when others kept it from the log for ten seconds.
pub fn is_locked(error: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked, FileLockingProtocolFailed};
    matches!(
        error.sqlite_error_code(),
        Some(DatabaseBusy | DatabaseLocked | FileLockingProtocolFailed)
    )
}

/// Run `make`, which creates and updates tables, each only if that is needed.
///
/// When all is there nothing is written, so that nobody who writes to the
/// database at the time is waited for. Otherwise `make` looks and works in one
/// transaction that has the write lock from its beginning: of several
/// processes that start at once, one does the work, and the others find it
/// done. Part of the caller's transaction, if there is one.
pub(crate) fn complete_schema(
    conn: &rusqlite::Connection,
    make: impl Fn(&rusqlite::Connection) -> Result<()>,
) -> Result<()> {
    if !conn.is_autocommit() {
        return make(conn);
    }
    conn.execute_batch("PRAGMA query_only = ON")?;
    let looked = make(conn);
    conn.execute_batch("PRAGMA query_only = OFF")?;
    match looked {
        Err(error) if is_read_only(&error) => {}
        looked => return looked,
    }
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    make(&tx)?;
    Ok(tx.commit()?)
}

fn is_read_only(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code)
        == Some(rusqlite::ErrorCode::ReadOnly)
}

/// How long to wait for a database with something that can be left out.
const BRIEF_WAIT: Duration = Duration::from_millis(500);

/// A connection for what is worth having but not worth waiting for: it fails
/// soon when the database is busy (see [`is_busy`]).
pub struct Brief(SqliteConnection);

impl Brief {
    pub fn new(connection: SqliteConnection) -> Result<Self> {
        connection.busy_timeout(BRIEF_WAIT)?;
        Ok(Self(connection))
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::new(connection_within(path, BRIEF_WAIT)?)
    }
}

impl std::ops::Deref for Brief {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for Brief {
    fn drop(&mut self) {
        // The next one to borrow the connection waits as usual.
        let _ = self.0.busy_timeout(busy_timeout());
    }
}

/// Borrow a SQLite connection from the bounded pool associated with `path`.
///
/// Pools are evicted after inactivity and every connection gets consistent
/// contention, integrity, and durability settings when it is created.
pub fn connection(path: &Path) -> Result<SqliteConnection> {
    connection_within(path, busy_timeout())
}

fn connection_within(path: &Path, wait: Duration) -> Result<SqliteConnection> {
    let started = Instant::now();
    let result = connection_inner(path, wait);
    crate::metrics::observe_database_wait_duration(started.elapsed());
    result
}

fn connection_inner(path: &Path, wait: Duration) -> Result<SqliteConnection> {
    let path = absolute_path(path)?;
    loop {
        let pool = POOLS
            .try_get_with(path.clone(), || build_pool(&path))
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let connection = pool.get_timeout(wait).map_err(|error| {
            // With as many as there may be, only a free one was missing.
            // Otherwise the file could not be opened.
            let error = match pool.state().connections >= MAX_CONNECTIONS_PER_DATABASE {
                true => anyhow::Error::new(Busy),
                false => error.into(),
            };
            error.context("waiting for a SQLite connection")
        })?;
        if !file_replaced(&connection) {
            return Ok(connection);
        }
        // The database was deleted or moved aside, for example by restoring a
        // backup. This connection still writes to the old file, so the whole
        // pool goes and the next one opens what is there now.
        POOLS.invalidate(&path);
    }
}

/// How many connections to `path` are in use.
#[cfg(test)]
pub(crate) fn in_use(path: &Path) -> u32 {
    POOLS.get(path).map_or(0, |pool| {
        let state = pool.state();
        state.connections - state.idle_connections
    })
}

/// Whether the file the connection has open is no longer the one at its path.
pub fn file_replaced(connection: &rusqlite::Connection) -> bool {
    let mut moved: std::ffi::c_int = 0;
    // SAFETY: the handle is valid while `connection` is borrowed, and this
    // file control writes one int through the pointer.
    let result = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            connection.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&raw mut moved).cast(),
        )
    };
    result == rusqlite::ffi::SQLITE_OK && moved != 0
}

fn build_pool(path: &Path) -> Result<SqlitePool> {
    let file = path.to_path_buf();
    let manager = SqliteConnectionManager::file(path).with_init(move |connection| {
        // Every database here holds mail, credentials or metadata.
        crate::db::restrict_permissions_or_warn(&file);
        connection.busy_timeout(busy_timeout())?;
        // Not `pragma_update`: it looks the name up first, which reads the
        // file. With a damaged or locked database the pool would then retry
        // until its timeout, instead of leaving the error to the first query.
        connection.execute_batch("PRAGMA foreign_keys = ON")?;
        #[cfg(any(test, feature = "count-query-work"))]
        work::count(connection, &file);
        Ok(())
    });
    Pool::builder()
        .max_size(MAX_CONNECTIONS_PER_DATABASE)
        .min_idle(Some(0))
        .connection_timeout(busy_timeout())
        .idle_timeout(Some(Duration::from_secs(5 * 60)))
        .max_lifetime(Some(Duration::from_secs(30 * 60)))
        .build(manager)
        .context("creating SQLite connection pool")
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(std::env::current_dir()
        .context("resolving current directory for SQLite path")?
        .join(path))
}

/// How much work queries do, for tests that check that it does not grow with
/// the mailbox. Unlike the time it takes, that is the same on every machine.
#[cfg(any(test, feature = "count-query-work"))]
pub mod work {
    use super::{Path, PathBuf, absolute_path};
    use std::collections::HashMap;
    use std::ffi::{c_int, c_void};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{LazyLock, Mutex};

    static COUNTERS: LazyLock<Mutex<HashMap<PathBuf, &'static AtomicU64>>> =
        LazyLock::new(Default::default);

    fn counter(path: &Path) -> &'static AtomicU64 {
        COUNTERS
            .lock()
            .unwrap()
            .entry(path.to_path_buf())
            .or_insert_with(|| Box::leak(Box::default()))
    }

    unsafe extern "C" fn step(counter: *mut c_void) -> c_int {
        // SAFETY: `count` registers this with a counter that is never freed.
        unsafe { &*counter.cast::<AtomicU64>() }.fetch_add(1, Ordering::Relaxed);
        0
    }

    pub(super) fn count(connection: &rusqlite::Connection, path: &Path) {
        let counter = std::ptr::from_ref(counter(path)).cast_mut().cast();
        // SAFETY: the handle is valid while `connection` is borrowed.
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(connection.handle(), 1, Some(step), counter);
        }
    }

    /// The loop steps queries on the database at `path` have taken so far:
    /// SQLite reports at least one for each row it looks at.
    pub fn steps(path: &Path) -> u64 {
        counter(&absolute_path(path).unwrap()).load(Ordering::Relaxed)
    }

    /// The steps `run` takes at `path`: the least of three times. The first
    /// also prepares its statements, and one may be when a folder is due to be
    /// listed again (see `folder_sync`), which is not part of the request.
    pub fn least(path: &Path, mut run: impl FnMut()) -> u64 {
        let taken = (0..3).map(|_| {
            let before = steps(path);
            run();
            steps(path) - before
        });
        taken.min().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_work_of_a_query_is_counted() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("work.sqlite");
        let conn = connection(&path).unwrap();
        let run = |sql: &str| {
            let before = work::steps(&path);
            conn.execute_batch(sql).unwrap();
            work::steps(&path) - before
        };
        run("CREATE TABLE t(id INTEGER PRIMARY KEY, value INTEGER);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
             INSERT INTO t SELECT i, i FROM n;");
        assert!(run("SELECT COUNT(*) FROM t WHERE value = 5") >= 1000);
        assert!(run("SELECT value FROM t WHERE id = 5") < 20);
    }

    fn make_value(conn: &rusqlite::Connection) -> Result<()> {
        conn.execute_batch("CREATE TABLE IF NOT EXISTS t(id INTEGER)")?;
        crate::imap_state::add_column_if_missing(conn, "t", "value", "INTEGER")
    }

    #[test]
    fn a_complete_schema_is_left_alone_while_another_writes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("schema.sqlite");
        let conn = connection(&path).unwrap();
        complete_schema(&conn, make_value).unwrap();
        let other = rusqlite::Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        complete_schema(&conn, make_value).unwrap();
        // With something to do, it needs the lock.
        let more = |conn: &rusqlite::Connection| -> Result<()> {
            Ok(conn.execute_batch("CREATE TABLE IF NOT EXISTS more(id INTEGER)")?)
        };
        assert!(is_busy(&complete_schema(&conn, more).unwrap_err()));
        other.execute_batch("COMMIT").unwrap();
        complete_schema(&conn, more).unwrap();
        // The connection can write again, and other errors come through.
        conn.execute_batch("INSERT INTO more VALUES (1)").unwrap();
        let wrong = |conn: &rusqlite::Connection| Ok(conn.execute_batch("nonsense")?);
        assert!(complete_schema(&conn, wrong).is_err());
        conn.execute_batch("INSERT INTO more VALUES (2)").unwrap();
    }

    #[test]
    fn a_schema_that_fails_halfway_is_not_kept() {
        let temp = tempfile::tempdir().unwrap();
        let conn = connection(&temp.path().join("half.sqlite")).unwrap();
        let half = |conn: &rusqlite::Connection| -> Result<()> {
            Ok(conn.execute_batch("CREATE TABLE IF NOT EXISTS t(id INTEGER); nonsense")?)
        };
        assert!(complete_schema(&conn, half).is_err());
        assert!(conn.prepare("SELECT * FROM t").is_err());
    }

    #[test]
    fn a_column_is_added_once_by_all_who_start_at_the_same_time() {
        for _ in 0..20 {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("old.sqlite");
            let old = rusqlite::Connection::open(&path).unwrap();
            old.execute_batch("CREATE TABLE t(id INTEGER)").unwrap();
            let start = std::sync::Barrier::new(6);
            std::thread::scope(|scope| {
                for _ in 0..6 {
                    scope.spawn(|| {
                        let conn = rusqlite::Connection::open(&path).unwrap();
                        conn.busy_timeout(busy_timeout()).unwrap();
                        start.wait();
                        complete_schema(&conn, make_value).unwrap();
                    });
                }
            });
            old.execute_batch("INSERT INTO t(value) VALUES (1)")
                .unwrap();
        }
    }

    #[test]
    fn reuses_a_pool_and_initializes_every_connection() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.sqlite");
        let first = connection(&path).unwrap();
        let foreign_keys: bool = first
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();
        assert!(foreign_keys);
        drop(first);

        let second = connection(&path).unwrap();
        second
            .execute_batch("CREATE TABLE reused(value INTEGER);")
            .unwrap();
        assert_eq!(POOLS.get(&path).unwrap().state().connections, 1);
    }

    #[test]
    fn a_replaced_database_file_is_opened_again() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("replaced.sqlite");
        let value = |sql: &str| -> i64 {
            connection(&path)
                .unwrap()
                .query_row(sql, [], |row| row.get(0))
                .unwrap()
        };
        connection(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t(value INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
        // Another database takes its place, as when a backup is restored.
        let other = temp.path().join("other.sqlite");
        rusqlite::Connection::open(&other)
            .unwrap()
            .execute_batch("CREATE TABLE t(value INTEGER); INSERT INTO t VALUES (2);")
            .unwrap();
        std::fs::rename(&path, temp.path().join("aside.sqlite")).unwrap();
        std::fs::rename(&other, &path).unwrap();
        assert_eq!(value("SELECT value FROM t"), 2);
        // Deleted: a new, empty database.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(value("SELECT COUNT(*) FROM sqlite_master"), 0);
    }

    #[test]
    fn rolled_back_transactions_do_not_leak_across_borrows() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("transactions.sqlite");
        {
            let mut connection = connection(&path).unwrap();
            connection
                .execute_batch("CREATE TABLE values_(value INTEGER);")
                .unwrap();
            let transaction = connection.transaction().unwrap();
            transaction
                .execute("INSERT INTO values_ VALUES (1)", [])
                .unwrap();
        }
        let connection = connection(&path).unwrap();
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM values_", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    /// Have the next one to borrow a connection wait only a moment.
    fn impatient(path: &Path) {
        let connection = connection(path).unwrap();
        connection.busy_timeout(Duration::from_millis(20)).unwrap();
    }

    fn locked(path: &Path, begin: &str) -> rusqlite::Connection {
        let other = rusqlite::Connection::open(path).unwrap();
        other.busy_timeout(Duration::from_secs(60)).unwrap();
        other.execute_batch(begin).unwrap();
        other
    }

    #[test]
    fn a_lock_is_told_apart_from_other_errors() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("locked.sqlite");
        let write = || -> Result<()> {
            connection(&path)?
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS t(value INTEGER UNIQUE); INSERT INTO t VALUES (1)",
                )
                .context("adding a value")
        };
        write().unwrap();
        let error = write().unwrap_err();
        assert!(!is_busy(&error), "there already: {error:#}");
        impatient(&path);
        let other = locked(&path, "BEGIN IMMEDIATE");
        let error = write().unwrap_err();
        assert!(is_busy(&error), "{error:#}");
        assert!(is_busy(&error.context("one more")));
        drop(other);
    }

    #[test]
    fn too_many_at_once_are_busy_and_a_file_that_cannot_be_opened_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("full.sqlite");
        let all: Vec<_> = (0..MAX_CONNECTIONS_PER_DATABASE)
            .map(|_| connection(&path).unwrap())
            .collect();
        let error = Brief::open(&path).err().unwrap();
        assert!(is_busy(&error), "{error:#}");
        drop(all);
        assert!(Brief::open(&path).is_ok());
        // A directory is not a database.
        let error = Brief::open(temp.path()).err().unwrap();
        assert!(!is_busy(&error), "{error:#}");
    }

    #[test]
    fn only_a_brief_connection_waits_briefly() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("brief.sqlite");
        let wait = |connection: &rusqlite::Connection| -> u128 {
            connection
                .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                .unwrap() as u128
        };
        let brief = Brief::open(&path).unwrap();
        assert_eq!(wait(&brief), BRIEF_WAIT.as_millis());
        drop(brief);
        let same = connection(&path).unwrap();
        assert_eq!(POOLS.get(&path).unwrap().state().connections, 1);
        assert_eq!(wait(&same), busy_timeout().as_millis());
    }

    /// Everything that is opened for each request can be opened and read while
    /// someone else writes. These would wait for the whole timeout, and fail.
    #[test]
    fn stores_that_are_ready_are_opened_without_a_write() {
        use crate::{classifier_store, imap_state, resources, search_index, settings, two_factor};
        const USER: &str = "user@example.test";
        let temp = tempfile::tempdir().unwrap();
        let (root, d, l) = (temp.path().join("mail"), "example.test", "user");
        let db = temp.path().join("rmail.db");
        crate::db::init_db(&db).unwrap();
        crate::db::add_mailbox(&db, USER, Some("plain:secret"), None, None).unwrap();
        let (_, password) = two_factor::create_app_password(&db, USER, "Phone").unwrap();
        let read = || {
            let account = imap_state::open_account(&root, d, l).unwrap();
            crate::dav::store::collections(&account, crate::dav::store::Kind::Calendar).unwrap();
            crate::jmap::store::open(&root, d, l).unwrap();
            crate::compose_store::prefs(&root, d, l).unwrap();
            imap_state::list_folder_summaries(&root, d, l).unwrap();
            let store = classifier_store::open_existing(&root, d, l).unwrap();
            classifier_store::prefs(&store.unwrap()).unwrap();
            let store = classifier_store::open_briefly(&root, d, l).unwrap();
            classifier_store::labels(&store.unwrap()).unwrap();
            search_index::SearchIndex::open(&root, d, l).unwrap();
            settings::load_all(&settings::open(&db).unwrap()).unwrap();
            resources::list(&db, None).unwrap();
            crate::acl::shared_with(&db, USER).unwrap();
            crate::dav::share::shared_with(&db, USER).unwrap();
            crate::transport::list_routes(&db).unwrap();
            crate::db::get_mailbox(&db, USER).unwrap().unwrap();
            assert!(two_factor::check_app_password(&db, USER, &password).unwrap());
            assert!(!two_factor::check_app_password(&db, USER, "abcdefghijklmnop").unwrap());
            two_factor::access_stamp(&db, USER).unwrap();
        };
        classifier_store::open_or_create(&root, d, l).unwrap();
        read();
        let writers = [
            db.clone(),
            imap_state::state_db_path(&root, d, l),
            classifier_store::store_path(&root, d, l),
            search_index::index_path(&root, d, l),
        ]
        .map(|path| locked(&path, "BEGIN IMMEDIATE"));
        read();
        drop(writers);
    }

    #[test]
    fn an_account_that_cannot_be_read_is_busy() {
        use crate::imap_state;
        let temp = tempfile::tempdir().unwrap();
        let (root, d, l) = (temp.path(), "example.test", "user");
        imap_state::init_account(root, d, l).unwrap();
        let path = imap_state::state_db_path(root, d, l);
        impatient(&path);
        let other = locked(&path, "BEGIN EXCLUSIVE");
        let error = imap_state::open_account(root, d, l).err().unwrap();
        assert!(is_busy(&error), "{error:#}");
        let listed = imap_state::list_folder_summaries(root, d, l);
        assert!(is_busy(&listed.unwrap_err()));
        drop(other);
        imap_state::open_account(root, d, l).unwrap();
    }

    #[test]
    fn a_damaged_database_fails_at_the_first_query_not_after_a_wait() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("damaged.sqlite");
        std::fs::write(&path, "not a database, however long this is").unwrap();
        // An error while connecting would be retried for the whole timeout.
        let error = connection(&path)
            .expect("connecting reads nothing")
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::NotADatabase)
        );
    }

    #[test]
    fn the_bundled_sqlite_has_the_wal_reset_fix() {
        // Fixed in 3.51.3 (https://sqlite.org/wal.html#walresetbug). The main
        // database, the search index, the tracker and the classifier use WAL.
        assert!(
            rusqlite::version_number() >= 3_051_003,
            "{}",
            rusqlite::version()
        );
    }

    #[test]
    fn concurrent_borrows_never_exceed_the_per_database_bound() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bounded.sqlite");
        let workers = (0..32)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let connection = connection(&path).unwrap();
                    std::thread::sleep(Duration::from_millis(10));
                    drop(connection);
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(POOLS.get(&path).unwrap().state().connections <= MAX_CONNECTIONS_PER_DATABASE);
    }
}
