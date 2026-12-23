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

/// Borrow a SQLite connection from the bounded pool associated with `path`.
///
/// Pools are evicted after inactivity and every connection gets consistent
/// contention, integrity, and durability settings when it is created.
pub fn connection(path: &Path) -> Result<SqliteConnection> {
    let started = Instant::now();
    let result = connection_inner(path);
    crate::metrics::observe_database_wait_duration(started.elapsed());
    result
}

fn connection_inner(path: &Path) -> Result<SqliteConnection> {
    let path = absolute_path(path)?;
    loop {
        let pool = POOLS
            .try_get_with(path.clone(), || build_pool(&path))
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let connection = pool.get().context("waiting for a SQLite connection")?;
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
