//! What has to hold for the start of every service. Each service's tests call
//! these with their own program: they run it as systemd would.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::{Service, free_address, prepare_root};
use crate::sqlite_pool::BUSY_TIMEOUT;

/// Longer than a refusal takes on the slowest machine, and much shorter than
/// the wait for a busy database.
const SOON: Duration = Duration::from_secs(30);

/// A mail root for `binary`'s service, whose address is the setting
/// `listener` below `global.listeners`, if it has one.
fn root(listener: Option<&str>) -> tempfile::TempDir {
    let address = free_address();
    let listeners: Vec<_> = listener
        .iter()
        .map(|name| (*name, address.as_str()))
        .collect();
    let root = prepare_root(&listeners, "another key");
    let db = root.path().join("rmail.db");
    // Without an admin, the console writes a new setup code at every start.
    crate::admin_setup::change(&db, "admin", "plain:test", false).expect("an admin account");
    let mut settings = crate::settings::open(&db).expect("opening the settings");
    let several = ("global.tcp_listener.reuse_port".to_string(), true.into());
    crate::settings::update(&mut settings, &[several].into()).expect("sharing the port");
    // A copy, which this process does not have open, and not in WAL mode: the
    // first service has to change that too.
    let copy = root.path().join("copy.db");
    settings
        .execute("VACUUM INTO ?1", [copy.to_str()])
        .expect("copying the database");
    remove_wal(root.path());
    std::fs::rename(copy, db).expect("replacing the database");
    root
}

fn remove_wal(root: &Path) {
    for file in ["rmail.db-wal", "rmail.db-shm"] {
        let _ = std::fs::remove_file(root.join(file));
    }
}

fn database(root: &Path) -> Connection {
    let conn = Connection::open(root.join("rmail.db")).expect("opening the database");
    conn.execute_batch("PRAGMA foreign_keys = OFF")
        .expect("dropping tables in any order");
    conn
}

/// Leave only what `rmail_ctl settings` makes on a new server.
fn without_tables(root: &Path) {
    let conn = database(root);
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'settings%' AND name NOT LIKE 'sqlite_%'",
        )
        .and_then(|mut names| names.query_map([], |row| row.get(0))?.collect())
        .expect("listing the tables");
    for table in tables {
        conn.execute_batch(&format!("DROP TABLE {table}"))
            .expect("dropping a table");
    }
}

/// Leave the tables as the first versions made them.
fn with_old_tables(root: &Path) {
    database(root)
        .execute_batch(
            "ALTER TABLE mailboxes DROP COLUMN quota_bytes;
             ALTER TABLE outbound_queue DROP COLUMN priority;
             ALTER TABLE outbound_queue DROP COLUMN max_attempts;
             ALTER TABLE vacation_responses DROP COLUMN contacts_only;
             ALTER TABLE tlsrpt_counts DROP COLUMN policy;
             DROP TABLE part_delivered;
             DROP TABLE two_factor;
             DROP TABLE service_state;",
        )
        .expect("removing what is new");
}

/// Fails unless the database has every table and column of this version.
fn assert_complete(root: &Path) {
    let columns = |db: &Path| -> Vec<String> {
        Connection::open(db)
            .and_then(|conn| {
                conn.prepare(
                    "SELECT m.name || '.' || c.name FROM sqlite_master m, pragma_table_info(m.name) c
                     WHERE m.type IN ('table', 'index') ORDER BY 1",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
            })
            .expect("listing the columns")
    };
    let new = root.join("new.db");
    crate::db::init_db(&new).expect("making a new database");
    let found = columns(&root.join("rmail.db"));
    for column in columns(&new) {
        assert!(found.contains(&column), "{column} is missing");
    }
}

/// The service waits for a database that another program has locked for longer
/// than SQLite waits, and does not wait where it has nothing to write.
pub fn waits_for_a_locked_database(binary: &str, listener: Option<&str>) {
    let root = root(listener);
    without_tables(root.path());
    let other = database(root.path());
    other.execute_batch("BEGIN EXCLUSIVE").expect("locking");
    let mut service = Service::start(binary, root.path());
    std::thread::sleep(BUSY_TIMEOUT + Duration::from_secs(2));
    service.assert_running();
    assert!(!service.is_ready(), "ready without a database");
    other.execute_batch("COMMIT").expect("unlocking");
    service.wait_until_ready();
    assert_complete(root.path());
    service.hang_up();
    std::thread::sleep(Duration::from_millis(100));
    service.assert_running();
    let assert_waited_once = |service: &Service| {
        let said = service.said();
        for event in ["database_busy", "database_free"] {
            assert_eq!(said.matches(event).count(), 1, "{event}: {said}");
        }
    };
    assert_waited_once(&service);
    drop(service);

    // Somebody who writes for a long time, a large import for example.
    other
        .execute_batch("PRAGMA busy_timeout = 60000; BEGIN IMMEDIATE")
        .expect("locking");
    let mut service = Service::start(binary, root.path());
    service.wait_until_ready();
    assert_waited_once(&service);
}

/// All services start at the same moment after a boot, on a new server and
/// after an update. What they do to the shared database is the same in all of
/// them, so several of one stand for the others.
pub fn several_start_at_once(binary: &str, listener: Option<&str>) {
    for prepare in [without_tables, with_old_tables] {
        let root = root(listener);
        prepare(root.path());
        let mut services: Vec<_> = (0..6)
            .map(|_| Service::start(binary, root.path()))
            .collect();
        services.iter_mut().for_each(Service::wait_until_ready);
        services.iter_mut().for_each(Service::assert_running);
        assert_complete(root.path());
    }
}

/// Waiting does not help here: the service ends soon and says what to do.
pub fn refuses_what_does_not_pass(binary: &str, listener: Option<&str>) {
    let refuses = |root: &Path, advice: &str| {
        let started = Instant::now();
        let said = Service::start(binary, root).refusal();
        assert!(said.contains(advice), "{advice:?} is not in {said}");
        assert!(started.elapsed() < SOON, "took {:?}", started.elapsed());
    };

    let damaged = root(listener);
    let db = damaged.path().join("rmail.db");
    std::fs::write(db, "no database ".repeat(1000)).expect("damaging the database");
    refuses(damaged.path(), "is damaged, or is not a database");

    let elsewhere = root(listener);
    let config = elsewhere.path().join("config.toml");
    let text = std::fs::read_to_string(&config).expect("reading the configuration");
    std::fs::write(&config, text.replace("rmail.db", "missing/rmail.db"))
        .expect("changing the configuration");
    refuses(elsewhere.path(), "cannot be opened. Look whether db_path");

    if let Some(listener) = listener {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("taking a port");
        let address = taken.local_addr().expect("its address").to_string();
        let root = prepare_root(&[(listener, &address)], "another key");
        refuses(root.path(), "another program already listens there");
    }
}
