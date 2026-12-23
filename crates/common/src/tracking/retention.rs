//! Removing what is too old or too much, without getting in the way of the
//! services that write.
//!
//! On a slow disk the rows to remove are scattered over pages that have to be
//! read first, and SQLite has one writer at a time. So one service removes
//! for all of them ([`Pruner`] holds a lease in the database), it reads what
//! it is going to remove before it takes the write lock, and it gives the
//! lock back after [`LOCKED`].

use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::gate::{Counted, Part};
use super::{immediate, now_millis};
use crate::config::TrackingConfig;
use crate::message_trace;

/// How long one step may keep others from writing.
const LOCKED: Duration = Duration::from_millis(50);
/// How long one step may read before it.
const READING: Duration = Duration::from_millis(100);
/// How long nobody else removes after a step. A service that is stopped
/// meanwhile leaves the lease behind.
const LEASE_MS: i64 = 60_000;
/// Rows of the first step; the next ones follow what the disk can do.
const FIRST_ROWS: usize = 64;
/// Time spans with refusals that were only counted.
const MAX_COUNTED: i64 = 10_000;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS event_count(
        id INTEGER PRIMARY KEY CHECK(id = 1),
        events INTEGER NOT NULL
    );
    INSERT INTO event_count(id, events)
        SELECT 1, COALESCE((SELECT MAX(id) FROM events) - (SELECT MIN(id) FROM events) + 1, 0)
        WHERE TRUE ON CONFLICT DO NOTHING;
    CREATE TRIGGER IF NOT EXISTS events_added AFTER INSERT ON events BEGIN
        UPDATE event_count SET events = events + 1;
    END;
    CREATE TRIGGER IF NOT EXISTS events_removed AFTER DELETE ON events BEGIN
        UPDATE event_count SET events = events - 1;
    END;
    CREATE TABLE IF NOT EXISTS untaken_events(
        last_id INTEGER PRIMARY KEY,
        message_id TEXT,
        connection_id TEXT,
        at_ms INTEGER NOT NULL,
        events INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS counted_refusals(
        address TEXT NOT NULL,
        from_ms INTEGER NOT NULL,
        last_ms INTEGER NOT NULL,
        attempts INTEGER NOT NULL,
        PRIMARY KEY(from_ms, address)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS prune_lease(
        id INTEGER PRIMARY KEY CHECK(id = 1),
        holder TEXT NOT NULL,
        until_ms INTEGER NOT NULL
    );";

/// Note that the events of `part` are the first to go: nothing was taken.
pub(super) fn add_untaken(transaction: &Transaction<'_>, part: &Part) -> rusqlite::Result<()> {
    let (message, connection) = match part {
        Part::Message(id) => (Some(id), None),
        Part::Connection(id) => (None, Some(id)),
    };
    if let Some(id) = message
        && message_trace::was_taken(transaction, id)?
    {
        return Ok(());
    }
    transaction
        .prepare_cached(match part {
            Part::Message(_) => {
                "INSERT OR REPLACE INTO untaken_events(last_id, message_id, at_ms, events)
                 SELECT MAX(id), ?1, MAX(timestamp_ms), COUNT(*) FROM events WHERE message_id = ?1 HAVING COUNT(*) > 0"
            }
            Part::Connection(_) => {
                "INSERT OR REPLACE INTO untaken_events(last_id, connection_id, at_ms, events)
                 SELECT MAX(id), ?1, MAX(timestamp_ms), COUNT(*) FROM events WHERE connection_id = ?1 AND message_id IS NULL HAVING COUNT(*) > 0"
            }
        })?
        .execute([message.or(connection)])?;
    Ok(())
}

pub(super) fn add_counted(
    transaction: &Transaction<'_>,
    address: &str,
    from_ms: i64,
    counted: &Counted,
) -> rusqlite::Result<()> {
    transaction
        .prepare_cached(
            "INSERT INTO counted_refusals(address, from_ms, last_ms, attempts) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT DO UPDATE SET
                 last_ms = MAX(last_ms, excluded.last_ms), attempts = attempts + excluded.attempts",
        )?
        .execute(params![address, from_ms, counted.last_ms, counted.attempts])?;
    Ok(())
}

/// How a step went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pruned {
    /// Nothing is left to remove.
    Done,
    /// So much went, and there may be more.
    Some(usize),
    /// Another service is at it.
    Elsewhere,
}

pub(super) struct Pruner {
    holder: String,
    leased: bool,
    rows: usize,
}

/// What to remove next.
#[derive(Default)]
struct Work {
    events: Vec<i64>,
    /// Refused mail, whose row goes after its events.
    untaken: Vec<Untaken>,
    messages: Vec<i64>,
    /// There are notes about events that are gone.
    notes: bool,
}

struct Untaken {
    last_id: i64,
    message_id: Option<String>,
    events: Vec<i64>,
    /// There are no more events than these.
    whole: bool,
}

impl Work {
    fn is_empty(&self) -> bool {
        self.events.is_empty() && self.untaken.is_empty() && self.messages.is_empty() && !self.notes
    }
}

impl Pruner {
    pub(super) fn new(service: &str) -> Self {
        Self {
            holder: super::new_tracking_id(service),
            leased: false,
            rows: FIRST_ROWS,
        }
    }

    /// Remove as much as can be done quickly.
    pub(super) fn step(
        &mut self,
        connection: &Connection,
        config: TrackingConfig,
    ) -> rusqlite::Result<Pruned> {
        if self.is_leased_elsewhere(connection)? {
            self.leased = false;
            return Ok(Pruned::Elsewhere);
        }
        let most = usize::try_from(config.prune_batch_size.max(1)).unwrap_or(usize::MAX);
        let rows = self.rows.min(most);
        let work = find(connection, config, rows)?;
        if work.is_empty() {
            if self.leased {
                connection.execute(
                    "UPDATE prune_lease SET until_ms = 0 WHERE holder = ?1",
                    [&self.holder],
                )?;
                self.leased = false;
            }
            return Ok(Pruned::Done);
        }

        let transaction = immediate(connection)?;
        let locked = Instant::now();
        if self.is_leased_elsewhere(&transaction)? {
            self.leased = false;
            return Ok(Pruned::Elsewhere);
        }
        transaction
            .prepare_cached(
                "INSERT INTO prune_lease(id, holder, until_ms) VALUES(1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET holder = excluded.holder, until_ms = excluded.until_ms",
            )?
            .execute(params![self.holder, now_millis().saturating_add(LEASE_MS)])?;
        let (removed, all) = remove(&transaction, &work, || locked.elapsed() >= LOCKED)?;
        transaction.commit()?;
        self.leased = true;
        self.rows = if !all {
            removed.max(1)
        } else if removed >= rows && locked.elapsed() < LOCKED / 2 {
            rows.saturating_mul(2)
        } else {
            rows
        };
        Ok(Pruned::Some(removed))
    }

    fn is_leased_elsewhere(&self, connection: &Connection) -> rusqlite::Result<bool> {
        let lease = connection
            .prepare_cached("SELECT holder, until_ms FROM prune_lease WHERE id = 1")?
            .query_row([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .optional()?;
        let now = now_millis();
        // One from the future is from before the clock was set back.
        Ok(lease.is_some_and(|(holder, until)| {
            holder != self.holder && until > now && until <= now.saturating_add(2 * LEASE_MS)
        }))
    }
}

/// Up to `rows` rows to remove. Reads them and where the indexes have them,
/// so that this is not done under the write lock.
fn find(connection: &Connection, config: TrackingConfig, rows: usize) -> rusqlite::Result<Work> {
    let started = Instant::now();
    let limit = i64::try_from(rows).unwrap_or(i64::MAX);
    let mut work = Work::default();
    if config.retention_days != 0 {
        work.events = ids(
            connection,
            "SELECT id FROM events INDEXED BY events_timestamp WHERE timestamp_ms < ?1 ORDER BY timestamp_ms, id LIMIT ?2",
            params![cutoff(config), limit],
        )?;
    }
    if work.events.is_empty() {
        work.untaken = untaken_excess(connection, config, limit)?;
    }
    if work.events.is_empty() && work.untaken.is_empty() && config.max_events != 0 {
        let taken: i64 = connection.query_row(
            "SELECT (SELECT events FROM event_count) - (SELECT COALESCE(SUM(events), 0) FROM untaken_events)",
            [],
            |row| row.get(0),
        )?;
        let excess = taken.saturating_sub(i64::try_from(config.max_events).unwrap_or(i64::MAX));
        if excess > 0 {
            work.events = ids(
                connection,
                "SELECT id FROM events ORDER BY id LIMIT ?1",
                [excess.min(limit)],
            )?;
        }
    }
    if work.events.is_empty() && work.untaken.is_empty() {
        work.messages = message_trace::without_events(connection, limit)?;
    }
    work.notes = connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM untaken_events
                           WHERE last_id < COALESCE((SELECT MIN(id) FROM events), 9223372036854775807))
                 OR EXISTS(SELECT 1 FROM counted_refusals
                           WHERE last_ms < COALESCE((SELECT MIN(timestamp_ms) FROM events), 9223372036854775807))
                 OR (SELECT COUNT(*) FROM counted_refusals) > ?1",
        )?
        .query_row([MAX_COUNTED], |row| row.get(0))?;
    let mut read = 0;
    for id in &work.events {
        if read > 0 && started.elapsed() >= READING {
            break;
        }
        read_event(connection, *id)?;
        read += 1;
    }
    work.events.truncate(read);
    for part in &work.untaken {
        for id in &part.events {
            read_event(connection, *id)?;
        }
    }
    let mut read = 0;
    for id in &work.messages {
        if read > 0 && started.elapsed() >= READING {
            break;
        }
        message_trace::read_ahead(connection, *id)?;
        read += 1;
    }
    work.messages.truncate(read);
    Ok(work)
}

fn cutoff(config: TrackingConfig) -> i64 {
    let days = i64::from(config.retention_days);
    now_millis().saturating_sub(days.saturating_mul(24 * 60 * 60 * 1_000))
}

fn ids(
    connection: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<Vec<i64>> {
    connection
        .prepare_cached(sql)?
        .query_map(params, |row| row.get(0))?
        .collect()
}

/// Of the refused mail that is more than wanted, the oldest.
fn untaken_excess(
    connection: &Connection,
    config: TrackingConfig,
    limit: i64,
) -> rusqlite::Result<Vec<Untaken>> {
    if config.max_refused_events == 0 {
        return Ok(Vec::new());
    }
    let kept: i64 = connection.query_row(
        "SELECT COALESCE(SUM(events), 0) FROM untaken_events",
        [],
        |row| row.get(0),
    )?;
    let mut excess =
        kept.saturating_sub(i64::try_from(config.max_refused_events).unwrap_or(i64::MAX));
    let mut room = limit;
    let mut found = Vec::new();
    let mut oldest = connection.prepare_cached(
        "SELECT last_id, message_id, connection_id, events FROM untaken_events ORDER BY last_id",
    )?;
    let mut rows = oldest.query([])?;
    while excess > 0
        && room > 0
        && let Some(row) = rows.next()?
    {
        let message_id: Option<String> = row.get(1)?;
        let events = match &message_id {
            Some(id) => ids(
                connection,
                "SELECT id FROM events WHERE message_id = ?1 LIMIT ?2",
                params![id, room],
            )?,
            None => ids(
                connection,
                "SELECT id FROM events WHERE connection_id = ?1 AND message_id IS NULL LIMIT ?2",
                params![row.get::<_, Option<String>>(2)?, room],
            )?,
        };
        let read = i64::try_from(events.len()).unwrap_or(i64::MAX);
        found.push(Untaken {
            last_id: row.get(0)?,
            message_id,
            events,
            whole: read < room,
        });
        room -= read.max(1);
        excess -= row.get::<_, i64>(3)?;
    }
    Ok(found)
}

/// Read what removing the event will change.
fn read_event(connection: &Connection, id: i64) -> rusqlite::Result<()> {
    let Some((message, connection_id, at_ms)) = connection
        .prepare_cached("SELECT message_id, connection_id, timestamp_ms FROM events WHERE id = ?1")?
        .query_row([id], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .optional()?
    else {
        return Ok(());
    };
    connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM events INDEXED BY events_message_id WHERE message_id IS ?2 AND id = ?1)
                  + EXISTS(SELECT 1 FROM events INDEXED BY events_connection_id WHERE connection_id = ?3 AND id = ?1)
                  + EXISTS(SELECT 1 FROM events INDEXED BY events_timestamp WHERE timestamp_ms = ?4 AND id = ?1)",
        )?
        .query_row(params![id, message, connection_id, at_ms], |_| Ok(()))
}

/// Remove `work` until the `time_is_up`, but always some of it. Returns how
/// many rows went, and whether that was all.
fn remove(
    transaction: &Transaction<'_>,
    work: &Work,
    time_is_up: impl Fn() -> bool,
) -> rusqlite::Result<(usize, bool)> {
    let mut removed = 0;
    let mut event = transaction.prepare_cached("DELETE FROM events WHERE id = ?1")?;
    for id in &work.events {
        if removed > 0 && time_is_up() {
            return Ok((removed, false));
        }
        event.execute([id])?;
        removed += 1;
    }
    for part in &work.untaken {
        for id in &part.events {
            if removed > 0 && time_is_up() {
                return Ok((removed, false));
            }
            event.execute([id])?;
            removed += 1;
        }
        if !part.whole {
            // The rest is for the next step.
            continue;
        }
        if let Some(id) = &part.message_id {
            message_trace::forget(transaction, id)?;
        }
        transaction
            .prepare_cached("DELETE FROM untaken_events WHERE last_id = ?1")?
            .execute([part.last_id])?;
        removed += 1;
    }
    for id in &work.messages {
        if removed > 0 && time_is_up() {
            return Ok((removed, false));
        }
        message_trace::remove(transaction, *id)?;
        removed += 1;
    }
    if !work.notes {
        return Ok((removed, true));
    }
    transaction
        .prepare_cached(
            "DELETE FROM untaken_events WHERE last_id < COALESCE((SELECT MIN(id) FROM events), 9223372036854775807)",
        )?
        .execute([])?;
    transaction
        .prepare_cached(
            "DELETE FROM counted_refusals WHERE last_ms < COALESCE((SELECT MIN(timestamp_ms) FROM events), 9223372036854775807)",
        )?
        .execute([])?;
    transaction
        .prepare_cached(
            "DELETE FROM counted_refusals WHERE (from_ms, address) IN
                 (SELECT from_ms, address FROM counted_refusals ORDER BY from_ms DESC, address LIMIT -1 OFFSET ?1)",
        )?
        .execute([MAX_COUNTED])?;
    Ok((removed.max(1), true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn open(root: &Path) -> Connection {
        super::super::open_to_write(&root.join("events.sqlite"), Duration::from_secs(5)).unwrap()
    }

    fn insert(connection: &Connection, timestamp_ms: i64) {
        connection
            .execute(
                "INSERT INTO events(timestamp_ms, service, connection_id, direction, kind, phase, bytes_in, bytes_out)
                 VALUES(?1, 'smtpd', 'connection', 'inbound', 'reply', 'smtp_reply', 0, 0)",
                [timestamp_ms],
            )
            .unwrap();
    }

    fn count(connection: &Connection) -> i64 {
        let (counted, kept) = connection
            .query_row(
                "SELECT (SELECT COUNT(*) FROM events), (SELECT events FROM event_count)",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(counted, kept);
        counted
    }

    const DAY: i64 = 24 * 60 * 60 * 1_000;

    #[test]
    fn old_and_excess_events_go_in_bounded_steps() {
        let root = tempfile::tempdir().unwrap();
        let connection = open(root.path());
        for age in [3 * DAY, 2 * DAY, 0] {
            insert(&connection, now_millis() - age);
        }
        let by_age = TrackingConfig {
            retention_days: 1,
            max_events: 0,
            prune_batch_size: 1,
            ..Default::default()
        };
        let mut pruner = Pruner::new("test");
        let mut step = |config| pruner.step(&connection, config).unwrap();
        assert_eq!(step(by_age), Pruned::Some(1));
        assert_eq!(count(&connection), 2);
        assert_eq!(step(by_age), Pruned::Some(1));
        assert_eq!(step(by_age), Pruned::Done);

        for _ in 0..5 {
            insert(&connection, now_millis());
        }
        let by_count = TrackingConfig {
            retention_days: 0,
            max_events: 2,
            prune_batch_size: 2,
            ..Default::default()
        };
        assert_eq!(step(by_count), Pruned::Some(2));
        assert_eq!(step(by_count), Pruned::Some(2));
        assert_eq!(step(by_count), Pruned::Done);
        assert_eq!(count(&connection), 2);
    }

    #[test]
    fn steps_grow_while_they_are_quick_and_stop_when_the_time_is_up() {
        let root = tempfile::tempdir().unwrap();
        let connection = open(root.path());
        for number in 0..500 {
            insert(&connection, now_millis() + number);
        }
        let config = TrackingConfig {
            max_events: 1,
            ..Default::default()
        };
        let work = find(&connection, config, 100).unwrap();
        assert_eq!(work.events.len(), 100);
        let transaction = immediate(&connection).unwrap();
        // Some of it is always done, or it would never end.
        assert_eq!(remove(&transaction, &work, || true).unwrap(), (1, false));
        transaction.commit().unwrap();
        let mut pruner = Pruner::new("test");
        assert_eq!(
            pruner.step(&connection, config).unwrap(),
            Pruned::Some(FIRST_ROWS)
        );
        assert!(pruner.rows == 2 * FIRST_ROWS || pruner.rows <= FIRST_ROWS);
        while pruner.step(&connection, config).unwrap() != Pruned::Done {}
        assert_eq!(count(&connection), 1);
    }

    #[test]
    fn one_service_removes_at_a_time() {
        let root = tempfile::tempdir().unwrap();
        let (first, second) = (open(root.path()), open(root.path()));
        for _ in 0..5 {
            insert(&first, now_millis());
        }
        let config = TrackingConfig {
            max_events: 1,
            prune_batch_size: 2,
            ..Default::default()
        };
        let (mut one, mut two) = (Pruner::new("smtpd"), Pruner::new("outbound"));
        assert_eq!(one.step(&first, config).unwrap(), Pruned::Some(2));
        assert_eq!(two.step(&second, config).unwrap(), Pruned::Elsewhere);
        assert_eq!(one.step(&first, config).unwrap(), Pruned::Some(2));
        // The one that is done lets the other have it at once.
        assert_eq!(one.step(&first, config).unwrap(), Pruned::Done);
        insert(&first, now_millis());
        assert_eq!(two.step(&second, config).unwrap(), Pruned::Some(1));
        assert_eq!(one.step(&first, config).unwrap(), Pruned::Elsewhere);
        // It is stopped and never comes back; or the clock is set back.
        insert(&first, now_millis());
        for until in [now_millis() - 1, now_millis() + 3 * LEASE_MS] {
            first
                .execute(
                    "UPDATE prune_lease SET holder = 'gone', until_ms = ?1",
                    [until],
                )
                .unwrap();
            insert(&first, now_millis());
            assert!(matches!(one.step(&first, config).unwrap(), Pruned::Some(_)));
        }
    }

    #[test]
    fn events_of_a_clock_that_was_wrong_do_not_take_the_others_with_them() {
        let root = tempfile::tempdir().unwrap();
        let connection = open(root.path());
        insert(&connection, now_millis() + 1_000 * DAY);
        for _ in 0..3 {
            insert(&connection, now_millis());
        }
        connection
            .execute(
                "INSERT INTO messages(tracking_id, at_ms, last_ms) VALUES('m', ?1, ?1)",
                [now_millis() + 1],
            )
            .unwrap();
        let mut pruner = Pruner::new("test");
        assert_eq!(
            pruner.step(&connection, TrackingConfig::default()).unwrap(),
            Pruned::Done
        );
        assert_eq!(count(&connection), 4);
    }

    #[test]
    fn a_long_refused_connection_goes_in_several_steps() {
        let root = tempfile::tempdir().unwrap();
        let mut connection = open(root.path());
        for _ in 0..9 {
            insert(&connection, now_millis());
        }
        let transaction = connection.transaction().unwrap();
        add_untaken(&transaction, &Part::Connection("connection".to_string())).unwrap();
        // Nothing was written of this one.
        add_untaken(&transaction, &Part::Message("none".to_string())).unwrap();
        transaction.commit().unwrap();
        let config = TrackingConfig {
            max_refused_events: 5,
            prune_batch_size: 4,
            ..Default::default()
        };
        let mut pruner = Pruner::new("test");
        assert_eq!(pruner.step(&connection, config).unwrap(), Pruned::Some(4));
        while pruner.step(&connection, config).unwrap() != Pruned::Done {}
        assert_eq!(count(&connection), 0);
        let left: i64 = connection
            .query_row("SELECT COUNT(*) FROM untaken_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }
}
