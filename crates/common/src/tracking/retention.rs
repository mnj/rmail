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
/// Events of the first step of counting, and the most in one.
const FIRST_COUNTED: usize = 4_096;
const MOST_COUNTED: usize = 128 * 1_024;
/// After this time the events are counted again before any is removed because
/// there are too many: a number that is wrong would remove mail's history.
const COUNT_AGAIN_MS: i64 = 24 * 60 * 60 * 1_000;
/// An event dated further ahead than this is from a clock that was wrong.
const FUTURE_MS: i64 = 24 * 60 * 60 * 1_000;

/// `event_count` has the number of events up to the position `to_ms`,
/// `to_id` in the order of their index by time. It starts before the first
/// one, so that making the table reads nothing; [`count_on`] moves it on.
pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS event_count(
        id INTEGER PRIMARY KEY CHECK(id = 1),
        events INTEGER NOT NULL,
        to_ms INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        counted_ms INTEGER
    );
    INSERT INTO event_count(id, events, to_ms, to_id)
        VALUES(1, 0, -9223372036854775808, 0) ON CONFLICT DO NOTHING;
    CREATE TRIGGER IF NOT EXISTS events_added AFTER INSERT ON events BEGIN
        UPDATE event_count SET events = events + 1
        WHERE (NEW.timestamp_ms, NEW.id) <= (to_ms, to_id);
    END;
    CREATE TRIGGER IF NOT EXISTS events_removed AFTER DELETE ON events BEGIN
        UPDATE event_count SET events = events - 1
        WHERE (OLD.timestamp_ms, OLD.id) <= (to_ms, to_id);
    END;
    CREATE TABLE IF NOT EXISTS untaken_events(
        last_id INTEGER PRIMARY KEY,
        message_id TEXT UNIQUE,
        connection_id TEXT UNIQUE,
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
    let messages = match part {
        Part::Message(id) => vec![id.clone()],
        // One that was given up and went on is not known to have had others.
        Part::Connection(id) => transaction
            .prepare_cached(
                "SELECT DISTINCT message_id FROM events WHERE connection_id = ?1 AND message_id IS NOT NULL",
            )?
            .query_map([id], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?,
    };
    for id in &messages {
        if message_trace::was_taken(transaction, id)? {
            return Ok(());
        }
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

/// A message was taken after all.
pub(super) fn remove_untaken(transaction: &Transaction<'_>, part: &Part) -> rusqlite::Result<()> {
    let (sql, id) = match part {
        Part::Message(id) => ("DELETE FROM untaken_events WHERE message_id = ?1", id),
        Part::Connection(id) => ("DELETE FROM untaken_events WHERE connection_id = ?1", id),
    };
    transaction.prepare_cached(sql)?.execute([id])?;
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
    /// So much went or was counted, and there may be more.
    Some(usize),
    /// Another service is at it.
    Elsewhere,
}

pub(super) struct Pruner {
    holder: String,
    leased: bool,
    rows: usize,
    /// Events to count in the next step.
    counted: usize,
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
            counted: FIRST_COUNTED,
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
        let work = match find(connection, config, rows)? {
            Some(work) => work,
            None => return self.count(connection),
        };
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

    fn count(&mut self, connection: &Connection) -> rusqlite::Result<Pruned> {
        let started = Instant::now();
        let (counted, locked) = count_on(connection, self.counted)?;
        if locked >= LOCKED || started.elapsed() >= READING {
            self.counted = (self.counted / 2).max(1);
        } else if locked < LOCKED / 4 && started.elapsed() < READING / 4 {
            self.counted = (self.counted * 2).min(MOST_COUNTED);
        }
        Ok(Pruned::Some(counted))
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

/// How many events there are, if they were counted lately.
fn known_count(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    let now = now_millis();
    connection
        .prepare_cached(
            "SELECT events FROM event_count WHERE to_ms = ?1 AND counted_ms BETWEEN ?2 AND ?3",
        )?
        .query_row(
            params![i64::MAX, now.saturating_sub(COUNT_AGAIN_MS), now],
            |row| row.get(0),
        )
        .optional()
}

/// Count up to `most` more events, and start again when the last time is long
/// ago. Returns how many, and for how long others could not write. Events
/// that come and go meanwhile are counted by the triggers up to the position
/// reached so far, and by this function after it.
fn count_on(connection: &Connection, most: usize) -> rusqlite::Result<(usize, Duration)> {
    const NEXT: &str = "SELECT timestamp_ms, id FROM events INDEXED BY events_timestamp
         WHERE (timestamp_ms, id) > (?1, ?2) ORDER BY timestamp_ms, id LIMIT ?3";
    let position = |connection: &Connection| -> rusqlite::Result<(i64, i64)> {
        connection
            .prepare_cached("SELECT to_ms, to_id FROM event_count WHERE id = 1")?
            .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
    };
    let next = |connection: &Connection, (to_ms, to_id)| -> rusqlite::Result<(usize, (i64, i64))> {
        let mut found = (0, (to_ms, to_id));
        let mut statement = connection.prepare_cached(NEXT)?;
        let limit = i64::try_from(most).unwrap_or(i64::MAX);
        let mut rows = statement.query(params![to_ms, to_id, limit])?;
        while let Some(row) = rows.next()? {
            found = (found.0 + 1, (row.get(0)?, row.get(1)?));
        }
        Ok(found)
    };
    // Into memory first, where the second time finds them.
    let from = match position(connection)? {
        (i64::MAX, _) => (i64::MIN, 0),
        from => from,
    };
    next(connection, from)?;

    let transaction = immediate(connection)?;
    let locked = Instant::now();
    let mut from = position(&transaction)?;
    if from.0 == i64::MAX {
        if known_count(&transaction)?.is_some() {
            // Another service was quicker.
            return Ok((0, locked.elapsed()));
        }
        from = (i64::MIN, 0);
        transaction.execute(
            "UPDATE event_count SET events = 0, to_ms = ?1, to_id = ?2, counted_ms = NULL",
            [from.0, from.1],
        )?;
    }
    let (counted, to) = next(&transaction, from)?;
    let (to, counted_ms) = if counted < most {
        ((i64::MAX, i64::MAX), Some(now_millis()))
    } else {
        (to, None)
    };
    transaction.execute(
        "UPDATE event_count SET events = events + ?1, to_ms = ?2, to_id = ?3, counted_ms = ?4",
        params![
            i64::try_from(counted).unwrap_or(i64::MAX),
            to.0,
            to.1,
            counted_ms
        ],
    )?;
    transaction.commit()?;
    Ok((counted, locked.elapsed()))
}

/// Up to `rows` rows to remove, or `None` when the events have to be counted
/// to know. Reads them and where the indexes have them, so that this is not
/// done under the write lock.
fn find(
    connection: &Connection,
    config: TrackingConfig,
    rows: usize,
) -> rusqlite::Result<Option<Work>> {
    let started = Instant::now();
    let limit = i64::try_from(rows).unwrap_or(i64::MAX);
    let mut work = Work::default();
    if config.retention_days != 0 {
        work.events = ids(
            connection,
            "SELECT id FROM events INDEXED BY events_timestamp WHERE timestamp_ms < ?1 ORDER BY timestamp_ms, id LIMIT ?2",
            params![cutoff(config), limit],
        )?;
        // One from the future was written down before the ones that followed
        // it, so it is as old as they are. It goes with them and not at its
        // date; and when it is the clock of today that is wrong, nothing is
        // old, so nothing goes.
        if let Some(last) = work.events.iter().max() {
            let mut from_the_future = ids(
                connection,
                "SELECT id FROM events INDEXED BY events_timestamp WHERE timestamp_ms > ?1 AND id < ?2 ORDER BY timestamp_ms, id LIMIT ?3",
                params![now_millis().saturating_add(FUTURE_MS), last, limit],
            )?;
            from_the_future.append(&mut work.events);
            work.events = from_the_future;
        }
    }
    if work.events.is_empty() {
        work.untaken = untaken_excess(connection, config, limit)?;
    }
    if work.events.is_empty() && work.untaken.is_empty() && config.max_events != 0 {
        let most = i64::try_from(config.max_events).unwrap_or(i64::MAX);
        // There cannot be more than there are numbers, which costs nothing.
        let at_most: i64 = connection.query_row(
            "SELECT COALESCE((SELECT MAX(id) FROM events) - (SELECT MIN(id) FROM events) + 1, 0)",
            [],
            |row| row.get(0),
        )?;
        let excess = if at_most <= most {
            0
        } else {
            let Some(events) = known_count(connection)? else {
                return Ok(None);
            };
            let untaken: i64 = connection.query_row(
                "SELECT COALESCE(SUM(events), 0) FROM untaken_events",
                [],
                |row| row.get(0),
            )?;
            events.saturating_sub(untaken).saturating_sub(most)
        };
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
                           WHERE last_id < COALESCE((SELECT MIN(id) FROM events), 9223372036854775807)
                              OR at_ms < COALESCE((SELECT MIN(timestamp_ms) FROM events), 9223372036854775807))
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
    Ok(Some(work))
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
    let mut event = transaction
        .prepare_cached("DELETE FROM events WHERE id = ?1 RETURNING timestamp_ms, message_id")?;
    let future = now_millis().saturating_add(FUTURE_MS);
    for id in &work.events {
        if removed > 0 && time_is_up() {
            return Ok((removed, false));
        }
        let gone = event
            .query_row([id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
            })
            .optional()?;
        removed += 1;
        // By its date, the message would stay for a long time without them.
        if let Some((at_ms, Some(message))) = gone
            && at_ms > future
            && !has_events(transaction, &message)?
        {
            message_trace::forget(transaction, &message)?;
        }
    }
    for part in &work.untaken {
        for id in &part.events {
            if removed > 0 && time_is_up() {
                return Ok((removed, false));
            }
            event.query_row([id], |_| Ok(())).optional()?;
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
            "DELETE FROM untaken_events
             WHERE last_id < COALESCE((SELECT MIN(id) FROM events), 9223372036854775807)
                OR at_ms < COALESCE((SELECT MIN(timestamp_ms) FROM events), 9223372036854775807)",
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

fn has_events(connection: &Connection, message: &str) -> rusqlite::Result<bool> {
    connection
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM events WHERE message_id = ?1)")?
        .query_row([message], |row| row.get(0))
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
        let counted = connection
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .unwrap();
        if let Some(kept) = known_count(connection).unwrap() {
            assert_eq!(counted, kept);
        }
        counted
    }

    /// Steps until nothing is left to do.
    fn prune(connection: &Connection, config: TrackingConfig) {
        let mut pruner = Pruner::new("test");
        while pruner.step(connection, config).unwrap() != Pruned::Done {}
    }

    /// So that a test sees what the steps remove and not how they count.
    fn count_all(connection: &Connection) {
        while known_count(connection).unwrap().is_none() {
            count_on(connection, 3).unwrap();
        }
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
        count_all(&connection);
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
        assert!(
            find(
                &connection,
                TrackingConfig {
                    max_events: 1,
                    ..Default::default()
                },
                100
            )
            .unwrap()
            .is_none()
        );
        count_all(&connection);
        let config = TrackingConfig {
            max_events: 1,
            ..Default::default()
        };
        let work = find(&connection, config, 100).unwrap().unwrap();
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
        count_all(&first);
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
    fn a_wrong_number_never_costs_more_than_the_excess() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("events.sqlite");
        // As an earlier version leaves it after years of removing by age, with
        // one event of a clock that was wrong.
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE events (
               id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_ms INTEGER NOT NULL, service TEXT NOT NULL,
               connection_id TEXT NOT NULL, message_id TEXT, direction TEXT NOT NULL, kind TEXT NOT NULL,
               phase TEXT NOT NULL, peer_addr TEXT, local_addr TEXT, detail TEXT, smtp_code INTEGER,
               bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL);",
        )
        .unwrap();
        old.execute(
            "WITH RECURSIVE n(x) AS (SELECT 0 UNION ALL SELECT x + 1 FROM n WHERE x < 2000)
             INSERT INTO events(id, timestamp_ms, service, connection_id, direction, kind, phase, bytes_in, bytes_out)
             SELECT CASE x WHEN 0 THEN 5 ELSE 3000000 + x END, CASE x WHEN 0 THEN ?2 ELSE ?1 + x END,
                    'smtpd', 'c', 'inbound', 'reply', 'smtp_reply', 0, 0 FROM n",
            [now_millis() - DAY, now_millis() + 400 * DAY],
        )
        .unwrap();
        drop(old);
        let connection = open(root.path());
        let config = |max_events| TrackingConfig {
            max_events,
            retention_days: 30,
            ..Default::default()
        };
        prune(&connection, config(2_001));
        assert_eq!(count(&connection), 2_001);
        prune(&connection, config(1_500));
        assert_eq!(count(&connection), 1_500);
        assert_eq!(known_count(&connection).unwrap(), Some(1_500));
        insert(&connection, now_millis());
        prune(&connection, config(1_500));
        assert_eq!(count(&connection), 1_500);

        // Somebody wrote to the file with other tools. After a day the number
        // is not relied on, nor when the clock was set back.
        for (counted_ms, most) in [(now_millis() - 2 * DAY, 1_400), (now_millis() + DAY, 1_300)] {
            connection
                .execute(
                    "UPDATE event_count SET events = 900000, counted_ms = ?1",
                    [counted_ms],
                )
                .unwrap();
            prune(&connection, config(most as u64));
            assert_eq!(count(&connection), most);
            assert_eq!(known_count(&connection).unwrap(), Some(most));
        }
    }

    #[test]
    fn events_that_come_and_go_while_they_are_counted_are_counted_once() {
        let root = tempfile::tempdir().unwrap();
        let connection = open(root.path());
        for at_ms in 0..100 {
            insert(&connection, 10 * at_ms);
        }
        for step in 0..100 {
            // Before, at and after the position that was reached.
            for at_ms in [0, 7 * step, 995] {
                insert(&connection, at_ms);
            }
            connection
                .execute(
                    "DELETE FROM events WHERE id = (SELECT id FROM events WHERE timestamp_ms >= ?1 ORDER BY timestamp_ms LIMIT 1)",
                    [(13 * step) % 1_000],
                )
                .unwrap();
            if known_count(&connection).unwrap().is_none() {
                count_on(&connection, 7).unwrap();
            }
        }
        count_all(&connection);
        assert_eq!(count(&connection), 100 + 300 - 100);
    }

    #[test]
    fn an_event_from_the_future_goes_with_those_recorded_after_it() {
        let root = tempfile::tempdir().unwrap();
        let connection = open(root.path());
        let facts = || message_trace::Facts::of("a@example.com", message_trace::Outcome::Delivered);
        let mut event =
            super::super::TrackingEvent::about("smtpd", "wrong", "message", "stored", facts());
        event.timestamp_ms = now_millis() + 400 * DAY;
        let batch = super::super::Batch {
            events: vec![event],
            ..Default::default()
        };
        super::super::write_batch(&connection, &batch).unwrap();
        insert(&connection, now_millis() - 20 * DAY);
        insert(&connection, now_millis());
        let config = |retention_days| TrackingConfig {
            retention_days,
            ..Default::default()
        };
        // Nothing that came later is old yet.
        prune(&connection, config(30));
        assert_eq!(count(&connection), 3);
        prune(&connection, config(10));
        assert_eq!(count(&connection), 1);
        let messages: i64 = connection
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(messages, 0);
        // It is the clock of today that is wrong: all others seem to be from
        // the future, and none goes.
        connection
            .execute(
                "UPDATE events SET timestamp_ms = ?1",
                [now_millis() + 400 * DAY],
            )
            .unwrap();
        insert(&connection, now_millis());
        prune(&connection, config(10));
        assert_eq!(count(&connection), 2);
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
