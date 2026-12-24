//! The order of the scheduling messages an account sends. One is kept because
//! a mailbox was busy, while the next goes straight into a calendar: the kept
//! one must not undo it later.
//!
//! The server knows the order itself. Every message gets the next number of
//! its event, in the transaction with the change it tells of, and the account
//! remembers the newest for each person and occurrence. An older one is not
//! sent or applied any more. What the messages say about their age plays no
//! part: clients count and date as they like, an event may be made again, and
//! anybody can write a number.
//!
//! - An invitation or cancellation of the whole event also speaks of its
//!   occurrences. An answer to the series says nothing about an occurrence
//!   answered on its own, as in the organizer's copy.
//! - Messages that come from elsewhere have no number, and are not judged here.

use anyhow::Result;
use rusqlite::{Connection, params};

use super::itip::Method;
use super::recur;
use super::text::{self, Component, Property};

/// How long the newest message is remembered. Far longer than an older one can
/// be waiting.
const KEPT_SECONDS: i64 = 60 * 86_400;

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dav_sent(
            uid TEXT NOT NULL,
            recipient TEXT NOT NULL,
            topic TEXT NOT NULL,
            instance TEXT NOT NULL,
            recurrence TEXT NOT NULL,
            cancelled INTEGER NOT NULL,
            number INTEGER NOT NULL,
            noted INTEGER NOT NULL,
            PRIMARY KEY(uid, recipient, topic, instance)
        );
        CREATE INDEX IF NOT EXISTS idx_dav_sent_noted ON dav_sent(noted);",
    )?;
    Ok(())
}

/// What a message is about: a newer one takes the place of an older one on
/// the same topic.
fn topic(method: Method) -> &'static str {
    match method {
        Method::Request | Method::Cancel => "event",
        Method::Reply => "answer",
        Method::Counter => "proposal",
        Method::DeclineCounter => "refusal",
    }
}

/// The occurrence a component is, or nothing for the whole event. The same
/// moment has the same name in every time zone.
pub fn instance(component: &Component) -> String {
    let Some(id) = component.property("RECURRENCE-ID") else {
        return String::new();
    };
    match recur::instant(id) {
        Some(at) => at.to_string(),
        None => id.value.trim().to_string(),
    }
}

/// What the messages are about: events and to-dos.
fn parts(calendar: &Component) -> impl Iterator<Item = &Component> {
    let zone = |component: &&Component| component.name != "VTIMEZONE";
    calendar.components.iter().filter(zone)
}

pub fn uid(calendar: &Component) -> Option<&str> {
    parts(calendar)
        .find_map(|component| component.property("UID"))
        .map(|uid| uid.value.trim())
        .filter(|uid| !uid.is_empty())
}

/// Whether a message on `topic` speaks of the whole event.
fn is_whole(topic: &str, calendar: &Component) -> bool {
    topic == "event" && parts(calendar).any(|component| instance(component).is_empty())
}

/// An occurrence that changed on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Its `RECURRENCE-ID`.
    pub id: Property,
    pub cancelled: bool,
}

/// The newest message about an occurrence, or the whole event.
struct Newest {
    instance: String,
    recurrence: String,
    cancelled: bool,
}

impl Newest {
    fn instance(&self) -> Option<Instance> {
        let line = format!("BEGIN:X\r\n{}\r\nEND:X\r\n", self.recurrence);
        let id = text::parse(&line).ok()?.properties.into_iter().next()?;
        Some(Instance {
            id,
            cancelled: self.cancelled,
        })
    }
}

/// `id` as a content line.
fn line(id: &Property) -> String {
    let mut holder = Component::new("X");
    holder.properties.push(id.clone());
    let text = holder.to_text().replace("\r\n ", "");
    text.lines().nth(1).unwrap_or_default().to_string()
}

/// What `recipient` was sent on `topic` after the message `number`.
fn newer(
    conn: &Connection,
    uid: &str,
    recipient: &str,
    topic: &str,
    number: i64,
) -> Result<Vec<Newest>> {
    let mut rows = conn.prepare_cached(
        "SELECT instance, recurrence, cancelled FROM dav_sent
         WHERE uid = ?1 AND recipient = ?2 AND topic = ?3 AND number > ?4",
    )?;
    let newer = rows.query_map(
        params![uid, recipient.to_ascii_lowercase(), topic, number],
        |row| {
            Ok(Newest {
                instance: row.get(0)?,
                recurrence: row.get(1)?,
                cancelled: row.get(2)?,
            })
        },
    )?;
    Ok(newer.collect::<rusqlite::Result<_>>()?)
}

/// Give a message about to be sent to `recipients` its number. In the
/// transaction with the change it tells of, so that the order of the messages
/// is that of the changes.
///
/// Messages that are waiting are kept outside of the database, and can know
/// more than one that was put back from a backup, or made again. So the number
/// is also higher than theirs, of which `waiting` is the highest, and starts at
/// the time, which covers those that have just left.
pub fn number(
    conn: &Connection,
    waiting: i64,
    method: Method,
    calendar: &Component,
    recipients: &[&str],
    now: i64,
) -> Result<i64> {
    let Some(uid) = uid(calendar) else {
        return Ok(0);
    };
    let topic = topic(method);
    let known: Option<i64> = conn.query_row(
        "SELECT MAX(number) FROM dav_sent WHERE uid = ?1",
        params![uid],
        |row| row.get(0),
    )?;
    let last = waiting.max(known.unwrap_or(0));
    let number = last.saturating_add(1).max(now.saturating_mul(1000));
    let whole = is_whole(topic, calendar);
    for recipient in recipients {
        let recipient = recipient.to_ascii_lowercase();
        if whole {
            conn.execute(
                "DELETE FROM dav_sent WHERE uid = ?1 AND recipient = ?2 AND topic = ?3",
                params![uid, recipient, topic],
            )?;
        }
        for component in parts(calendar) {
            let key = instance(component);
            // Said with the whole event.
            if whole && !key.is_empty() {
                continue;
            }
            let recurrence = component.property("RECURRENCE-ID").map(line);
            conn.execute(
                "INSERT OR REPLACE INTO dav_sent(uid, recipient, topic, instance, recurrence,
                     cancelled, number, noted)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    uid,
                    recipient,
                    topic,
                    key,
                    recurrence.unwrap_or_default(),
                    method == Method::Cancel,
                    number,
                    now
                ],
            )?;
        }
    }
    conn.execute(
        "DELETE FROM dav_sent WHERE noted < ?1",
        params![now - KEPT_SECONDS],
    )?;
    Ok(number)
}

/// What a message still says, given the newer ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// The message without the parts that are out of date.
    pub calendar: Component,
    /// Occurrences that have changed since a message about the whole event was
    /// made. See [`super::itip::keep_instances`].
    pub since: Vec<Instance>,
}

/// What the message `number` still says to `recipient`; `None` when everything
/// was replaced. `conn` is the sender's database.
pub fn current(
    conn: &Connection,
    recipient: &str,
    method: Method,
    calendar: &Component,
    number: i64,
) -> Result<Option<Current>> {
    let topic = topic(method);
    let newer = match uid(calendar) {
        Some(uid) => newer(conn, uid, recipient, topic, number)?,
        None => Vec::new(),
    };
    let is_newer = |key: &str| newer.iter().any(|newer| newer.instance == key);
    let mut calendar = calendar.clone();
    if topic == "event" && is_newer("") {
        return Ok(None);
    }
    if is_whole(topic, &calendar) {
        let since = newer.iter().filter_map(Newest::instance).collect();
        return Ok(Some(Current { calendar, since }));
    }
    calendar
        .components
        .retain(|component| component.name == "VTIMEZONE" || !is_newer(&instance(component)));
    let left = parts(&calendar).next().is_some();
    Ok(left.then_some(Current {
        calendar,
        since: Vec::new(),
    }))
}

/// What a scheduling message that waits to be mailed is about, to tell when it
/// need not be sent any more.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct About {
    pub uid: String,
    topic: String,
    /// The occurrences it speaks of; the empty one is the whole event.
    pub instances: Vec<String>,
    /// Without one it is older than all the others.
    #[serde(default)]
    pub number: i64,
    /// Recipients who have heard nothing of the event so far.
    #[serde(default)]
    pub first: Vec<String>,
}

impl About {
    pub fn of(method: Method, calendar: &Component, number: i64) -> Option<Self> {
        let topic = topic(method);
        let instances = match is_whole(topic, calendar) {
            true => vec![String::new()],
            false => parts(calendar).map(instance).collect(),
        };
        Some(Self {
            uid: uid(calendar)?.to_string(),
            topic: topic.to_string(),
            instances,
            number,
            first: Vec::new(),
        })
    }

    pub fn is_answer(&self) -> bool {
        self.topic == topic(Method::Reply)
    }

    /// An invitation or cancellation, of the event or some occurrences.
    pub fn is_event(&self) -> bool {
        self.topic == topic(Method::Request)
    }

    pub fn older_than(&self, other: &Self) -> bool {
        self.uid == other.uid && self.number < other.number
    }

    /// Whether `recipient` was sent something newer about all of it. Who
    /// answers after proposing another time does not propose it any more.
    pub fn is_outdated(&self, conn: &Connection, recipient: &str) -> Result<bool> {
        let newer = |topic| newer(conn, &self.uid, recipient, topic, self.number);
        let mut said = newer(&self.topic)?;
        if self.topic == topic(Method::Counter) {
            said.extend(newer(topic(Method::Reply))?);
        }
        let is_said = |key: &str| said.iter().any(|newer| newer.instance == key);
        Ok((self.is_event() && is_said("")) || self.instances.iter().all(|one| is_said(one)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANN: &str = "ann@example.test";
    const NOW: i64 = 1_780_000_000;
    const ONE: &str = "20270208T090000Z";

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        conn
    }

    /// An event with a part for each of these occurrences.
    fn event(parts: &[&str]) -> Component {
        let parts: String = parts
            .iter()
            .map(|id| match id.is_empty() {
                true => String::new(),
                false => format!("RECURRENCE-ID:{id}\r\n"),
            })
            .map(|id| format!("BEGIN:VEVENT\r\nUID:e-1\r\n{id}END:VEVENT\r\n"))
            .collect();
        text::parse(&format!("BEGIN:VCALENDAR\r\n{parts}END:VCALENDAR\r\n")).unwrap()
    }

    fn send(conn: &Connection, method: Method, parts: &[&str]) -> i64 {
        number(conn, 0, method, &event(parts), &[ANN], NOW).unwrap()
    }

    /// The occurrences the message still speaks of, and those changed since.
    fn left(
        conn: &Connection,
        method: Method,
        parts_sent: &[&str],
        number: i64,
    ) -> Option<(Vec<String>, usize)> {
        let current = current(conn, ANN, method, &event(parts_sent), number).unwrap()?;
        let found = parts(&current.calendar).map(instance).collect();
        Some((found, current.since.len()))
    }

    #[test]
    fn the_newest_message_about_an_event_counts() {
        let conn = conn();
        // Three changes within a second.
        let invited = send(&conn, Method::Request, &[""]);
        let cancelled = send(&conn, Method::Cancel, &[""]);
        let again = send(&conn, Method::Request, &[""]);
        assert!(invited < cancelled && cancelled < again);
        assert_eq!(left(&conn, Method::Request, &[""], invited), None);
        assert_eq!(left(&conn, Method::Cancel, &[""], cancelled), None);
        assert!(left(&conn, Method::Request, &[""], again).is_some());

        let about = |method, number| About::of(method, &event(&[""]), number).unwrap();
        let (old, new) = (
            about(Method::Request, invited),
            about(Method::Request, again),
        );
        assert!(old.older_than(&new) && !new.older_than(&old));
        assert!(old.is_outdated(&conn, "ANN@example.test").unwrap());
        assert!(!new.is_outdated(&conn, ANN).unwrap());
        // Another person, and another topic.
        assert!(!old.is_outdated(&conn, "bob@example.test").unwrap());
        assert!(left(&conn, Method::Reply, &[""], invited).is_some());
        // An answer takes the place of a proposal, and not the other way.
        let proposal = about(Method::Counter, send(&conn, Method::Counter, &[""]));
        assert!(!proposal.is_outdated(&conn, ANN).unwrap());
        let answer = about(Method::Reply, send(&conn, Method::Reply, &[""]));
        assert!(proposal.is_outdated(&conn, ANN).unwrap());
        send(&conn, Method::Counter, &[""]);
        assert!(!answer.is_outdated(&conn, ANN).unwrap());
    }

    #[test]
    fn occurrences_are_judged_one_by_one() {
        let conn = conn();
        // An answer to one says nothing about the series, nor the other way.
        let both = send(&conn, Method::Reply, &["", ONE]);
        send(&conn, Method::Reply, &[ONE]);
        let series = Some((vec![String::new()], 0));
        assert_eq!(left(&conn, Method::Reply, &["", ONE], both), series);
        send(&conn, Method::Reply, &[""]);
        assert_eq!(left(&conn, Method::Reply, &["", ONE], both), None);

        // What was sent before one was called off has to leave it out.
        let invited = send(&conn, Method::Request, &[""]);
        let off = send(&conn, Method::Cancel, &[ONE]);
        let current = current(&conn, ANN, Method::Request, &event(&[""]), invited);
        let since = current.unwrap().unwrap().since;
        assert_eq!(since.len(), 1);
        assert!(since[0].cancelled && since[0].id.value == ONE);
        // The event as a whole speaks of its occurrences.
        send(&conn, Method::Request, &["", ONE]);
        assert_eq!(left(&conn, Method::Cancel, &[ONE], off), None);
    }

    /// An older copy of the database, or one that has forgotten the event, does
    /// not count from the start: a message kept elsewhere has a higher number.
    #[test]
    fn numbers_go_on_after_a_backup_was_put_back() {
        let conn = conn();
        let answer = event(&[""]);
        let after =
            |waiting, now| number(&conn, waiting, Method::Reply, &answer, &[ANN], now).unwrap();
        let number = |now| after(0, now);
        let first = number(NOW);
        conn.execute_batch("CREATE TABLE backup AS SELECT * FROM dav_sent")
            .unwrap();
        let mut last = first;
        for _ in 0..50 {
            last = number(NOW);
        }
        assert_eq!(last, first + 50);
        conn.execute_batch("DELETE FROM dav_sent; INSERT INTO dav_sent SELECT * FROM backup")
            .unwrap();
        assert!(number(NOW + 1) > last);
        conn.execute_batch("DELETE FROM dav_sent").unwrap();
        assert!(number(NOW + 1) > last);
        // A clock that is put back does not turn the order around.
        let ahead = number(NOW + 86_400);
        assert_eq!(number(NOW), ahead + 1);
        // Nor when the database has forgotten what a waiting message knows.
        conn.execute_batch("DELETE FROM dav_sent").unwrap();
        assert_eq!(after(ahead, NOW), ahead + 1);
    }

    #[test]
    fn the_newest_message_is_forgotten_in_the_end() {
        let conn = conn();
        let has_sent = |uid: &str| {
            let found = "SELECT EXISTS(SELECT 1 FROM dav_sent WHERE uid = ?1)";
            conn.query_row(found, [uid], |row| row.get::<_, bool>(0))
                .unwrap()
        };
        send(&conn, Method::Request, &["", ONE]);
        assert!(has_sent("e-1") && !has_sent("e-2"));
        let other = text::parse(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e-2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        let later = NOW + KEPT_SECONDS + 1;
        number(&conn, 0, Method::Request, &other.unwrap(), &[ANN], later).unwrap();
        assert!(!has_sent("e-1") && has_sent("e-2"));
    }
}
