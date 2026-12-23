use std::path::Path;

use rusqlite::Connection;

use super::*;
use crate::outbound::{QueueOptions, queue_outbound_with_options};
use crate::tracking::{TrackingHub, open_tracking_db, record, tracking_db_path};

const NOW: i64 = 1_790_000_000_000;

fn root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    // The service that receives mail makes the history.
    drop(TrackingHub::start(root.path(), "smtpd").unwrap());
    root
}

fn event(id: &str, at_ms: i64, phase: &str, detail: &str, facts: Facts) -> TrackingEvent {
    let kind = if ["attempting", "delivered", "retry_scheduled", "failed"].contains(&phase) {
        "delivery"
    } else {
        "message"
    };
    let mut event = TrackingEvent::about("smtpd", id, kind, phase, facts);
    event.timestamp_ms = at_ms;
    event.detail = (!detail.is_empty()).then(|| detail.to_string());
    event
}

fn from(sender: &str, facts: Facts) -> Facts {
    Facts {
        sender: Some(sender.to_string()),
        ..facts
    }
}

/// A message `id` from `sender`, stored for `recipient`.
fn stored(root: &Path, id: &str, at_ms: i64, sender: &str, recipient: &str) {
    let facts = from(sender, Facts::of(recipient, Outcome::Delivered));
    record(root, vec![event(id, at_ms, "stored", "", facts)]).unwrap();
}

fn by(text: &str) -> Search {
    Search {
        text: text.to_string(),
        limit: 50,
        ..Default::default()
    }
}

fn ids(root: &Path, search: &Search) -> Vec<String> {
    let found = super::search(root, search).unwrap();
    found.messages.into_iter().map(|one| one.id).collect()
}

#[test]
fn a_message_is_found_by_whom_and_what_it_was() {
    let root = root();
    let root = root.path();
    let facts = Facts {
        header_id: Some(" <Mixed.Case+1@mail.example.net> ".to_string()),
        targets: vec!["ann@example.com".into(), "far@example.org".into()],
        ..from(
            "Sender@Example.NET",
            Facts::of("Team@example.com", Outcome::Unfinished),
        )
    };
    let queued = Facts {
        queue_file: Some("17.x.eml".to_string()),
        ..Facts::of("far@example.org", Outcome::Waiting)
    };
    record(
        root,
        vec![
            event("m1", NOW, "recipient_accepted", "", facts),
            event("m1", NOW + 1, "queued", "", queued),
        ],
    )
    .unwrap();
    stored(root, "m2", NOW + 5, "other@example.net", "bob@example.com");

    for text in [
        "sender@example.net",
        " SENDER@example.NET ",
        "<sender@example.net>",
        "team@example.com",
        "ann@example.com",
        "far@example.org",
        "example.org",
        "@example.org",
        "Mixed.Case+1@mail.example.net",
        "<Mixed.Case+1@mail.example.net>",
        "m1",
        "17.x.eml",
        "te",
        "far@exa",
    ] {
        assert_eq!(ids(root, &by(text)), ["m1"], "{text}");
    }
    assert_eq!(ids(root, &by("example.com")), ["m2", "m1"]);
    assert_eq!(ids(root, &by("")), ["m2", "m1"]);
    for text in ["ann", "example.net", "sender@example.net"] {
        let as_role = |role| ids(root, &Search { role, ..by(text) }).contains(&"m1".to_string());
        assert_eq!(as_role(Role::Sender), text != "ann", "{text}");
        assert_eq!(as_role(Role::Recipient), text == "ann", "{text}");
    }
    // What matched comes first among the recipients.
    let found = super::search(root, &by("team@example.com")).unwrap();
    assert_eq!(found.messages[0].recipients[0].address, "team@example.com");
    assert_eq!(found.messages[0].recipient_count, 3);

    let filtered = |outcome, from_ms, to_ms| {
        let search = Search {
            outcome,
            from_ms,
            to_ms,
            ..by("example.com")
        };
        ids(root, &search)
    };
    assert_eq!(filtered(Some(Outcome::Delivered), None, None), ["m2"]);
    assert_eq!(filtered(Some(Outcome::Unfinished), None, None), ["m1"]);
    assert_eq!(filtered(None, Some(NOW + 1), None), ["m2"]);
    assert_eq!(filtered(None, None, Some(NOW + 4)), ["m1"]);
    let waiting = Search {
        outcome: Some(Outcome::Waiting),
        ..by("sender@example.net")
    };
    assert_eq!(ids(root, &waiting), ["m1"]);
    let waiting = Search {
        outcome: Some(Outcome::Waiting),
        ..by("")
    };
    assert_eq!(ids(root, &waiting), ["m1"]);
}

#[test]
fn pages_show_every_message_once() {
    let root = root();
    let root = root.path();
    // Several arrive at the same moment, and some match in two ways.
    for number in 0..23 {
        let sender = if number % 3 == 0 {
            "ann@example.com"
        } else {
            "bob@example.net"
        };
        let id = format!("m{number:02}");
        stored(root, &id, NOW + number / 4, sender, "ann@example.com");
    }
    for limit in [1, 4, 7, 23] {
        for text in ["ann@example.com", "example.com", "", "ann"] {
            let mut search = Search { limit, ..by(text) };
            let mut seen = Vec::new();
            loop {
                let found = super::search(root, &search).unwrap();
                assert!(found.messages.len() <= limit);
                seen.extend(found.messages.into_iter().map(|one| one.id));
                match found.next {
                    Some(next) => search.after = Some(next),
                    None => break,
                }
            }
            let mut expected: Vec<_> = (0..23).map(|number| format!("m{number:02}")).collect();
            expected.reverse();
            assert_eq!(seen, expected, "{text} by {limit}");
        }
    }
}

#[test]
fn hostile_input_is_only_text() {
    let root = root();
    let root = root.path();
    stored(root, "m1", NOW, "ann@example.com", "bob@example.net");
    for text in [
        "%",
        "_nn@example.com",
        "a%",
        "*",
        "ann@example.co_",
        "' OR 1=1 --",
        "\"",
        "@",
        "@%",
        "<>",
        "ann@example.com' --",
        "\u{10ffff}",
        "%@example.com",
    ] {
        assert_eq!(ids(root, &by(text)), [""; 0], "{text:?}");
    }
    for refused in [
        "x".repeat(MAX_QUERY_BYTES + 1),
        "a\0b".into(),
        "a\nb".into(),
    ] {
        assert!(super::search(root, &by(&refused)).is_err());
        assert!(history(root, &refused).unwrap().is_none());
    }
    for after in [
        "",
        "1",
        "x.y",
        "1.2.3",
        "99999999999999999999.1",
        "1.2; DROP",
    ] {
        let search = Search {
            after: Some(after.to_string()),
            ..by("ann")
        };
        assert!(super::search(root, &search).is_err(), "{after:?}");
    }
    let search = Search {
        limit: usize::MAX,
        from_ms: Some(i64::MIN),
        to_ms: Some(i64::MAX),
        ..by("ann")
    };
    assert_eq!(ids(root, &search), ["m1"]);
    assert!(Outcome::parse("%").is_err());
    assert!(Role::parse("").is_err());

    // What strangers send is cut and has no control characters.
    let long = format!("{}@example.com", "ä".repeat(5_000));
    let facts = Facts {
        header_id: Some(format!("<a\r\n\u{1b}[2J{}>", "x".repeat(5_000))),
        targets: vec![long.clone(); 500],
        host: Some("h\0".repeat(5_000)),
        ..from(&long, Facts::of(long.clone(), Outcome::Refused))
    };
    record(
        root,
        vec![event("m2", NOW, "recipient_refused", &long, facts)],
    )
    .unwrap();
    let told = history(root, "m2").unwrap().unwrap();
    let message = told.message.unwrap();
    assert!(message.sender.unwrap().len() <= MAX_ADDRESS_BYTES);
    assert!(message.recipients[0].address.len() <= MAX_ADDRESS_BYTES);
    assert!(message.recipients[0].reason.as_ref().unwrap().len() <= MAX_REASON_BYTES);
    let header_id = message.header_id.unwrap();
    assert!(header_id.len() <= MAX_FACT_BYTES && !header_id.contains(char::is_control));
    let facts = told.events[0].facts.as_ref().unwrap();
    assert_eq!(facts.targets.len(), MAX_TARGETS);
}

#[test]
fn the_start_of_too_many_addresses_is_said_to_be() {
    let root = root();
    let root = root.path();
    for number in 0..MAX_COMPLETIONS + 5 {
        let to = format!("user{number:03}@example.com");
        stored(root, &format!("m{number}"), NOW, "a@example.net", &to);
    }
    let found = super::search(root, &by("user")).unwrap();
    assert_eq!(found.messages.len(), MAX_COMPLETIONS);
    assert!(found.too_many_addresses);
    let found = super::search(root, &by("user01")).unwrap();
    assert_eq!(found.messages.len(), 10);
    assert!(!found.too_many_addresses);
    // An address that exists is not also the start of others.
    stored(root, "exact", NOW, "a@example.net", "user001@example.co");
    assert_eq!(ids(root, &by("user001@example.co")), ["exact"]);
}

#[test]
fn steps_that_arrive_late_do_not_undo_later_ones() {
    let root = root();
    let root = root.path();
    let to = "far@example.org";
    let of = |outcome| Facts::of(to, outcome);
    record(
        root,
        vec![
            event("m1", NOW + 9, "delivered", "", of(Outcome::Delivered)),
            event("m1", NOW + 2, "queued", "", of(Outcome::Waiting)),
            event("m1", NOW, "recipient_accepted", "", of(Outcome::Unfinished)),
        ],
    )
    .unwrap();
    let told = history(root, "m1").unwrap().unwrap();
    assert_eq!(
        told.message.unwrap().recipients[0].outcome,
        Outcome::Delivered
    );
    let steps: Vec<_> = told.steps.iter().map(|step| step.at_ms - NOW).collect();
    assert_eq!(steps, [0, 2, 9]);
}

#[test]
fn an_outcome_for_everyone_leaves_those_that_have_one() {
    let root = root();
    let root = root.path();
    let everyone = |outcome| Facts {
        outcome: Some(outcome),
        ..Default::default()
    };
    let accepted = |to: &str| from("a@example.net", Facts::of(to, Outcome::Unfinished));
    let status = "554 5.7.1 Message rejected by DMARC policy";
    let mut refused = event(
        "m1",
        NOW + 5,
        "content_refused",
        status,
        everyone(Outcome::Refused),
    );
    refused.smtp_code = Some(554);
    record(
        root,
        vec![
            event(
                "m1",
                NOW,
                "recipient_accepted",
                "",
                accepted("one@example.com"),
            ),
            event(
                "m1",
                NOW,
                "recipient_accepted",
                "",
                accepted("two@example.com"),
            ),
            event(
                "m1",
                NOW + 1,
                "stored",
                "",
                Facts::of("one@example.com", Outcome::Junk),
            ),
            refused,
            event(
                "m2",
                NOW,
                "sender_refused",
                "554 blocked",
                from("spam@example.org", everyone(Outcome::Refused)),
            ),
            event("m3", NOW, "accepted", "", everyone(Outcome::Forwarded)),
        ],
    )
    .unwrap();
    let recipients = |id: &str| {
        history(root, id)
            .unwrap()
            .unwrap()
            .message
            .unwrap()
            .recipients
    };
    let one = recipients("m1");
    assert_eq!(one[0].outcome, Outcome::Junk);
    assert_eq!(one[1].outcome, Outcome::Refused);
    assert_eq!(one[1].reason.as_deref(), Some(status));
    assert_eq!(one[1].smtp_code, Some(554));
    // Refused before a recipient was named, it is still found by outcome.
    assert_eq!(recipients("m2")[0].address, "");
    let search = Search {
        outcome: Some(Outcome::Refused),
        ..by("spam@example.org")
    };
    assert_eq!(ids(root, &search), ["m2"]);
    assert!(recipients("m3").is_empty());
}

#[test]
fn a_waiting_message_is_what_the_queue_says() {
    let root = root();
    let root = root.path();
    let options = QueueOptions {
        tracking_id: Some("m1".to_string()),
        ..Default::default()
    };
    let queued =
        queue_outbound_with_options(root, "far@example.org", b"A: b\r\n\r\nx\r\n", None, options)
            .unwrap();
    let name = queue_file(&queued).unwrap();
    let facts = Facts {
        queue_file: Some(name.clone()),
        ..Facts::of("far@example.org", Outcome::Waiting)
    };
    record(root, vec![event("m1", NOW, "queued", "", facts)]).unwrap();
    let now = || {
        let found = super::search(root, &by("m1")).unwrap();
        found.messages[0].recipients[0].clone()
    };
    let first = now();
    assert_eq!(first.outcome, Outcome::Waiting);
    assert_eq!(first.state, "Waiting for the first attempt to send it");
    assert_eq!(
        first.queued,
        Some(Queued {
            spool: "queue",
            name: name.clone()
        })
    );

    // An outbound worker of an earlier version says nothing here.
    let sidecar = control_path_for_eml(&queued);
    let mut control: QueueControl =
        serde_json::from_slice(&std::fs::read(&sidecar).unwrap()).unwrap();
    control.attempts = 3;
    control.next_try = Some(1_790_000_600);
    control.last_error = Some("RCPT TO rejected: 451 4.7.1 (Greylisted)".to_string());
    control.last_smtp_code = Some(451);
    std::fs::write(&sidecar, serde_json::to_vec(&control).unwrap()).unwrap();
    let later = now();
    assert_eq!(
        later.state,
        "Waiting: the server for example.org did not take it in 3 attempts"
    );
    assert_eq!(later.reason, control.last_error);
    assert_eq!(later.smtp_code, Some(451));
    assert_eq!(later.due_at, Some(1_790_000_600));

    let mut from = queued;
    for (spool, outcome, link) in [
        ("inflight", Outcome::Waiting, true),
        ("failed", Outcome::Bounced, true),
        ("dead", Outcome::Bounced, false),
        ("sent", Outcome::Delivered, false),
    ] {
        let dir = spool_dir(root, spool);
        std::fs::create_dir_all(&dir).unwrap();
        let to = dir.join(&name);
        std::fs::rename(&from, &to).unwrap();
        from = to;
        let now = now();
        assert_eq!(
            (now.outcome, now.queued.is_some()),
            (outcome, link),
            "{spool}"
        );
    }
    std::fs::remove_file(&from).unwrap();
    assert_eq!(now().outcome, Outcome::Unknown);

    // A name from the history never leads out of the spool.
    for name in ["../../etc/passwd", "..", "", "/etc/passwd", "a\0b"] {
        assert!(locate(root, name).is_none(), "{name:?}");
    }
}

#[test]
fn messages_made_from_another_are_linked_both_ways() {
    let root = root();
    let root = root.path();
    let facts = Facts {
        header_id: Some("<same@example.net>".to_string()),
        ..from(
            "a@example.net",
            Facts::of("b@example.com", Outcome::Bounced),
        )
    };
    record(
        root,
        vec![event("m1", NOW, "failed", "550 no", facts.clone())],
    )
    .unwrap();
    record(root, vec![event("m2", NOW, "stored", "", facts)]).unwrap();
    let link = Link::new("smtpd", "m1", "m3");
    let events = link.queued("a@example.net", Path::new("/x/9.a.eml"), None);
    record(root, events.into()).unwrap();

    let related = |id: &str| {
        let told = history(root, id).unwrap().unwrap();
        let related = told.related.into_iter();
        related
            .map(|one| (one.relation, one.message.id))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        related("m1"),
        [
            ("result", "m3".to_string()),
            ("same_message_id", "m2".to_string())
        ]
    );
    assert_eq!(related("m3"), [("source", "m1".to_string())]);
    // The Message-ID and the queue file name lead there as well.
    assert_eq!(history(root, "9.a.eml").unwrap().unwrap().id, "m3");
    assert_eq!(
        history(root, "<same@example.net>").unwrap().unwrap().id,
        "m2"
    );
    assert!(history(root, "nothing").unwrap().is_none());
}

/// The table as the versions before this one made it.
fn old_history(root: &Path) -> Connection {
    let path = tracking_db_path(root);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let old = Connection::open(path).unwrap();
    old.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE events(
             id INTEGER PRIMARY KEY,
             timestamp_ms INTEGER NOT NULL,
             service TEXT NOT NULL,
             connection_id TEXT NOT NULL,
             message_id TEXT,
             direction TEXT NOT NULL,
             kind TEXT NOT NULL,
             phase TEXT NOT NULL,
             peer_addr TEXT,
             local_addr TEXT,
             detail TEXT,
             smtp_code INTEGER,
             bytes_in INTEGER NOT NULL,
             bytes_out INTEGER NOT NULL
         );
         CREATE INDEX events_message_id ON events(message_id, id);
         CREATE INDEX events_connection_id ON events(connection_id, id);
         CREATE INDEX events_timestamp ON events(timestamp_ms, id);",
    )
    .unwrap();
    old
}

/// How the versions before this one write an event.
fn old_event(old: &Connection, id: &str, kind: &str, phase: &str, detail: &str, code: Option<u16>) {
    old.execute(
        "INSERT INTO events(timestamp_ms, service, connection_id, message_id, direction, kind, phase, peer_addr, local_addr, detail, smtp_code, bytes_in, bytes_out)
         VALUES(?1, 'smtpd', 'conn', ?2, 'inbound', ?3, ?4, NULL, NULL, ?5, ?6, 0, 0)",
        rusqlite::params![NOW, id, kind, phase, detail, code],
    )
    .unwrap();
}

#[test]
fn an_old_history_is_kept_and_found_by_id() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let old = old_history(root);
    old_event(
        &old,
        "old",
        "command",
        "mail",
        "MAIL FROM:<a@example.net>",
        None,
    );
    old_event(
        &old,
        "old",
        "reply",
        "smtp_reply",
        "550 5.1.1 No such user",
        Some(550),
    );
    old_event(
        &old,
        "old",
        "delivery",
        "attempting",
        "attempt 2 for 17.eml",
        None,
    );

    // A reader alone does not say that messages are recorded now.
    assert!(
        super::search(root, &by("a@example.net"))
            .unwrap()
            .messages
            .is_empty()
    );
    assert_eq!(coverage(root).unwrap().searchable_since_ms, None);
    drop(TrackingHub::start(root, "outbound").unwrap());
    assert_eq!(coverage(root).unwrap().searchable_since_ms, None);
    drop(TrackingHub::start(root, "smtpd").unwrap());
    let first = coverage(root).unwrap();
    assert_eq!(first.oldest_ms, Some(NOW));
    let since = first.searchable_since_ms.unwrap();
    assert!((since - tracking::now_millis()).abs() < 60_000);
    // Once and for all.
    std::thread::sleep(Duration::from_millis(5));
    drop(TrackingHub::start(root, "smtpd").unwrap());
    assert_eq!(coverage(root).unwrap().searchable_since_ms, Some(since));

    // The service of the old version goes on next to the new ones.
    old_event(&old, "old", "delivery", "delivered", "17.eml", Some(250));
    let told = history(root, "old").unwrap().unwrap();
    assert!(told.message.is_none());
    assert_eq!(told.events.len(), 4);
    let steps: Vec<_> = told.steps.iter().map(|step| step.text.as_str()).collect();
    assert_eq!(
        steps,
        [
            "The sending server said: MAIL FROM:<a@example.net>",
            "This server answered: 550 5.1.1 No such user",
            "Attempt 2 to send it",
            "The recipient's server took it",
        ]
    );
    assert_eq!(told.steps[1].level, Level::Bad);
}

#[test]
fn services_that_start_together_migrate_once() {
    let root = tempfile::tempdir().unwrap();
    drop(old_history(root.path()));
    let path = tracking_db_path(root.path());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| drop(open_tracking_db(&path).unwrap()));
        }
    });
    stored(root.path(), "m1", NOW, "a@example.net", "b@example.com");
    assert_eq!(ids(root.path(), &by("b@example.com")), ["m1"]);
}

#[test]
fn messages_go_with_their_last_event() {
    let root = root();
    let root = root.path();
    for (id, at_ms) in [("m1", NOW), ("m2", NOW + 10), ("m3", NOW + 20)] {
        stored(root, id, at_ms, "a@example.net", "b@example.com");
    }
    // Still being tried when others are long gone.
    let retry = Facts::of("b@example.com", Outcome::Waiting);
    record(
        root,
        vec![event("m1", NOW + 30, "retry_scheduled", "", retry)],
    )
    .unwrap();
    let mut connection = open_tracking_db(&tracking_db_path(root)).unwrap();
    connection
        .execute("DELETE FROM events WHERE timestamp_ms < ?1", [NOW + 20])
        .unwrap();
    let mut prune = |batch| {
        let transaction = connection.transaction().unwrap();
        let removed = super::prune(&transaction, batch).unwrap();
        transaction.commit().unwrap();
        removed
    };
    assert_eq!(prune(1), 1);
    assert_eq!(prune(1), 0);
    assert_eq!(ids(root, &by("")), ["m3", "m1"]);
    let connection = open_tracking_db(&tracking_db_path(root)).unwrap();
    let left: i64 = connection
        .query_row("SELECT COUNT(*) FROM message_recipients", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(left, 2);
}

#[test]
fn automatic_filing_is_found_by_message_id() {
    let root = root();
    let root = root.path();
    let facts = Facts {
        header_id: Some("<one@example.net>".to_string()),
        ..from(
            "a@example.net",
            Facts::of("b@example.com", Outcome::Delivered),
        )
    };
    record(root, vec![event("m1", NOW, "stored", "", facts)]).unwrap();
    let id = |header, account| tracking_id_of(root, header, account).unwrap();
    assert_eq!(
        id("<one@example.net>", "B@example.com").as_deref(),
        Some("m1")
    );
    // Not somebody else's copy, and not every message without an ID.
    assert_eq!(id("<one@example.net>", "c@example.com"), None);
    assert_eq!(id("", "b@example.com"), None);
}

#[test]
fn a_search_ends_when_its_time_is_up() {
    let connection = Connection::open_in_memory().unwrap();
    let _limit = Limit::start(&connection, Duration::from_millis(20));
    let error = connection
        .query_row(
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT COUNT(*) FROM n",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_err();
    let error = explain_interrupt(error.into()).to_string();
    assert!(error.contains("took too long"), "{error}");
}

#[test]
fn a_message_without_a_history_is_no_error() {
    let root = tempfile::tempdir().unwrap();
    assert!(
        super::search(root.path(), &by("a@example.com"))
            .unwrap()
            .messages
            .is_empty()
    );
    assert!(history(root.path(), "m1").unwrap().is_none());
    record(
        root.path(),
        vec![event("m1", NOW, "stored", "", Facts::default())],
    )
    .unwrap();
    assert!(!tracking_db_path(root.path()).exists());
}
