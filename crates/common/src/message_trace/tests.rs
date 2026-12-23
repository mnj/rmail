use std::path::Path;

use rusqlite::Connection;

use super::*;
use crate::outbound::{QueueOptions, queue_outbound_with_options};
use crate::tracking::{TrackingHub, open_to_write, record, tracking_db_path};

const NOW: i64 = 1_790_000_000_000;

fn database(root: &Path) -> Connection {
    open_to_write(&tracking_db_path(root), Duration::from_secs(5)).unwrap()
}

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
    let queue = spool_dir(root, "queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::write(queue.join("17.x.eml"), "x").unwrap();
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
fn a_cancellation_that_is_written_first_reaches_everyone() {
    let root = root();
    let root = root.path();
    let held = |to: &str| Facts {
        due_at: Some(NOW / 1_000 + 3_600),
        ..from("a@example.net", Facts::of(to, Outcome::Held))
    };
    let cancelled = || Facts {
        outcome: Some(Outcome::Cancelled),
        ..Default::default()
    };
    let outcomes = |id: &str| -> Vec<_> {
        let found = super::search(root, &by(id)).unwrap().messages.remove(0);
        let recipients = found.recipients.into_iter();
        recipients
            .map(|one| (one.address, one.outcome, one.due_at))
            .collect()
    };
    // The web server and the mail service write independently.
    let late = [
        event("m1", NOW + 9, "cancelled", "", cancelled()),
        event("m1", NOW, "held", "", held("b@example.com")),
        event("m1", NOW + 1, "held", "", held("c@example.com")),
    ];
    for one in late {
        record(root, vec![one]).unwrap();
    }
    let all = |outcome| {
        ["b@example.com", "c@example.com"].map(|address| (address.to_string(), outcome, None))
    };
    assert_eq!(outcomes("m1"), all(Outcome::Cancelled));
    // With one of them in time.
    let late = [
        event("m2", NOW, "held", "", held("b@example.com")),
        event("m2", NOW + 9, "cancelled", "", cancelled()),
        event("m2", NOW + 1, "held", "", held("c@example.com")),
    ];
    record(root, late.to_vec()).unwrap();
    assert_eq!(outcomes("m2"), all(Outcome::Cancelled));
    // An older step for everyone does not undo what came after it.
    let late = [
        event("m3", NOW + 9, "held", "", held("b@example.com")),
        event("m3", NOW, "cancelled", "", cancelled()),
    ];
    record(root, late.to_vec()).unwrap();
    assert_eq!(outcomes("m3")[0].1, Outcome::Held);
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

/// Give message `id` to `to` a place in the spool, or none.
fn waiting(root: &Path, id: &str, at_ms: i64, to: &str, spool: Option<&str>) {
    let name = format!("{id}.eml");
    if let Some(spool) = spool {
        let dir = spool_dir(root, spool);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&name), "x").unwrap();
    }
    let facts = Facts {
        queue_file: Some(name),
        ..from("a@example.net", Facts::of(to, Outcome::Waiting))
    };
    record(root, vec![event(id, at_ms, "queued", "", facts)]).unwrap();
}

/// Every page of a search.
fn pages(root: &Path, mut search: Search) -> Vec<Summary> {
    let mut all = Vec::new();
    loop {
        let found = super::search(root, &search).unwrap();
        assert!(found.messages.len() <= search.limit);
        // A page says that there are more only when there are.
        assert!(found.next.is_none() || found.messages.len() == search.limit);
        all.extend(found.messages);
        match found.next {
            Some(next) => search.after = Some(next),
            None => return all,
        }
    }
}

#[test]
fn a_filter_finds_what_the_label_says() {
    let root = root();
    let root = root.path();
    let spools = [
        Some("queue"),
        None,
        Some("sent"),
        Some("inflight"),
        Some("dead"),
        None,
        Some("failed"),
    ];
    for number in 0..70 {
        let id = format!("m{number:02}");
        let spool = spools[number % spools.len()];
        waiting(root, &id, NOW + number as i64 / 3, "b@example.com", spool);
    }
    stored(root, "s1", NOW + 7, "a@example.net", "b@example.com");
    // Two recipients: one is known, nobody knows about the other.
    waiting(root, "two", NOW + 8, "far@example.org", None);
    let facts = Facts::of("b@example.com", Outcome::Delivered);
    record(root, vec![event("two", NOW + 8, "stored", "", facts)]).unwrap();

    for text in [
        "",
        "a@example.net",
        "example.net",
        "b@example.com",
        "example.com",
    ] {
        let everything = pages(root, by(text));
        let mut found = 0;
        for outcome in Outcome::ALL {
            let expected: Vec<_> = everything
                .iter()
                .filter(|message| {
                    message.recipients.iter().any(|recipient| {
                        recipient.outcome == outcome
                            // A search for a recipient is about that one.
                            && (!text.ends_with("example.com")
                                || recipient.address == "b@example.com")
                    })
                })
                .map(|message| message.id.clone())
                .collect();
            for limit in [1, 3, 50] {
                let search = Search {
                    outcome: Some(outcome),
                    limit,
                    ..by(text)
                };
                let page = pages(root, search);
                for message in &page {
                    assert_eq!(message.recipients[0].outcome, outcome);
                }
                let ids: Vec<_> = page.into_iter().map(|message| message.id).collect();
                assert_eq!(ids, expected, "{text:?} {outcome:?} by {limit}");
            }
            found += expected.len();
        }
        assert!(found >= everything.len());
        let unknown = everything
            .iter()
            .filter(|message| message.recipients[0].outcome == Outcome::Unknown);
        assert!(unknown.count() >= 20, "{text}");
    }
}

#[test]
fn a_rare_outcome_of_a_busy_sender_is_found_from_either_end() {
    let root = root();
    let root = root.path();
    let mut connection = database(root);
    let transaction = connection.transaction().unwrap();
    let busy = FEW_MESSAGES as i64 + 50;
    for number in 0..busy + 100 {
        let (sender, outcome) = match number {
            7 => ("news@busy.example", Outcome::Bounced),
            9 => ("other@busy.example", Outcome::Bounced),
            _ if number < busy => ("news@busy.example", Outcome::Delivered),
            _ => ("x@notbusy.example", Outcome::Bounced),
        };
        let facts = from(sender, Facts::of("b@example.com", outcome));
        apply(
            &transaction,
            &event(&format!("m{number}"), NOW + number, "stored", "", facts),
        )
        .unwrap();
    }
    transaction.commit().unwrap();
    for (text, expected) in [
        ("news@busy.example", &["m7"][..]),
        ("busy.example", &["m9", "m7"]),
        ("@busy.example", &["m9", "m7"]),
    ] {
        let search = Search {
            role: Role::Sender,
            outcome: Some(Outcome::Bounced),
            ..by(text)
        };
        assert_eq!(ids(root, &search), expected, "{text}");
    }
    // The sender is with each recipient, whichever was known first.
    let transaction = connection.transaction().unwrap();
    let late = |facts| event("late", NOW, "stored", "", facts);
    apply(
        &transaction,
        &late(Facts::of("b@example.com", Outcome::Junk)),
    )
    .unwrap();
    apply(
        &transaction,
        &late(from("S@busy.example", Facts::default())),
    )
    .unwrap();
    transaction.commit().unwrap();
    let sender: String = connection
        .query_row(
            "SELECT sender FROM message_recipients WHERE outcome = 'junk'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sender, "s@busy.example");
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
fn mail_received_by_an_earlier_version_again_is_not_passed_over_in_silence() {
    let root = root();
    let root = root.path();
    let since = || coverage(root).unwrap().searchable_since_ms.unwrap();
    let first = since();
    stored(root, "m1", NOW, "a@example.net", "b@example.com");
    // The outbound worker of an earlier version changes nothing about that.
    let old = Connection::open(tracking_db_path(root)).unwrap();
    old.execute(
        "INSERT INTO events(timestamp_ms, service, connection_id, direction, kind, phase, bytes_in, bytes_out)
         VALUES(?1, 'outbound', 'c', 'outbound', 'delivery', 'attempting', 0, 0)",
        [NOW],
    )
    .unwrap();
    assert_eq!(since(), first);
    old_event(
        &old,
        "m2",
        "command",
        "mail",
        "MAIL FROM:<x@example.net>",
        None,
    );
    let later = since();
    assert!(later > first && later > tracking::now_millis() - 60_000);
    drop(TrackingHub::start(root, "smtpd").unwrap());
    assert_eq!(since(), later);
}

#[test]
fn reading_an_old_history_leaves_it_as_it_is() {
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
    // Nor does it matter to readers that somebody writes.
    old.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(ids(root, &by("a@example.net")).is_empty());
    assert_eq!(coverage(root).unwrap().oldest_ms, Some(NOW));
    let told = history(root, "old").unwrap().unwrap();
    assert_eq!(told.events.len(), 1);
    assert_eq!(told.steps.len(), 1);
    assert_eq!(tracking::recent_events(root, 5, None).unwrap().len(), 1);
    old.execute_batch("COMMIT").unwrap();
    let tables: i64 = old
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 1);
}

#[test]
fn services_that_start_together_migrate_once() {
    let root = tempfile::tempdir().unwrap();
    drop(old_history(root.path()));
    let path = tracking_db_path(root.path());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| drop(open_to_write(&path, Duration::from_secs(5)).unwrap()));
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
    let mut connection = database(root);
    connection
        .execute("DELETE FROM events WHERE timestamp_ms < ?1", [NOW + 20])
        .unwrap();
    // The clock was wrong for one message; it does not speak for the others.
    connection
        .execute(
            "UPDATE events SET id = 0, timestamp_ms = ?1 WHERE message_id = 'm3'",
            [NOW + 1_000_000_000],
        )
        .unwrap();
    assert_eq!(without_events(&connection, 1).unwrap().len(), 1);
    let gone = without_events(&connection, 10).unwrap();
    assert_eq!(gone.len(), 2);
    connection
        .execute(
            "UPDATE events SET timestamp_ms = ?1 WHERE message_id = 'm3'",
            [NOW + 20],
        )
        .unwrap();
    let gone = without_events(&connection, 10).unwrap();
    assert_eq!(gone.len(), 1);
    read_ahead(&connection, gone[0]).unwrap();
    let transaction = connection.transaction().unwrap();
    remove(&transaction, gone[0]).unwrap();
    transaction.commit().unwrap();
    assert!(without_events(&connection, 10).unwrap().is_empty());
    assert_eq!(ids(root, &by("")), ["m3", "m1"]);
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
    assert!(in_time::<i64>(Err(error.into())).unwrap().is_none());
    assert!(in_time::<i64>(Err(anyhow::anyhow!("other"))).is_err());
}

#[test]
fn a_search_shows_what_it_found_when_the_disk_is_slow() {
    let root = root();
    let root = root.path();
    for number in 0..7 {
        let id = format!("m{number}");
        stored(root, &id, NOW + number, "a@example.net", "b@example.com");
    }
    let connection = database(root);
    let page = |text: &str, after: Option<&str>, looking| {
        let after = after.map(|after| parse_position(after).unwrap());
        find(root, &connection, text, &by(text), after, looking).unwrap()
    };
    for text in ["", "example.net", "b@example.com", "m"] {
        // No time at all, and still each page gets further.
        let (mut seen, mut after) = (Vec::new(), None);
        loop {
            let found = page(text, after.as_deref(), Duration::ZERO);
            assert!(found.messages.len() <= 1);
            seen.extend(found.messages.into_iter().map(|one| one.id));
            after = found.next;
            if after.is_none() {
                break;
            }
        }
        if text != "m" {
            assert_eq!(seen, ["m6", "m5", "m4", "m3", "m2", "m1", "m0"], "{text}");
        }
        let found = page(text, None, LOOKING_TIME);
        assert!(found.next.is_none() && found.messages.len() == seen.len());
    }

    // Stopped before anything was found out: once more from the start.
    let mut stopped = Connection::open(tracking_db_path(root)).unwrap();
    stopped.progress_handler(1, Some(|| true)).unwrap();
    let found = find(root, &stopped, "", &by(""), None, LOOKING_TIME).unwrap();
    assert!(found.messages.is_empty());
    let next = found.next.unwrap();
    assert_eq!(page("", Some(&next), LOOKING_TIME).messages.len(), 7);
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
