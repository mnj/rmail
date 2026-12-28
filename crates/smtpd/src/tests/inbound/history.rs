//! The history an administrator reads about a message
//! ([`rmail_common::message_trace`]).

use rmail_common::message_trace::{self, History, Outcome, Recipient, Search};
use rmail_common::tracking::{TrackingEvent, TrackingHub};

use super::*;

const PLAIN: &str = "Message-ID: <one@remote.test>\r\nFrom: a@remote.test\r\nSubject: The secret plan\r\n\r\nNobody may know\r\n";

/// What the tracking hub would have written about the messages of `sender`,
/// and about those they led to. Every test uses senders of its own, as all
/// tests share the captured events.
fn written(fixture: &Fixture, sender: &str) -> Vec<History> {
    drop(TrackingHub::start(&fixture.mail_root, "smtpd").unwrap());
    let all = TRACKING_TEST_EVENTS.lock().unwrap().clone();
    let mut ids: Vec<String> = Vec::new();
    for event in &all {
        let (Some(id), Some(facts)) = (&event.message_id, &event.facts) else {
            continue;
        };
        let known = |id: &String| ids.contains(id);
        if !known(id)
            && (facts.sender.as_deref() == Some(sender) || facts.parent.as_ref().is_some_and(known))
        {
            ids.push(id.clone());
        }
    }
    let about =
        |event: &TrackingEvent| event.message_id.as_ref().is_some_and(|id| ids.contains(id));
    let events: Vec<_> = all.into_iter().filter(about).collect();
    let text = rmail_common::serde_json::to_string(&events).unwrap();
    assert!(!text.contains("secret plan") && !text.contains("Nobody may know"));
    rmail_common::tracking::record(&fixture.mail_root, events).unwrap();
    ids.iter()
        .map(|id| {
            message_trace::history(&fixture.mail_root, id)
                .unwrap()
                .unwrap()
        })
        .collect()
}

fn found(fixture: &Fixture, text: &str) -> usize {
    let search = Search {
        text: text.to_string(),
        limit: 50,
        ..Default::default()
    };
    let found = message_trace::search(&fixture.mail_root, &search).unwrap();
    found.messages.len()
}

fn recipient<'a>(history: &'a History, address: &str) -> &'a Recipient {
    let recipients = &history.message.as_ref().unwrap().recipients;
    recipients
        .iter()
        .find(|one| one.address == address)
        .unwrap_or_else(|| panic!("{address} is not among {recipients:?}"))
}

fn steps(history: &History) -> Vec<&str> {
    history
        .steps
        .iter()
        .map(|step| step.text.as_str())
        .collect()
}

fn detail<'a>(history: &'a History, step: &str) -> Option<&'a str> {
    let step = history.steps.iter().find(|one| one.text.starts_with(step));
    step.unwrap_or_else(|| panic!("no step {:?}", steps(history)))
        .detail
        .as_deref()
}

#[tokio::test]
async fn a_message_to_an_alias_is_followed_to_everyone_behind_it() {
    let fixture =
        Fixture::new().alias("team@example.test", &["user@example.test", "far@away.test"]);
    let reply = fixture
        .send("alias@trace.test", &["team@example.test"], PLAIN)
        .await;
    assert!(reply.starts_with("250 "), "{reply}");

    let written = written(&fixture, "alias@trace.test");
    let [history] = &written[..] else {
        panic!("{written:?}");
    };
    assert_eq!(
        recipient(history, "user@example.test").outcome,
        Outcome::Delivered
    );
    let far = recipient(history, "far@away.test");
    assert_eq!(far.outcome, Outcome::Waiting);
    assert_eq!(far.queued.as_ref().unwrap().spool, "queue");
    let team = recipient(history, "team@example.test");
    assert_eq!((team.outcome, &team.reason), (Outcome::Forwarded, &None));
    assert_eq!(
        steps(history),
        [
            "Accepted team@example.test as a recipient, which stands for user@example.test, far@away.test",
            "Received the message from alias@trace.test through client.test, not encrypted",
            "Stored in INBOX for user@example.test",
            "Put in the queue to be sent to far@away.test (through team@example.test)",
            "Told the sending server that the message arrived",
        ]
    );
    for text in [
        "alias@trace.test",
        "team@example.test",
        "far@away.test",
        "away.test",
        "<one@remote.test>",
    ] {
        assert_eq!(found(&fixture, text), 1, "{text}");
    }
}

/// A message that is not passed on because nothing shows that it is from the
/// domain it names.
#[tokio::test]
async fn a_message_left_out_of_a_forward_says_why() {
    const WHY: &str = "either DKIM nor SPF shows that the message is from the domain";
    let fixture = Fixture::new()
        .alias("both@example.test", &["user@example.test", "far@away.test"])
        .alias("away@example.test", &["far@away.test"])
        .script("redirect \"other@away.test\";");
    for (n, to) in ["both@example.test", "away@example.test"]
        .into_iter()
        .enumerate()
    {
        let sender = format!("unproved{n}@example.test");
        fixture.results(
            &sender,
            AuthenticationResults {
                spf: Some("fail".into()),
                ..Default::default()
            },
        );
        let message = PLAIN
            .replace("a@remote.test", &sender)
            .replace("<one@", &format!("<unproved{n}@"));
        let reply = fixture.send(&sender, &[to], message).await;
        assert_eq!(reply.starts_with("250 "), n == 0, "{reply}");
        let written = written(&fixture, &sender);
        let [history] = &written[..] else {
            panic!("{written:?}");
        };
        let far = recipient(history, "far@away.test");
        assert_eq!(far.outcome, Outcome::Refused);
        assert!(far.reason.as_deref().unwrap().contains(WHY), "{far:?}");
        let step = detail(history, "Not delivered for far@away.test");
        assert!(step.unwrap().contains(WHY), "{step:?}");
        if n == 0 {
            // The filter rules of the one here wanted to pass it on as well.
            let step = detail(history, "Not passed on to other@away.test");
            assert!(step.unwrap().contains(WHY), "{step:?}");
            let user = recipient(history, "user@example.test");
            assert_eq!(user.outcome, Outcome::Delivered);
        }
    }
}

#[tokio::test]
async fn refusals_say_why() {
    let fixture = Fixture::new();
    let commands = "MAIL FROM:<refused@trace.test>\r\nRCPT TO:<nobody@example.test>\r\n\
         RCPT TO:<user@example.test> BOGUS=1\r\nRCPT TO:<not an address\r\n\
         MAIL FROM:<nested@trace.test>\r\nRSET\r\n\
         MAIL FROM:<refused@trace.test> SIZE=999999999999\r\n";
    fixture.run(commands).await;
    let written = written(&fixture, "refused@trace.test");
    let [unknown, large] = &written[..] else {
        panic!("{written:?}");
    };
    let nobody = recipient(unknown, "nobody@example.test");
    assert_eq!(nobody.outcome, Outcome::Refused);
    assert_eq!(nobody.smtp_code, Some(550));
    assert!(nobody.reason.as_ref().unwrap().starts_with("550 5."));
    // The parameter was refused before the address was read.
    assert_eq!(unknown.message.as_ref().unwrap().recipients.len(), 1);
    let nobody = recipient(large, "");
    assert_eq!(nobody.outcome, Outcome::Refused);
    assert_eq!(
        detail(large, "Refused at the start"),
        Some("552 5.3.4 Message size exceeds fixed maximum")
    );
    assert_eq!(found(&fixture, "nested@trace.test"), 0);
}

#[tokio::test]
async fn a_message_that_never_came_and_a_refused_one_are_told_apart() {
    let fixture = Fixture::new();
    fixture
        .run("MAIL FROM:<gone@trace.test>\r\nRCPT TO:<user@example.test>\r\nRSET\r\n")
        .await;
    let two_authors = "From: a@remote.test\r\nFrom: b@remote.test\r\n\r\nx\r\n";
    fixture
        .send("gone@trace.test", &["user@example.test"], two_authors)
        .await;
    let written = written(&fixture, "gone@trace.test");
    let outcomes: Vec<_> = written
        .iter()
        .map(|history| recipient(history, "user@example.test").outcome)
        .collect();
    assert_eq!(outcomes, [Outcome::Unfinished, Outcome::Refused]);
    assert_eq!(
        detail(&written[1], "Refused the message"),
        Some("554 5.6.0 Message has more than one From header field")
    );
}

#[tokio::test]
async fn greylisting_is_a_refusal_for_now() {
    let fixture = Fixture::new();
    let security = SecurityConfig {
        greylist_enabled: true,
        ..Default::default()
    };
    let (mut client, server) = duplex(64 * 1024);
    let server = tokio::spawn(process_stream(
        Box::new(server),
        fixture.mail_root.to_string_lossy().to_string(),
        None,
        Some(fixture.db_path.to_string_lossy().to_string()),
        Some("192.0.2.44:2525".parse().unwrap()),
        false,
        false,
        true,
        Arc::new(security),
        SmtpService::Mta,
        None,
    ));
    client
        .write_all(
            b"EHLO client.test\r\nMAIL FROM:<grey@trace.test>\r\n\
              RCPT TO:<user@example.test>\r\nQUIT\r\n",
        )
        .await
        .unwrap();
    let mut replies = String::new();
    client.read_to_string(&mut replies).await.unwrap();
    server.await.unwrap().unwrap();

    let written = written(&fixture, "grey@trace.test");
    let user = recipient(&written[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Deferred);
    let reason = "451 4.7.1 Greylisted, please try again later";
    assert_eq!(user.reason.as_deref(), Some(reason));
}

#[tokio::test]
async fn junk_has_a_reason() {
    let mut fixture = Fixture::new();
    let policy = |policy: &str| AuthenticationResults {
        dmarc: Some(policy.to_string()),
        dmarc_domain: Some("bank.test".to_string()),
        ..Default::default()
    };
    fixture.results("junk@trace.test", policy("quarantine"));
    fixture
        .send("junk@trace.test", &["user@example.test"], PLAIN)
        .await;
    fixture.enforce_dmarc = true;
    fixture.results("forged@trace.test", policy("reject"));
    fixture
        .send("forged@trace.test", &["user@example.test"], PLAIN)
        .await;

    let junk = written(&fixture, "junk@trace.test");
    assert_eq!(fixture.junk().len(), 1);
    let user = recipient(&junk[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Junk);
    assert_eq!(
        user.reason.as_deref(),
        Some(
            "Neither SPF nor DKIM shows that it comes from bank.test, whose DMARC policy asks for \"quarantine\""
        )
    );
    let forged = written(&fixture, "forged@trace.test");
    let user = recipient(&forged[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Refused);
    assert_eq!(
        user.reason.as_deref(),
        Some("554 5.7.1 Message rejected by DMARC policy")
    );
}

#[tokio::test]
async fn the_next_message_of_a_connection_does_not_inherit_the_reason() {
    let fixture = Fixture::new();
    rmail_common::db::add_mailbox(&fixture.db_path, "small@example.test", None, None, None)
        .unwrap();
    let fixture = fixture.quota("small@example.test", 1);
    for (sender, domain) in [
        ("first@trace.test", "bank.test"),
        ("second@trace.test", "shop.test"),
    ] {
        let results = AuthenticationResults {
            dmarc: Some("quarantine".to_string()),
            dmarc_domain: Some(domain.to_string()),
            ..Default::default()
        };
        fixture.results(sender, results);
    }
    // Junk, but then nobody can have it: one of the recipients has no room.
    let both = ["small@example.test", "user@example.test"];
    let mut commands = mail("first@trace.test", &both, PLAIN);
    commands.extend(mail("second@trace.test", &["user@example.test"], PLAIN));
    let replies = fixture.run(commands).await;
    let refused = replies.iter().filter(|reply| reply.starts_with("452 "));
    assert_eq!(refused.count(), 1, "{replies:?}");

    let first = written(&fixture, "first@trace.test");
    let user = recipient(&first[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Deferred);
    let second = written(&fixture, "second@trace.test");
    let user = recipient(&second[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Junk);
    let reason = user.reason.as_deref().unwrap();
    assert!(reason.contains("shop.test"), "{reason}");
    assert!(!reason.contains("bank.test"), "{reason}");
}

#[tokio::test]
async fn what_a_filter_does_is_told() {
    for (sender, script, outcome, step) in [
        (
            "file@trace.test",
            "require \"fileinto\"; fileinto \"Lists\";",
            Outcome::Delivered,
            "Stored in Lists for user@example.test",
        ),
        (
            "spam@trace.test",
            "require \"fileinto\"; fileinto \"Junk\";",
            Outcome::Junk,
            "Stored in Junk for user@example.test",
        ),
        (
            "discard@trace.test",
            "discard;",
            Outcome::Discarded,
            "Thrown away by the filter rules of user@example.test",
        ),
        (
            "redirect@trace.test",
            "redirect \"far@away.test\";",
            Outcome::Forwarded,
            "Put in the queue to be sent to far@away.test (through user@example.test)",
        ),
        (
            "reject@trace.test",
            "require \"reject\"; reject \"Private words\";",
            Outcome::Refused,
            "Refused by the filter rules of user@example.test",
        ),
    ] {
        let fixture = Fixture::new().script(script);
        fixture.send(sender, &["user@example.test"], PLAIN).await;
        let written = written(&fixture, sender);
        let user = recipient(&written[0], "user@example.test");
        assert_eq!(user.outcome, outcome, "{sender}");
        assert!(steps(&written[0]).contains(&step), "{:?}", written[0].steps);
        if step.starts_with("Stored") {
            let reason = "The recipient's filter rules chose this folder";
            assert_eq!(user.reason.as_deref(), Some(reason));
        }
        if sender == "redirect@trace.test" {
            let far = recipient(&written[0], "far@away.test");
            assert_eq!(far.outcome, Outcome::Waiting);
        }
    }
}

#[tokio::test]
async fn an_automatic_reply_and_its_cause_lead_to_each_other() {
    let fixture = Fixture::new().script("require \"vacation\"; vacation \"Away\";");
    let message = "From: a@remote.test\r\nTo: user@example.test\r\n\r\nx\r\n";
    fixture
        .send("asks@trace.test", &["user@example.test"], message)
        .await;
    let written = written(&fixture, "asks@trace.test");
    let [asked, reply] = &written[..] else {
        panic!("{written:?}");
    };
    assert!(
        steps(asked)
            .contains(&"Sent an automatic reply to asks@trace.test (through user@example.test)")
    );
    assert_eq!(asked.related[0].message.id, reply.id);
    assert_eq!(reply.related[0].message.id, asked.id);
    assert_eq!(reply.message.as_ref().unwrap().sender.as_deref(), Some(""));
    let to = recipient(reply, "asks@trace.test");
    assert_eq!(to.outcome, Outcome::Waiting);
    assert!(to.queued.is_some());
}

#[tokio::test]
async fn a_recipient_that_fails_is_reported_and_linked() {
    let fixture = Fixture::submission().alias("full@example.test", &["small@example.test"]);
    rmail_common::db::add_mailbox(&fixture.db_path, "small@example.test", None, None, None)
        .unwrap();
    let fixture = fixture.quota("small@example.test", 1);
    // A sender of its own, which the account may use.
    let fixture = fixture.alias("partly@example.test", &["user@example.test"]);
    let message = "From: partly@example.test\r\nSubject: x\r\n\r\nx\r\n";
    let reply = fixture
        .send(
            "partly@example.test",
            &["far@away.test", "full@example.test"],
            message,
        )
        .await;
    assert!(reply.starts_with("250 "), "{reply}");
    let written = written(&fixture, "partly@example.test");
    let small = recipient(&written[0], "small@example.test");
    assert_eq!(small.outcome, Outcome::Bounced);
    let reason = small.reason.as_deref().unwrap();
    assert!(reason.starts_with("452 4.2.2 "), "{reason}");
    let related: Vec<_> = written[0]
        .related
        .iter()
        .map(|related| related.relation)
        .collect();
    assert_eq!(related, ["result"]);
    assert_eq!(
        steps(&written[1]),
        ["This is a report to partly@example.test about another message"]
    );
}

#[tokio::test]
async fn scheduled_mail_is_held_until_its_time() {
    let fixture = Fixture::submission().alias("later@example.test", &["user@example.test"]);
    fixture
        .run(format!(
            "{AUTH_USER}MAIL FROM:<later@example.test> HOLDFOR=3600\r\nRCPT TO:<far@away.test>\r\nDATA\r\n\
             From: later@example.test\r\nSubject: x\r\n\r\nx\r\n.\r\n"
        ))
        .await;
    let history = written(&fixture, "later@example.test").remove(0);
    let far = recipient(&history, "far@away.test");
    assert_eq!(far.outcome, Outcome::Held);
    let due = far.due_at.unwrap() - chrono::Utc::now().timestamp();
    assert!((3500..=3600).contains(&due), "{due}");

    let root = &fixture.mail_root;
    let held = rmail_common::hold::waiting_for(root, "user@example.test").unwrap();
    assert_eq!(held[0].tracking_id, history.id);
    assert!(rmail_common::hold::take_back(root, &held[0].id).unwrap());
    // Written by a thread of its own.
    for _ in 0..200 {
        let now = message_trace::history(root, &history.id).unwrap().unwrap();
        if recipient(&now, "far@away.test").outcome == Outcome::Cancelled {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("taking it back was not recorded");
}

#[tokio::test]
async fn lmtp_has_an_outcome_for_each_recipient() {
    let fixture = Fixture {
        service: SmtpService::Lmtp,
        ..Fixture::new()
    };
    rmail_common::db::add_mailbox(&fixture.db_path, "small@example.test", None, None, None)
        .unwrap();
    let fixture = fixture.quota("small@example.test", 1);
    fixture
        .send(
            "lmtp@trace.test",
            &["small@example.test", "user@example.test"],
            PLAIN,
        )
        .await;
    let written = written(&fixture, "lmtp@trace.test");
    // The relay in front keeps what is refused for now.
    let small = recipient(&written[0], "small@example.test");
    assert_eq!(small.outcome, Outcome::Deferred);
    let user = recipient(&written[0], "user@example.test");
    assert_eq!(user.outcome, Outcome::Delivered);
}
