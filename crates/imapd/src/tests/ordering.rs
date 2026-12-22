//! Sequence numbers are the positions of messages by ascending UID (RFC 3501
//! section 2.3.1.2) however the messages arrived, and `*` in a UID set is
//! the highest UID in the mailbox (section 6.4.8).

use super::sync::{Fixture, selected_session};

/// The `(sequence number, UID)` pairs of a FETCH of everything.
async fn numbering(session: &mut Fixture) -> Vec<(u64, u64)> {
    session
        .command("N1 FETCH 1:* (UID)", "N1 OK")
        .await
        .iter()
        .filter_map(|line| {
            let (seq, uid) = line
                .trim_end()
                .strip_prefix("* ")?
                .strip_suffix(')')?
                .split_once(" FETCH (UID ")?;
            Some((seq.parse().unwrap(), uid.parse().unwrap()))
        })
        .collect()
}

async fn search(session: &mut Fixture, command: &str) -> Vec<u64> {
    let lines = session.command(&format!("Q1 {command}"), "Q1 ").await;
    assert!(lines.last().unwrap().starts_with("Q1 OK"), "{lines:?}");
    lines
        .iter()
        .find_map(|line| line.trim_end().strip_prefix("* SEARCH"))
        .unwrap_or_default()
        .split_whitespace()
        .map(|id| id.parse().unwrap())
        .collect()
}

/// APPEND a message through the session.
async fn append(session: &mut Fixture, mailbox: &str, date: &str, subject: &str) {
    let message = format!("Subject: {subject}\r\n\r\nbody\r\n");
    session
        .command(
            &format!("P1 APPEND {mailbox} {date} {{{}}}", message.len()),
            "+",
        )
        .await;
    session.send(message.as_bytes()).await;
    let done = session.command("", "P1 ").await;
    assert!(done.last().unwrap().starts_with("P1 OK"), "{done:?}");
}

/// Deliver as another program would, under a file name of its choosing.
fn deliver_externally(session: &Fixture, mailbox: &str, name: &str) {
    let directory =
        rmail_common::maildir::mailbox_dir(&session.mail_root, "example.test", "user", mailbox)
            .unwrap();
    std::fs::write(
        directory.join("new").join(name),
        b"Subject: external\r\n\r\nbody\r\n",
    )
    .unwrap();
}

#[tokio::test]
async fn both_sessions_number_messages_by_uid_however_they_arrived() {
    let mut actor = selected_session(3).await;
    let mut watcher = actor.another_session().await;
    actor.command("A1 CREATE Work", "A1 OK").await;
    watcher.command("W1 SELECT Work", "W1 OK").await;

    // Each arrival gets a file name that sorts before or after the others:
    // moved and copied mail is older than what is already there, and an
    // external program may use any name.
    append(
        &mut actor,
        "Work",
        "\"01-Dec-2026 10:00:00 +0000\"",
        "first",
    )
    .await;
    let mut expected = vec![(1, 1)];
    assert_eq!(numbering(&mut watcher).await, expected);
    for step in 0..6u64 {
        match step {
            0 => drop(actor.command("A2 MOVE 1 Work", "A2 OK").await),
            1 => drop(actor.command("A2 COPY 1 Work", "A2 OK").await),
            2 => append(&mut actor, "Work", "\"01-Jan-1999 10:00:00 +0000\"", "old").await,
            3 => deliver_externally(&actor, "Work", "0.external"),
            4 => deliver_externally(&actor, "Work", "zzz.external"),
            _ => append(&mut actor, "Work", "", "last").await,
        }
        expected.push((step + 2, step + 2));
        // New mail is announced before the numbers that include it are used.
        watcher.command("W2 NOOP", "W2 OK").await;
        assert_eq!(numbering(&mut watcher).await, expected, "after step {step}");
    }
    actor.command("A3 SELECT Work", "A3 OK").await;
    assert_eq!(numbering(&mut actor).await, expected);

    // The same message by either number, whichever session asks.
    actor
        .command("A4 STORE 4 +FLAGS (\\Flagged)", "A4 OK")
        .await;
    watcher.command("W3 NOOP", "W3 OK").await;
    assert_eq!(search(&mut watcher, "UID SEARCH FLAGGED").await, [4]);
    assert_eq!(search(&mut watcher, "UID SEARCH SUBJECT old").await, [4]);
    watcher
        .command("W4 UID STORE 2 +FLAGS (\\Deleted)", "W4 OK")
        .await;
    watcher.command("W5 EXPUNGE", "W5 OK").await;
    let noop = actor.command("A5 NOOP", "A5 OK").await;
    assert!(
        noop.iter().any(|line| line.trim_end() == "* 2 EXPUNGE"),
        "{noop:?}"
    );
    let expected = [(1, 1), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7)];
    assert_eq!(numbering(&mut actor).await, expected);
    assert_eq!(numbering(&mut watcher).await, expected);
    assert_eq!(search(&mut watcher, "SEARCH UID 4").await, [3]);
    assert_eq!(search(&mut actor, "UID SEARCH 3").await, [4]);
    assert_eq!(search(&mut actor, "SEARCH ALL").await, [1, 2, 3, 4, 5, 6]);
    actor.finish().await;
    watcher.finish().await;
}

#[tokio::test]
async fn star_in_a_uid_set_is_the_highest_uid_there_is() {
    let mut session = selected_session(4).await;
    for (command, expected) in [
        // Beyond the mailbox the range runs backwards to its last message.
        ("UID SEARCH UID 101:*", &[4][..]),
        ("SEARCH UID 101:*", &[4]),
        ("UID SEARCH UID *", &[4]),
        ("UID SEARCH UID 3:*", &[3, 4]),
        ("UID SEARCH NOT UID 101:*", &[1, 2, 3]),
        ("UID SEARCH UID 101:102", &[]),
        ("SEARCH *", &[4]),
        ("SEARCH 9:*", &[4]),
    ] {
        assert_eq!(search(&mut session, command).await, expected, "{command}");
    }

    // After the highest one is gone `*` is the one below, not UIDNEXT - 1.
    session.expunge_elsewhere(4);
    session.expunge_elsewhere(1);
    session.command("S2 NOOP", "S2 OK").await;
    assert_eq!(search(&mut session, "UID SEARCH UID 101:*").await, [3]);
    assert_eq!(search(&mut session, "SEARCH UID 101:*").await, [2]);
    let fetch = session.command("S3 UID FETCH * (FLAGS)", "S3 OK").await;
    assert!(
        fetch[0].starts_with("* 2 FETCH (") && fetch[0].contains("UID 3"),
        "{fetch:?}"
    );
    let sorted = session
        .command("S4 UID SORT (ARRIVAL) UTF-8 UID 101:*", "S4 OK")
        .await;
    assert_eq!(sorted[0].trim_end(), "* SORT 3");
    let lines = session
        .command("S5 UID SEARCH RETURN (SAVE COUNT) UID 101:*", "S5 OK")
        .await;
    assert!(lines[0].contains("COUNT 1"), "{lines:?}");
    session
        .command("S6 UID STORE $ +FLAGS (\\Flagged)", "S6 OK")
        .await;
    session
        .command("S7 UID STORE * +FLAGS (\\Deleted)", "S7 OK")
        .await;
    assert_eq!(session.flags(3).len(), 2);
    assert!(session.flags(2).is_empty());
    session.command("S8 UID COPY * Archive", "S8 OK").await;
    session.command("S9 UID EXPUNGE 101:*", "S9 OK").await;
    assert_eq!(numbering(&mut session).await, [(1, 2)]);
    session.command("T1 UID MOVE * Archive", "T1 OK").await;

    // An empty mailbox has no `*`.
    for command in [
        "UID SEARCH UID 1:*",
        "UID SEARCH UID *",
        "UID SEARCH ALL",
        "SEARCH UID 101:*",
    ] {
        assert!(search(&mut session, command).await.is_empty(), "{command}");
    }
    let fetch = session.command("T2 UID FETCH 1:* (FLAGS)", "T2 OK").await;
    assert_eq!(fetch.len(), 1, "{fetch:?}");
    session.command("T3 SELECT Archive", "T3 OK").await;
    assert_eq!(numbering(&mut session).await, [(1, 1), (2, 2)]);
    session.finish().await;
}

#[tokio::test]
async fn a_live_search_follows_star_to_new_mail() {
    let mut session = selected_session(2).await;
    let lines = session
        .command("C1 UID SEARCH RETURN (UPDATE ALL) UID 101:*", "C1 OK")
        .await;
    assert_eq!(lines[0].trim_end(), "* ESEARCH (TAG \"C1\") UID ALL 2");
    session.deliver_recent();
    let updates = session.command("C2 NOOP", "C2 OK").await.concat();
    assert!(updates.contains("ADDTO (0 3)"), "{updates}");
    assert!(updates.contains("REMOVEFROM (0 2)"), "{updates}");
    session.finish().await;
}
