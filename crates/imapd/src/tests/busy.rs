//! A mailbox whose database others keep in use for longer than a command
//! waits. Clients try again after `NO [UNAVAILABLE]` (RFC 5530), while a plain
//! NO means that what was asked for cannot be done, and a closed connection
//! that they start over.

use super::sync::{Fixture, authenticated_session, selected_session};
use rusqlite::Connection;

/// Keep others from reading and writing the account's database, as a commit
/// to a slow disk does.
fn hold(fixture: &Fixture) -> Connection {
    let path = rmail_common::imap_state::state_db_path(&fixture.mail_root, "example.test", "user");
    let connection = Connection::open(path).unwrap();
    connection
        .busy_timeout(std::time::Duration::from_secs(60))
        .unwrap();
    connection.execute_batch("BEGIN EXCLUSIVE").unwrap();
    connection
}

/// Keep others from writing only: what a command looks up first is found.
fn hold_writes(fixture: &Fixture) -> Connection {
    let held = hold(fixture);
    held.execute_batch("ROLLBACK; BEGIN IMMEDIATE").unwrap();
    held
}

/// The last line `command` is answered with, whatever it is.
async fn answer(session: &mut Fixture, command: &str) -> String {
    let lines = session.command_bytes(command, "B1 ").await;
    let lines = String::from_utf8(lines).unwrap();
    let last = lines.lines().last().unwrap_or_default().to_string();
    if std::env::var_os("BUSY_SHOW").is_some() {
        eprintln!("  {}: {last}", command.lines().next().unwrap());
    }
    last
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_on_a_busy_mailbox_are_unavailable_and_the_connection_stays() {
    let first = authenticated_session(2).await;
    let mut setup = first.another_session().await;
    setup.command("C1 CREATE Projects", "C1 OK").await;
    // So that EXPUNGE and CLOSE have something to remove.
    setup.command("C2 SELECT INBOX", "C2 OK").await;
    setup
        .command("C3 STORE 2 +FLAGS.SILENT (\\Deleted)", "C3 OK")
        .await;
    setup.finish().await;
    let append = "From: a@b.test\r\nSubject: kept\r\n\r\nbody\r\n";
    let unavailable = "B1 NO [UNAVAILABLE]";
    let cases = [
        ("B1 SELECT Projects".to_string(), unavailable),
        ("B1 STATUS Projects (MESSAGES)".to_string(), unavailable),
        ("B1 LIST \"\" \"*\"".to_string(), unavailable),
        ("B1 CREATE Another".to_string(), unavailable),
        ("B1 DELETE Projects".to_string(), unavailable),
        ("B1 RENAME Projects Plans".to_string(), unavailable),
        ("B1 SUBSCRIBE Projects".to_string(), unavailable),
        (
            format!("B1 APPEND Projects {{{}+}}\r\n{append}", append.len()),
            unavailable,
        ),
        ("B1 GETQUOTAROOT INBOX".to_string(), unavailable),
        ("B1 FETCH 1 (FLAGS)".to_string(), unavailable),
        ("B1 UID FETCH 1:* (FLAGS)".to_string(), unavailable),
        ("B1 STORE 1 +FLAGS (\\Seen)".to_string(), unavailable),
        ("B1 SEARCH ALL".to_string(), unavailable),
        ("B1 COPY 1 Projects".to_string(), unavailable),
        ("B1 UID MOVE 1:* Projects".to_string(), unavailable),
        ("B1 EXPUNGE".to_string(), unavailable),
        ("B1 CLOSE".to_string(), unavailable),
        (
            format!("B1 REPLACE 1 INBOX {{{}+}}\r\n{append}", append.len()),
            unavailable,
        ),
        // Nothing to say about the mailbox yet, but still there.
        ("B1 NOOP".to_string(), "B1 OK"),
        ("B1 CHECK".to_string(), "B1 OK"),
    ];
    let mut sessions = Vec::new();
    for _ in &cases {
        let mut session = first.another_session().await;
        session.command("S1 SELECT INBOX", "S1 OK").await;
        sessions.push(session);
    }
    let held = hold(&first);
    let asked = sessions.into_iter().zip(cases).map(|(mut session, case)| {
        tokio::spawn(async move {
            let (command, wanted) = case;
            let answer = answer(&mut session, &command).await;
            (session, command, wanted, answer)
        })
    });
    let asked: Vec<_> = asked.collect();
    let mut wrong = Vec::new();
    let mut sessions = Vec::new();
    for asked in asked {
        let (session, command, wanted, answer) = asked.await.unwrap();
        if !answer.starts_with(wanted) {
            wrong.push(format!(
                "{}: {answer:?}, wanted {wanted}",
                command.lines().next().unwrap()
            ));
        }
        sessions.push(session);
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    drop(held);
    for mut session in sessions {
        // Nothing was done halfway, and no message data was taken for
        // commands.
        let found = session.command("F1 STATUS INBOX (MESSAGES)", "F1 OK").await;
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("(MESSAGES 2)"), "{found:?}");
        session.finish().await;
    }
    first.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_clients_hear_of_changes_once_the_mailbox_can_be_read() {
    let mut idle = selected_session(1).await;
    let mut notified = idle.another_session().await;
    notified.command("S1 SELECT INBOX", "S1 OK").await;
    notified
        .command(
            "N1 NOTIFY SET (selected (MessageNew MessageExpunge))",
            "N1 OK",
        )
        .await;
    idle.command("I1 IDLE", "+ ").await;
    let held = hold(&idle);
    // Longer than either waits for the database.
    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    drop(held);
    idle.deliver_recent();
    idle.expect("* 2 EXISTS").await;
    notified.expect("* 2 EXISTS").await;
    idle.command("DONE", "I1 OK").await;
    idle.finish().await;
    notified.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_that_could_not_be_stored_are_to_be_sent_again() {
    let mut session = authenticated_session(1).await;
    let message = "From: a@b.test\r\nSubject: kept\r\n\r\nbody\r\n";
    let size = message.len();
    let commands = [
        format!("B1 APPEND INBOX {{{size}+}}\r\n{message}"),
        format!("B1 APPEND INBOX {{{size}+}}\r\n{message} {{{size}+}}\r\n{message}"),
        format!("B1 APPEND INBOX CATENATE (TEXT {{{size}+}}\r\n{message})"),
    ];
    let held = hold_writes(&session);
    for command in &commands {
        let answer = answer(&mut session, command).await;
        assert!(answer.starts_with("B1 NO [UNAVAILABLE]"), "{answer}");
    }
    drop(held);
    let mut wanted = 1;
    for (command, more) in commands.iter().zip([1, 2, 1]) {
        let answer = answer(&mut session, command).await;
        assert!(answer.starts_with("B1 OK"), "{answer}");
        wanted += more;
        let found = session.command("F1 STATUS INBOX (MESSAGES)", "F1 OK").await;
        let count = format!("(MESSAGES {wanted})");
        assert!(found[0].contains(&count), "{found:?}, wanted {count}");
    }
    session.finish().await;
}
