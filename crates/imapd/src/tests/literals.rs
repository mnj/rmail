//! A literal that needs no invitation follows its command whatever the server
//! thinks of that command. It is never read as commands.

use super::sync::{authenticated_session, selected_session};
use super::*;

/// What must not be answered: it is data. Two lines, as one could pass for the
/// rest of the command's.
const DATA: &str = "S9 NOOP\r\nS9 NOOP\r\n";

/// Send commands, and what an answer to the data would look like. In a
/// command, `{L}` stands for the announcement of the data at its end.
fn wire(tag: &str, command: &str) -> Vec<u8> {
    let announced = command.replace("{L}", &format!("{{{}+}}\r\n{DATA}", DATA.len()));
    format!("{tag} {announced}\r\n").into_bytes()
}

fn answers_data(lines: &[String]) -> bool {
    lines.iter().any(|line| line.starts_with("S9"))
}

fn assert_data(command: &str, lines: &[String]) {
    assert!(!answers_data(lines), "{command}: {lines:?}");
}

/// Connect without signing in.
async fn stranger() -> (
    tempfile::TempDir,
    BufReader<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let dir = tempfile::tempdir().unwrap();
    let mail_root = dir.path().join("mail").to_string_lossy().to_string();
    let db_path = dir.path().join("config.db");
    rmail_common::db::init_db(&db_path).unwrap();
    let password = Some("plain:password");
    rmail_common::db::add_mailbox(&db_path, "user@example.test", password, None, None).unwrap();
    let (client, server) = duplex(32 * 1024);
    let db_path = Some(db_path.to_string_lossy().to_string());
    let task = tokio::spawn(process_stream(
        Box::new(server),
        mail_root,
        None,
        db_path,
        None,
        true,
    ));
    let mut reader = BufReader::new(client);
    read_until_contains_bounded(&mut reader, "CAPABILITY").await;
    (dir, reader, task)
}

async fn send(reader: &mut BufReader<tokio::io::DuplexStream>, bytes: &[u8]) {
    reader.get_mut().write_all(bytes).await.unwrap();
    reader.get_mut().flush().await.unwrap();
}

#[tokio::test]
async fn literals_of_commands_refused_before_signing_in_are_dropped() {
    let (_dir, mut reader, _task) = stranger().await;
    let mut wrong = Vec::new();
    for command in [
        "APPEND INBOX {L}",
        "APPEND INBOX (\\Seen) ~{L}",
        "APPEND INBOX {3+}\r\nabc {L}",
        "REPLACE 1 INBOX {L}",
        "UID REPLACE 1 INBOX {L}",
        "SELECT {L}",
        "SELECT ~{L}",
        "LOGIN {4+}\r\nuser ~{L}",
        "LOGIN {L} {L}",
        "AUTHENTICATE NOSUCH {L}",
        "AUTHENTICATE PLAIN ~{L}",
        "NOSUCH {L}",
        "NOSUCH ~{L}",
        "NOOP {L}",
        "ID (\"name\" ~{L}",
        // No command at all.
        "{L}",
    ] {
        send(&mut reader, &wire("A1", command)).await;
        send(&mut reader, b"N1 CAPABILITY\r\n").await;
        let lines = read_until_contains_bounded(&mut reader, "N1 OK").await;
        if answers_data(&lines) {
            wrong.push(command);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Without a valid tag.
    send(&mut reader, &wire("(", "APPEND INBOX {L}")).await;
    send(&mut reader, b"N2 CAPABILITY\r\n").await;
    let lines = read_until_contains_bounded(&mut reader, "N2 OK").await;
    assert_data("no tag", &lines);
}

#[tokio::test]
async fn literals_of_refused_commands_are_dropped() {
    let mut session = selected_session(1).await;
    let long = format!("SEARCH TEXT \"{}\" TEXT {{L}}", "x".repeat(70_000));
    let mut wrong = Vec::new();
    for command in [
        // Refused for each of the reasons there are.
        "APPEND \"&bad\" {L}",
        "APPEND {L}",
        "APPEND INBOX (\\Seen {L}",
        "APPEND INBOX \"yesterday\" {L}",
        "APPEND INBOX UTF8 (~{L})",
        "APPEND INBOX UTF8 ({L})",
        "APPEND Missing {L}",
        "APPEND Missing {3+}\r\nabc (\\Seen) {L}",
        "APPEND Missing CATENATE (TEXT {L})",
        // One of several messages, after others were read.
        "APPEND INBOX {3+}\r\nabc (\\Seen {L}",
        "APPEND INBOX {3+}\r\nabc \"yesterday\" {L}",
        "APPEND INBOX {3+}\r\nabc UTF8 (~{L})",
        "APPEND INBOX {3+}\r\nabc UTF8 (~{3+}\r\nabc) {L}",
        "APPEND INBOX {3+}\r\nabc nonsense {L}",
        "APPEND INBOX {3+}\r\nabcnonsense {L}",
        "APPEND INBOX {3+}\r\nabc CATENATE (NONSENSE {L}",
        // Parts of a message.
        "APPEND INBOX CATENATE {L}",
        "APPEND INBOX CATENATE (NONSENSE {L}",
        "APPEND INBOX CATENATE (TEXT ~{L})",
        "APPEND INBOX CATENATE (TEXT {3+}\r\nabc NONSENSE {L}",
        "APPEND INBOX CATENATE (URL \"/INBOX/;UID=999\" TEXT {L})",
        "APPEND INBOX CATENATE (URL {15+}\r\n/INBOX/;UID=999 TEXT {L})",
        "APPEND INBOX CATENATE (TEXT {3+}\r\nabc) nonsense {L}",
        "REPLACE 1 \"&bad\" {L}",
        "REPLACE 7 Drafts {L}",
        "REPLACE nonsense {L}",
        "REPLACE 1 Drafts UTF8 (~{L})",
        "REPLACE 1 Drafts {3+}\r\nabc {L}",
        "REPLACE 1 Drafts CATENATE (NONSENSE {L}",
        "UID REPLACE 999 Drafts {L}",
        // Commands that have their literals put in their line.
        "SEARCH TEXT ~{L}",
        "STORE 1 +FLAGS ~{L}",
        "SETMETADATA INBOX (/private/comment ~{L})",
        "SELECT ~{L}",
        "ID (\"name\" ~{L})",
        "LOGIN {4+}\r\nuser {L}",
        "AUTHENTICATE PLAIN {L}",
        &long,
        // What should end IDLE.
        "IDLE\r\nNONSENSE {L}",
    ] {
        session.send(&wire("A1", command)).await;
        session.send(b"N1 GETQUOTAROOT INBOX\r\n").await;
        let lines = session.expect("N1 ").await;
        if answers_data(&lines) || !lines.last().unwrap().starts_with("N1 OK") {
            wrong.push(command[..command.len().min(80)].to_string());
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Lines that are not UTF-8, and a literal that is not with one after it.
    for command in [
        &b"A1 APPEND \xff {9+}\r\nS9 NOOP\r\n\r\n"[..],
        b"A1 SEARCH TEXT \xff TEXT {9+}\r\nS9 NOOP\r\n\r\n",
        b"A1 SEARCH TEXT {1+}\r\n\xff TEXT {9+}\r\nS9 NOOP\r\n\r\n",
    ] {
        session.send(command).await;
        let lines = session.command("N1 GETQUOTAROOT INBOX", "N1 ").await;
        assert_data("not UTF-8", &lines);
    }
    // In a mode that has no sequence numbers.
    session.command("E1 ENABLE UIDONLY", "E1 OK").await;
    session.send(&wire("A1", "REPLACE 1 Drafts {L}")).await;
    let lines = session.command("N1 GETQUOTAROOT INBOX", "N1 ").await;
    assert_data("UIDONLY", &lines);
    let drafts =
        rmail_common::imap_state::load_folder(&session.mail_root, "example.test", "user", "Drafts");
    assert!(drafts.unwrap().1.is_empty());
    session.finish().await;
}

#[tokio::test]
async fn a_literal_too_large_to_drop_ends_the_connection() {
    let largest = rmail_common::message_size::max_stored_bytes();
    let more = largest + 1;
    for command in [
        format!("APPEND INBOX {{{more}+}}"),
        format!("REPLACE 1 INBOX {{{more}+}}"),
        format!("SEARCH TEXT {{{more}+}}"),
        "APPEND INBOX {99999999999999999999999+}".to_string(),
        "SEARCH TEXT {99999999999999999999999+}".to_string(),
        format!("APPEND Missing {{3+}}\r\nabc {{{largest}+}}"),
    ] {
        let mut session = selected_session(1).await;
        session
            .send(format!("A1 {command}\r\n{DATA}").as_bytes())
            .await;
        let lines = session.expect("* BYE").await;
        assert!(lines.len() > 1, "refused as well: {command}: {lines:?}");
        assert_data(&command, &lines);
        assert!(session.closed().await, "{command}");
    }
    // Nobody needs as much before signing in.
    for command in ["APPEND INBOX {65537+}", "LOGIN {65537+}"] {
        let (_dir, mut reader, task) = stranger().await;
        send(&mut reader, format!("A1 {command}\r\n{DATA}").as_bytes()).await;
        let lines = read_until_contains_bounded(&mut reader, "* BYE").await;
        assert_data(command, &lines);
        task.await.unwrap().unwrap();
    }
}

/// Where the network cuts a command in pieces makes no difference.
#[tokio::test]
async fn a_later_message_of_one_append_may_come_late() {
    let mut session = authenticated_session(0).await;
    for part in [
        "A1 APPEND INBOX {3+}\r\n",
        "abc",
        " (\\Seen) {3+}\r\n",
        "def",
        " CATENATE (TEXT {3+}\r\n",
        "ghi",
        ")",
        "\r\n",
    ] {
        session.send(part.as_bytes()).await;
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let lines = session.expect("A1 ").await;
    assert!(lines.last().unwrap().starts_with("A1 OK"), "{lines:?}");
    let inbox =
        rmail_common::imap_state::load_folder(&session.mail_root, "example.test", "user", "INBOX");
    assert_eq!(inbox.unwrap().1.len(), 3);
    session.finish().await;
}

/// Whether the client sends the data then differs from client to client.
#[tokio::test]
async fn a_literal_in_closed_parentheses_ends_the_connection() {
    for command in [
        "APPEND INBOX UTF8 (~{9+})",
        "APPEND INBOX {3+}\r\nabc UTF8 (~{9+})",
        "APPEND INBOX CATENATE (TEXT {9+}) ",
        "SETMETADATA INBOX ((/private/comment {9+}))",
    ] {
        let mut session = authenticated_session(0).await;
        session
            .send(format!("A1 {command}\r\n{DATA}").as_bytes())
            .await;
        let lines = session.expect("* BYE").await;
        assert!(lines.len() > 1, "refused as well: {command}: {lines:?}");
        assert_data(command, &lines);
        assert!(session.closed().await, "{command}");
    }
}

#[tokio::test]
async fn arguments_are_not_as_large_as_messages() {
    let mut session = selected_session(1).await;
    let too_large = "A1 BAD Command literal too large";
    let metadata = "SETMETADATA INBOX (/private/comment NIL /private/x";
    for (command, size, answer) in [
        ("SEARCH (TEXT", crate::MAX_LITERAL_BYTES, "A1 OK"),
        ("SEARCH (TEXT", crate::MAX_LITERAL_BYTES + 1, too_large),
        // Its own limit is the one that counts.
        (metadata, crate::MAX_LITERAL_BYTES + 1, "A1 NO"),
        (metadata, crate::MAX_ANNOTATION_LITERAL_BYTES + 1, too_large),
    ] {
        let mut command = format!("A1 {command} {{{size}+}}\r\n").into_bytes();
        command.resize(command.len() + size, b'x');
        command.extend_from_slice(b")\r\nN1 GETQUOTAROOT INBOX\r\n");
        session.send(&command).await;
        let lines = session.expect("N1 OK").await;
        assert!(
            lines.iter().any(|line| line.starts_with(answer)),
            "{size}: {lines:?}"
        );
    }
    session.finish().await;
}

#[tokio::test]
async fn a_long_token_may_come_with_the_command() {
    let (_dir, mut reader, _task) = stranger().await;
    let token = "QUFB".repeat(15_000);
    send(
        &mut reader,
        format!("A1 AUTHENTICATE PLAIN {token}\r\n").as_bytes(),
    )
    .await;
    let lines = read_until_contains_bounded(&mut reader, "BAD").await;
    assert!(lines.last().unwrap().starts_with("A1 BAD"), "{lines:?}");
}

#[tokio::test(start_paused = true)]
async fn nobody_waits_for_ever_in_the_middle_of_a_command() {
    // Longer than any of the limits; the time is not real.
    let long = std::time::Duration::from_secs(40 * 60);
    let (_dir, mut reader, task) = stranger().await;
    send(&mut reader, b"A1 AUTHENTICATE PLAIN\r\nQUF").await;
    tokio::time::sleep(long).await;
    read_until_contains_bounded(&mut reader, "* BYE Autologout").await;
    task.await.unwrap().unwrap();

    for command in [
        "APPEND INBOX {9+}\r\nabc",
        "APPEND INBOX {3+}\r\nabc",
        "APPEND INBOX CATENATE (TEXT {3+}\r\nabc",
        "APPEND INBOX CATENATE (URL {30+}\r\nabc",
    ] {
        let mut session = authenticated_session(0).await;
        session.send(format!("A1 {command}").as_bytes()).await;
        tokio::time::sleep(long).await;
        session.expect("A1 ").await;
        session.expect("* BYE").await;
        assert!(session.closed().await, "{command}");
    }
}

/// A client that is still sending hears why it is refused.
#[tokio::test]
async fn the_last_answer_arrives() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mail_root = dir.path().to_string_lossy().to_string();
    let session = process_stream(Box::new(server), mail_root, None, None, None, true);
    let task = tokio::spawn(session);
    let mut data = b"A1 APPEND INBOX {70000+}\r\n".to_vec();
    data.resize(200_000, b'x');
    client.write_all(&data).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut answers = String::new();
    client.write_all(&data).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    client.read_to_string(&mut answers).await.unwrap();
    assert!(answers.contains("\r\n* BYE "), "{answers}");
    drop(client);
    task.await.unwrap().unwrap();
}
