//! Mailbox synchronization: when EXPUNGE/EXISTS/FETCH updates may be sent
//! (RFC 3501 §7.4.1, RFC 9051 §7.5.1) and CONDSTORE MODSEQ reporting
//! (RFC 7162 §3.1).

use super::*;
use std::path::PathBuf;

pub(super) struct Fixture {
    /// Shared with the other sessions of the same account.
    dir: Arc<tempfile::TempDir>,
    pub(super) mail_root: PathBuf,
    pub(super) uids: Vec<u64>,
    reader: BufReader<tokio::io::DuplexStream>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

pub(super) async fn selected_session(messages: usize) -> Fixture {
    let mut fixture = authenticated_session(messages).await;
    fixture.command("S1 SELECT INBOX", "S1 OK").await;
    fixture
}

/// A logged-in session (no mailbox selected) with `messages` in INBOX.
pub(super) async fn authenticated_session(messages: usize) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let mail_root = dir.path().join("mail");
    let db_path = dir.path().join("config.db");
    rmail_common::db::init_db(&db_path).expect("init db");
    rmail_common::db::add_mailbox(
        &db_path,
        "user@example.test",
        Some("plain:password"),
        None,
        None,
    )
    .expect("add mailbox");
    let mut uids = Vec::new();
    for index in 0..messages {
        let (_, uid) = rmail_common::imap_state::append_message(
            &mail_root,
            "example.test",
            "user",
            "INBOX",
            format!("From: a@example.test\r\nSubject: message {index}\r\n\r\nbody {index}\r\n")
                .as_bytes(),
            vec![],
        )
        .expect("append");
        uids.push(uid);
    }
    connect(Arc::new(dir), uids).await
}

/// Log in to the account in `dir`.
async fn connect(dir: Arc<tempfile::TempDir>, uids: Vec<u64>) -> Fixture {
    let mail_root = dir.path().join("mail");
    let db_path = dir.path().join("config.db");
    let server_root = mail_root.to_string_lossy().to_string();
    let (client, server) = duplex(64 * 1024);
    let server = tokio::spawn(async move {
        process_stream(
            Box::new(server),
            server_root,
            None::<Arc<crate::tls::TlsContext>>,
            Some(db_path.to_string_lossy().to_string()),
            None,
            true,
        )
        .await
    });
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("greeting");
    line.clear();
    reader.read_line(&mut line).await.expect("capability");
    let mut fixture = Fixture {
        dir,
        mail_root,
        uids,
        reader,
        server,
    };
    fixture
        .command("L1 LOGIN \"user@example.test\" \"password\"", "L1 OK")
        .await;
    fixture
}

impl Fixture {
    /// Another session of the same account, with no mailbox selected.
    pub(super) async fn another_session(&self) -> Fixture {
        connect(self.dir.clone(), self.uids.clone()).await
    }

    /// Like [`Fixture::command`] for responses that need not be UTF-8.
    pub(super) async fn command_bytes(&mut self, command: &str, done: &str) -> Vec<u8> {
        self.send(format!("{command}\r\n").as_bytes()).await;
        let mut out = Vec::new();
        loop {
            let start = out.len();
            let read =
                tokio::time::timeout(RESPONSE_TIMEOUT, self.reader.read_until(b'\n', &mut out))
                    .await
                    .expect("timed out")
                    .expect("read");
            if read == 0 || out[start..].starts_with(done.as_bytes()) {
                return out;
            }
        }
    }

    pub(super) async fn command(&mut self, command: &str, done: &str) -> Vec<String> {
        self.reader
            .get_mut()
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .expect("write command");
        self.reader.get_mut().flush().await.expect("flush");
        read_until_contains_bounded(&mut self.reader, done).await
    }

    /// Write raw bytes (no CRLF is added), e.g. literal data.
    pub(super) async fn send(&mut self, bytes: &[u8]) {
        self.reader
            .get_mut()
            .write_all(bytes)
            .await
            .expect("write bytes");
        self.reader.get_mut().flush().await.expect("flush");
    }

    /// Read unsolicited responses until one contains `needle`.
    pub(super) async fn expect(&mut self, needle: &str) -> Vec<String> {
        read_until_contains_bounded(&mut self.reader, needle).await
    }

    /// Whether the server closes the connection without saying more.
    pub(super) async fn closed(&mut self) -> bool {
        let mut rest = Vec::new();
        let read = self.reader.read_to_end(&mut rest);
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), read).await;
        matches!(read, Ok(Ok(0)))
    }

    /// Deliver a message as the MTA does, so it is \Recent.
    pub(super) fn deliver_recent(&mut self) {
        let (_, uid) = rmail_common::imap_state::deliver_message(
            &self.mail_root,
            "example.test",
            "user",
            b"Subject: delivered\r\n\r\nbody\r\n",
        )
        .expect("deliver");
        self.uids.push(uid);
    }

    pub(super) fn expunge_elsewhere(&self, uid: u64) {
        rmail_common::imap_state::delete_message_by_uid(
            &self.mail_root,
            "example.test",
            "user",
            "INBOX",
            uid,
        )
        .expect("external expunge");
    }

    pub(super) fn flags(&self, uid: u64) -> Vec<String> {
        rmail_common::imap_state::load_folder(&self.mail_root, "example.test", "user", "INBOX")
            .expect("load folder")
            .1
            .into_iter()
            .find(|message| message.uid == uid)
            .map(|message| message.flags)
            .unwrap_or_default()
    }

    pub(super) async fn finish(mut self) {
        self.command("Z LOGOUT", "Z OK").await;
        self.server.await.expect("join").expect("server");
    }
}

#[tokio::test]
async fn sequence_commands_do_not_report_expunges_or_renumber() {
    let mut session = selected_session(3).await;
    let uids = session.uids.clone();
    session.expunge_elsewhere(uids[0]);

    // Sequence number 2 still refers to the second message the client saw.
    let store = session
        .command("A1 STORE 2 +FLAGS (\\Flagged)", "A1 ")
        .await;
    assert!(
        !store
            .iter()
            .any(|line| line.trim_end().ends_with(" EXPUNGE")),
        "{store:?}"
    );
    assert!(
        store
            .iter()
            .any(|line| line.starts_with("* 2 FETCH") && line.contains(&format!("UID {}", uids[1]))),
        "{store:?}"
    );
    assert!(store.last().unwrap().starts_with("A1 OK"), "{store:?}");
    assert!(
        session
            .flags(uids[1])
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("\\Flagged"))
    );
    assert!(session.flags(uids[2]).is_empty());

    for (tag, command) in [
        ("A2", "SEARCH ALL"),
        ("A3", "FETCH 1:3 (UID)"),
        ("A4", "SORT (ARRIVAL) UTF-8 ALL"),
        ("A5", "THREAD REFERENCES UTF-8 ALL"),
    ] {
        let lines = session
            .command(&format!("{tag} {command}"), &format!("{tag} "))
            .await;
        assert!(
            !lines
                .iter()
                .any(|line| line.trim_end().ends_with(" EXPUNGE") || line.starts_with("* VANISHED")),
            "{command}: {lines:?}"
        );
        if tag == "A2" {
            // The expunged message keeps its slot but no longer matches.
            assert!(lines.iter().any(|line| line.trim_end() == "* SEARCH 2 3"));
        }
        if tag == "A3" {
            assert!(
                lines.iter().any(|line| line.starts_with("* 2 FETCH (UID ")),
                "{lines:?}"
            );
            assert!(!lines.iter().any(|line| line.starts_with("* 1 FETCH")));
            assert!(
                lines.last().unwrap().starts_with("A3 NO [EXPUNGEISSUED]"),
                "{lines:?}"
            );
        }
    }

    // COPY of an expunged message fails as a whole.
    session.command("C0 CREATE Kept", "C0 ").await;
    let copy = session.command("C1 COPY 1:2 Kept", "C1 ").await;
    assert!(
        copy.last().unwrap().starts_with("C1 NO [EXPUNGEISSUED]"),
        "{copy:?}"
    );

    // NOOP may report the expunge; afterwards numbering follows storage.
    let noop = session.command("A6 NOOP", "A6 OK").await;
    assert!(noop.iter().any(|line| line.trim_end() == "* 1 EXPUNGE"));
    assert!(!noop.iter().any(|line| line.contains("EXISTS")), "{noop:?}");
    let fetch = session.command("A7 FETCH 1 (UID)", "A7 OK").await;
    assert!(
        fetch
            .iter()
            .any(|line| line.trim_end() == format!("* 1 FETCH (UID {})", uids[1]))
    );
    session.finish().await;
}

#[tokio::test]
async fn uid_commands_report_pending_expunges_first() {
    let mut session = selected_session(2).await;
    let uids = session.uids.clone();
    session.expunge_elsewhere(uids[0]);
    let fetch = session.command("A1 FETCH 1:* (UID)", "A1 ").await;
    assert!(
        !fetch
            .iter()
            .any(|line| line.trim_end().ends_with(" EXPUNGE"))
    );
    let uid_fetch = session.command("A2 UID FETCH 1:* (FLAGS)", "A2 OK").await;
    assert_eq!(uid_fetch[0].trim_end(), "* 1 EXPUNGE", "{uid_fetch:?}");
    assert!(
        uid_fetch
            .iter()
            .any(|line| line.starts_with("* 1 FETCH") && line.contains(&format!("UID {}", uids[1])))
    );
    session.finish().await;
}

#[tokio::test]
async fn exists_is_sent_when_arrivals_cancel_out_expunges() {
    let mut session = selected_session(2).await;
    let uids = session.uids.clone();
    session.expunge_elsewhere(uids[0]);
    rmail_common::imap_state::append_message(
        &session.mail_root,
        "example.test",
        "user",
        "INBOX",
        b"Subject: new\r\n\r\nnew\r\n",
        vec![],
    )
    .expect("append");
    let noop = session.command("A1 NOOP", "A1 OK").await;
    let expunge = noop
        .iter()
        .position(|line| line.trim_end() == "* 1 EXPUNGE")
        .expect("expunge");
    let exists = noop
        .iter()
        .position(|line| line.trim_end() == "* 2 EXISTS")
        .expect("exists");
    assert!(expunge < exists, "{noop:?}");
    session.finish().await;
}

#[tokio::test]
async fn arrivals_during_sequence_commands_are_counted_with_pending_expunges() {
    let mut session = selected_session(2).await;
    let uids = session.uids.clone();
    session.expunge_elsewhere(uids[0]);
    rmail_common::imap_state::append_message(
        &session.mail_root,
        "example.test",
        "user",
        "INBOX",
        b"Subject: new\r\n\r\nnew\r\n",
        vec![],
    )
    .expect("append");
    // The pending expunge keeps its slot, so the client now sees 3.
    let fetch = session.command("A1 FETCH 3 (UID)", "A1 OK").await;
    assert!(fetch.iter().any(|line| line.trim_end() == "* 3 EXISTS"));
    let noop = session.command("A2 NOOP", "A2 OK").await;
    assert!(noop.iter().any(|line| line.trim_end() == "* 1 EXPUNGE"));
    assert!(!noop.iter().any(|line| line.contains("EXISTS")), "{noop:?}");
    session.finish().await;
}

#[tokio::test]
async fn condstore_adds_modseq_to_every_untagged_fetch() {
    let mut session = selected_session(2).await;
    let uids = session.uids.clone();

    // Before CONDSTORE: implicit \Seen is reported with FLAGS, no MODSEQ.
    let fetch = session.command("A1 FETCH 1 (BODY[TEXT])", "A1 OK").await;
    let line = fetch
        .iter()
        .find(|line| line.starts_with("* 1 FETCH"))
        .expect("fetch");
    assert!(line.contains("FLAGS (\\Seen)"), "{line}");
    assert!(!line.contains("MODSEQ"), "{line}");

    session.command("A2 ENABLE CONDSTORE", "A2 OK").await;
    let fetch = session.command("A3 FETCH 2 (BODY[TEXT])", "A3 OK").await;
    let line = fetch
        .iter()
        .find(|line| line.starts_with("* 2 FETCH"))
        .expect("fetch");
    assert!(line.contains("FLAGS (\\Seen)"), "{line}");
    assert!(line.contains("MODSEQ ("), "{line}");
    assert!(line.contains(&format!("UID {}", uids[1])), "{line}");

    // Flag changes made elsewhere carry MODSEQ too.
    rmail_common::imap_state::set_uid_flags(
        &session.mail_root,
        "example.test",
        "user",
        "INBOX",
        uids[0],
        vec!["\\Flagged".to_string()],
    )
    .expect("set flags");
    let noop = session.command("A4 NOOP", "A4 OK").await;
    let line = noop
        .iter()
        .find(|line| line.starts_with("* 1 FETCH"))
        .expect("flag update");
    assert!(line.contains("FLAGS (\\Flagged)"), "{line}");
    assert!(line.contains("MODSEQ ("), "{line}");

    // So do responses to STORE, even .SILENT ones.
    let store = session
        .command("A5 STORE 1 +FLAGS.SILENT (\\Answered)", "A5 OK")
        .await;
    assert!(
        store
            .iter()
            .any(|line| line.starts_with("* 1 FETCH (UID ") && line.contains("MODSEQ (")),
        "{store:?}"
    );
    session.finish().await;
}

#[tokio::test]
async fn condstore_enabling_fetch_activates_modseq_reporting() {
    let mut session = selected_session(1).await;
    let uid = session.uids[0];
    session.command("A1 FETCH 1 (MODSEQ)", "A1 OK").await;
    rmail_common::imap_state::set_uid_flags(
        &session.mail_root,
        "example.test",
        "user",
        "INBOX",
        uid,
        vec!["\\Seen".to_string()],
    )
    .expect("set flags");
    let noop = session.command("A2 NOOP", "A2 OK").await;
    assert!(
        noop.iter()
            .any(|line| line.starts_with("* 1 FETCH") && line.contains("MODSEQ (")),
        "{noop:?}"
    );
    session.finish().await;
}

fn state_db(session: &Fixture) -> rusqlite::Connection {
    let path = rmail_common::imap_state::state_db_path(&session.mail_root, "example.test", "user");
    let conn = rusqlite::Connection::open(path).expect("open state database");
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .expect("busy timeout");
    conn
}

/// An unchanged mailbox is not loaded again. Shown with a change that breaks
/// the rules (no MODSEQ): it stays unnoticed until something else changes.
#[tokio::test]
async fn an_unchanged_mailbox_is_not_loaded_again() {
    let mut session = selected_session(2).await;
    session.command("A0 NOOP", "A0 OK").await;
    state_db(&session)
        .execute("UPDATE messages SET flags = '[\"\\\\Flagged\"]'", [])
        .expect("silent change");
    let noop = session.command("A1 NOOP", "A1 OK").await;
    assert_eq!(noop.len(), 1, "{noop:?}");
    session.deliver_recent();
    let noop = session.command("A2 NOOP", "A2 OK").await;
    assert!(noop.iter().any(|line| line.trim_end() == "* 3 EXISTS"));
    assert!(
        noop.iter()
            .any(|line| line.starts_with("* 1 FETCH (FLAGS (\\Flagged)")),
        "{noop:?}"
    );
    session.finish().await;
}

#[tokio::test]
async fn a_pending_expunge_is_reported_although_storage_is_unchanged_since() {
    let mut session = selected_session(3).await;
    let uids = session.uids.clone();
    session.expunge_elsewhere(uids[0]);
    // These load the new state, but may not report the expunge.
    for tag in ["A1", "A2"] {
        let fetch = session
            .command(&format!("{tag} FETCH 2 (UID)"), &format!("{tag} OK"))
            .await;
        assert!(!fetch.iter().any(|line| line.contains("EXPUNGE")));
    }
    let noop = session.command("A3 NOOP", "A3 OK").await;
    assert!(
        noop.iter().any(|line| line.trim_end() == "* 1 EXPUNGE"),
        "{noop:?}"
    );
    session.finish().await;
}

#[tokio::test]
async fn every_delivery_is_recent_in_exactly_one_session() {
    let mut session = selected_session(1).await;
    for count in 1..=3 {
        // Unchanged polls in between must not lose the claim.
        session.command("A1 NOOP", "A1 OK").await;
        session.deliver_recent();
        // Another view of the folder does not claim anything.
        session.flags(1);
        let noop = session.command("A2 NOOP", "A2 OK").await;
        assert!(
            noop.iter()
                .any(|line| line.trim_end() == format!("* {count} RECENT")),
            "{noop:?}"
        );
    }
    session.finish().await;
}

#[tokio::test]
async fn idle_reports_changes_after_quiet_ticks() {
    let mut session = selected_session(2).await;
    let uids = session.uids.clone();
    session
        .command("A0 ENABLE QRESYNC CONDSTORE", "A0 OK")
        .await;
    session.command("A1 IDLE", "+ idling").await;
    // Longer than two polls.
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    let modseq = rmail_common::imap_state::set_uid_flags(
        &session.mail_root,
        "example.test",
        "user",
        "INBOX",
        uids[1],
        vec!["\\Seen".into()],
    )
    .expect("flags");
    let flags = session.expect("FETCH").await;
    assert!(
        flags
            .last()
            .unwrap()
            .contains(&format!("MODSEQ ({modseq})")),
        "{flags:?}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    session.expunge_elsewhere(uids[0]);
    session.expect(&format!("* VANISHED {}", uids[0])).await;
    // A file another program delivers, without rMail knowing.
    let inbox =
        rmail_common::imap_state::account_maildir(&session.mail_root, "example.test", "user");
    std::fs::write(inbox.join("new/foreign"), b"Subject: foreign\r\n\r\n").expect("drop file");
    session.expect("* 2 EXISTS").await;
    session.command("DONE", "A1 OK").await;
    session.finish().await;
}

#[tokio::test]
async fn a_message_file_another_program_moves_can_still_be_fetched() {
    let mut session = selected_session(1).await;
    session.command("A0 NOOP", "A0 OK").await;
    let inbox =
        rmail_common::imap_state::account_maildir(&session.mail_root, "example.test", "user");
    let file = std::fs::read_dir(inbox.join("new"))
        .expect("list")
        .next()
        .expect("a file")
        .expect("entry");
    std::fs::rename(file.path(), inbox.join("cur").join(file.file_name())).expect("move");
    // Another session notices first, and stores the new state.
    session.flags(1);
    let fetch = session.command("A1 FETCH 1 (BODY.PEEK[])", "A1 ").await;
    assert!(
        fetch.iter().any(|line| line.contains("body 0")),
        "{fetch:?}"
    );
    session.finish().await;
}

/// A folder that is renamed, deleted or replaced by another of the same name
/// is not the one the session has selected.
#[tokio::test]
async fn a_selected_folder_that_goes_away_is_noticed() {
    for case in ["rename", "delete", "replace", "uidvalidity"] {
        let mut session = authenticated_session(0).await;
        let root = session.mail_root.clone();
        let (domain, user) = ("example.test", "user");
        use rmail_common::imap_state as state;
        state::create_folder(&root, domain, user, "Work").expect("create");
        state::append_message(&root, domain, user, "Work", b"Subject: a\r\n\r\n", vec![])
            .expect("append");
        session.command("S1 SELECT Work", "S1 OK").await;
        session.command("A0 NOOP", "A0 OK").await;
        match case {
            "rename" => state::rename_folder(&root, domain, user, "Work", "Play").expect("rename"),
            "delete" => state::delete_folder(&root, domain, user, "Work").expect("delete"),
            "replace" => {
                state::delete_folder(&root, domain, user, "Work").expect("delete");
                state::create_folder(&root, domain, user, "Work").expect("create");
            }
            _ => {
                state_db(&session)
                    .execute_batch(
                        "UPDATE messages SET uid = 7; UPDATE folders SET uidnext = 8,
                         uidvalidity = uidvalidity % 4294967295 + 1 WHERE name = 'Work'",
                    )
                    .expect("new epoch");
            }
        }
        let noop = session.command("A1 NOOP", "A1 ").await;
        let text = noop.concat();
        match case {
            // The session ends, as it did before polls were made cheap.
            "rename" | "delete" => assert!(!text.contains("A1 OK"), "{case}: {text}"),
            _ => assert!(text.contains("* 1 EXPUNGE"), "{case}: {text}"),
        }
    }
}

/// The check that lets a session skip loading its mailbox looks at each part
/// of the folder's state, also when the others are the same.
#[tokio::test]
async fn a_loaded_mailbox_is_current_only_in_the_same_state() {
    let session = selected_session(2).await;
    let root = session.mail_root.to_string_lossy().to_string();
    let load = || crate::mailbox::load_selected_mailbox(&root, "user@example.test", "INBOX");
    for change in [
        "UPDATE folders SET uidvalidity = uidvalidity % 4294967295 + 1",
        "UPDATE folders SET mailbox_id = mailbox_id || 'x'",
        "UPDATE folders SET uidnext = uidnext + 1",
        "UPDATE folders SET highest_modseq = highest_modseq + 1",
        "UPDATE folders SET layout = layout + 1",
        "UPDATE folders SET new_generation = new_generation + 1",
        // Delivered between this session's claim of \\Recent and its load.
        "UPDATE messages SET recent = 1",
        "DELETE FROM folders WHERE name = 'INBOX'",
    ] {
        let mut selected = load().await.expect("load");
        assert!(crate::mailbox::is_current(&root, &selected).await.unwrap());
        selected.expunged.insert(1);
        assert!(!crate::mailbox::is_current(&root, &selected).await.unwrap());
        selected.expunged.clear();
        state_db(&session).execute(change, []).expect(change);
        assert!(
            !crate::mailbox::is_current(&root, &selected).await.unwrap(),
            "{change}"
        );
        rmail_common::imap_state::claim_recent_uids(
            &session.mail_root,
            "example.test",
            "user",
            "INBOX",
        )
        .expect("claim");
    }
}
