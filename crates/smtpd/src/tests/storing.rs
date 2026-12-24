//! Messages that wait to be stored. A test holds an account's turn, so that
//! nothing here depends on how fast the disk is.

use std::time::Duration;

use tokio::task::JoinHandle;

use super::*;
use crate::session::{ACCOUNT_RUNS, ACCOUNT_STORES};

/// Long enough for anything that does not wait for a turn.
const PATIENCE: Duration = Duration::from_secs(60);

struct Server {
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db: std::path::PathBuf,
    sessions: usize,
    /// Header fields of the messages `converse` sends.
    fields: &'static str,
    /// Set to stop the server.
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Server {
    /// The accounts are this test's own: turns are shared by the process.
    fn new(accounts: &[&str]) -> Self {
        let (td, mail_root, db) = setup_mailbox();
        for account in accounts {
            rmail_common::db::add_mailbox(&db, account, Some("plain:password"), None, None)
                .unwrap();
        }
        Self {
            td,
            mail_root,
            db,
            sessions: 1000,
            fields: "Message-ID: <1@remote.test>\r\nDate: Mon, 1 Jun 2026 10:00:00 +0000\r\n",
            shutdown: tokio::sync::watch::channel(false).0,
        }
    }

    fn script(&self, account: &str, script: &str) {
        rmail_common::db::put_sieve_script(&self.db, account, "main", script).unwrap();
        rmail_common::db::set_active_sieve_script(&self.db, account, Some("main")).unwrap();
    }

    /// Send a message in a session of its own that does not end with QUIT,
    /// and return the replies to its content once the server closes the
    /// connection or has sent as many as `replies`.
    fn converse(
        &self,
        service: SmtpService,
        from: &str,
        to: &[&str],
        replies: usize,
    ) -> JoinHandle<Vec<String>> {
        let hello = match service {
            SmtpService::Lmtp => "LHLO",
            _ => "EHLO",
        };
        let rcpts: String = to.iter().map(|to| format!("RCPT TO:<{to}>\r\n")).collect();
        let input = format!(
            "{hello} localhost\r\nMAIL FROM:<{from}>\r\n{rcpts}DATA\r\n{}Subject: x\r\n\r\nb\r\n.\r\n",
            self.fields
        );
        let security = SecurityConfig {
            smtp_max_concurrent_sessions: self.sessions,
            ..SecurityConfig::default()
        };
        let (client, server) = duplex(64 * 1024);
        tokio::spawn(crate::session::process_stream_with_bindings(
            Box::new(server),
            self.mail_root.to_string_lossy().to_string(),
            None,
            Some(self.db.to_string_lossy().to_string()),
            None,
            false,
            false,
            true,
            Arc::new(security),
            service,
            None,
            None,
            None,
            Some(self.shutdown.subscribe()),
        ));
        tokio::spawn(async move {
            let mut client = BufReader::new(client);
            client.get_mut().write_all(input.as_bytes()).await.unwrap();
            let (mut found, mut content) = (Vec::new(), false);
            while found.len() < replies {
                let mut line = String::new();
                if client.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                if content {
                    found.push(line);
                } else {
                    content = line.starts_with("354 ");
                }
            }
            found
        })
    }

    /// Deliver a message in a session of its own. True when it is accepted.
    fn send(&self, to: &str) -> JoinHandle<bool> {
        let input = format!(
            "EHLO localhost\r\nMAIL FROM:<a@remote.test>\r\nRCPT TO:<{to}>\r\nDATA\r\nSubject: x\r\n\r\nb\r\n.\r\nQUIT\r\n"
        );
        let security = SecurityConfig {
            smtp_max_concurrent_sessions: self.sessions,
            ..SecurityConfig::default()
        };
        let (mail_root, db) = (self.mail_root.clone(), self.db.clone());
        tokio::spawn(async move {
            let (responses, _) = run_prepared_session(
                input.into_bytes(),
                64 * 1024,
                security,
                false,
                SmtpService::Mta,
                tempfile::tempdir().unwrap(),
                mail_root,
                db,
            )
            .await;
            accepted(&responses) == 1
        })
    }

    fn stored(&self, account: &str) -> usize {
        self.stored_in(account, "INBOX")
    }

    fn stored_in(&self, account: &str, folder: &str) -> usize {
        let (local, domain) = account.split_once('@').unwrap();
        rmail_common::imap_state::load_folder(&self.mail_root, domain, local, folder)
            .unwrap()
            .1
            .len()
    }
}

async fn finished<T>(session: JoinHandle<T>) -> T {
    tokio::time::timeout(PATIENCE, session)
        .await
        .expect("the session waits")
        .unwrap()
}

/// Until `count` have a turn for the account or wait for one.
async fn queued(account: &str, count: usize) {
    tokio::time::timeout(PATIENCE, async {
        while ACCOUNT_STORES.queue(account) != count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("they do not wait");
}

/// More messages than may be stored at once wait for one account. They take
/// no place from others, and none of them fails.
#[tokio::test]
async fn a_busy_account_holds_up_nobody_else() {
    let (busy, calm) = ("busy@example.test", "calm@example.test");
    let server = Server::new(&[busy, calm]);
    let turn = ACCOUNT_STORES.take(busy, PATIENCE, 0).await.unwrap();
    let waiting: Vec<_> = (0..70).map(|_| server.send(busy)).collect();
    // For them to get there.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(finished(server.send(calm)).await);
    assert_eq!((server.stored(calm), server.stored(busy)), (1, 0));
    drop(turn);
    for session in waiting {
        assert!(session.await.unwrap());
    }
    assert_eq!(server.stored(busy), 70);
}

/// One account's messages may keep a quarter of the sessions waiting. The
/// client of the next one is told to come back.
#[tokio::test]
async fn few_messages_wait_for_one_account() {
    let account = "queue@example.test";
    let mut server = Server::new(&[account]);
    server.sessions = 8;
    let turn = ACCOUNT_STORES.take(account, PATIENCE, 0).await.unwrap();
    let mut sessions: Vec<_> = (0..3).map(|_| server.send(account)).collect();
    // Whichever comes last does not wait.
    let refused = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Some(index) = sessions.iter().position(JoinHandle::is_finished) {
                break sessions.remove(index).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all of them wait");
    assert!(!refused);
    drop(turn);
    for session in sessions {
        assert!(finished(session).await);
    }
    assert_eq!(server.stored(account), 2);
}

/// A domain's journal copies all go to one account, and take their turns
/// there like other mail.
#[tokio::test]
async fn journal_copies_take_turns() {
    let (user, archive) = ("journaled@example.test", "journal@example.test");
    let server = Server::new(&[user, archive]);
    rmail_common::journal::set(&server.db, "example.test", Some(archive)).unwrap();
    let turn = ACCOUNT_STORES.take(archive, PATIENCE, 0).await.unwrap();
    let mut session = server.send(user);
    while server.stored(user) == 0 {
        assert!(!session.is_finished());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let early = tokio::time::timeout(Duration::from_secs(1), &mut session).await;
    assert!(early.is_err(), "the copy did not wait");
    drop(turn);
    assert!(finished(session).await);
    assert_eq!(server.stored(archive), 1);
}

/// Whoever is next finds all the copies a script made: they take one turn,
/// not one each, behind everyone who came meanwhile.
#[tokio::test]
async fn a_script_files_its_copies_in_one_turn() {
    let account = "copies@example.test";
    let server = Server::new(&[account]);
    server.script(
        account,
        "require \"fileinto\"; keep; fileinto \"A\"; fileinto \"B\";",
    );
    let turn = ACCOUNT_STORES.take(account, PATIENCE, 0).await.unwrap();
    let session = server.send(account);
    queued(account, 2).await;
    let next = tokio::spawn(ACCOUNT_STORES.take(account, PATIENCE, 9));
    queued(account, 3).await;
    drop(turn);
    let next = finished(next).await.unwrap();
    let copies = ["INBOX", "A", "B"].map(|folder| server.stored_in(account, folder));
    assert_eq!(copies, [1, 1, 1]);
    drop(next);
    assert!(finished(session).await);
}

/// A message reaches one recipient and not the other, for a reason that
/// passes. Its client keeps it, whether or not the sender could be told, and
/// who has it does not get it again.
#[tokio::test]
async fn mail_is_not_given_up_for_some() {
    let (first, second) = ("part-one@example.test", "part-two@example.test");
    for from in ["", "a@remote.test"] {
        let mut server = Server::new(&[first, second]);
        // One may wait, and that place is taken.
        server.sessions = 4;
        let turn = ACCOUNT_STORES.take(second, PATIENCE, 0).await.unwrap();
        let waiting = tokio::spawn(ACCOUNT_STORES.take(second, PATIENCE, 1));
        queued(second, 2).await;
        let send = || server.converse(SmtpService::Mta, from, &[first, second], 1);
        for _ in 0..2 {
            let replies = finished(send()).await;
            assert!(replies[0].starts_with("451 4.3.0"), "{replies:?}");
            assert_eq!((server.stored(first), server.stored(second)), (1, 0));
        }
        drop(turn);
        drop(finished(waiting).await);
        let replies = finished(send()).await;
        assert!(replies[0].starts_with("250 "), "{replies:?}");
        assert_eq!((server.stored(first), server.stored(second)), (1, 1));
        // Accepted for both: if it comes once more, it was sent once more.
        let replies = finished(send()).await;
        assert!(replies[0].starts_with("250 "), "{replies:?}");
        assert_eq!((server.stored(first), server.stored(second)), (2, 2));
        assert!(queued_messages(&server.td).is_empty());
    }
}

/// Unless who has the message would get it again: it cannot be told from a
/// new one, or who has it cannot be noted. The sender hears of the failure.
#[tokio::test]
async fn a_report_is_better_than_the_message_twice() {
    let (first, second) = ("twice-one@example.test", "twice-two@example.test");
    for fields in ["Message-ID: <1@remote.test>\r\n", ""] {
        let mut server = Server::new(&[first, second]);
        server.sessions = 4;
        if fields.is_empty() {
            rmail_common::sqlite_pool::connection(&server.db)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER full BEFORE INSERT ON part_delivered
                     BEGIN SELECT RAISE(FAIL, 'no room'); END",
                )
                .unwrap();
        } else {
            server.fields = fields;
        }
        let turn = ACCOUNT_STORES.take(second, PATIENCE, 0).await.unwrap();
        let waiting = tokio::spawn(ACCOUNT_STORES.take(second, PATIENCE, 1));
        queued(second, 2).await;
        let from = "a@remote.test";
        let session = server.converse(SmtpService::Mta, from, &[first, second], 1);
        assert!(finished(session).await[0].starts_with("250 "));
        assert_eq!((server.stored(first), server.stored(second)), (1, 0));
        let reports = queued_messages(&server.td);
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(reports[0].contains(second), "{reports:?}");
        drop(turn);
        drop(finished(waiting).await);
    }
}

/// A notice without a Message-ID or a date may be the same every time. When
/// it cannot be told from a new one, everyone gets it.
#[tokio::test]
async fn mail_that_may_be_new_goes_to_everyone() {
    let (first, second) = ("new-one@example.test", "new-two@example.test");
    let mut server = Server::new(&[first, second]);
    server.sessions = 4;
    server.fields = "Message-ID: <1@remote.test>\r\n";
    let turn = ACCOUNT_STORES.take(second, PATIENCE, 0).await.unwrap();
    let waiting = tokio::spawn(ACCOUNT_STORES.take(second, PATIENCE, 1));
    queued(second, 2).await;
    let send = || server.converse(SmtpService::Mta, "", &[first, second], 1);
    assert!(finished(send()).await[0].starts_with("451 4.3.0"));
    assert_eq!((server.stored(first), server.stored(second)), (1, 0));
    drop(turn);
    drop(finished(waiting).await);
    assert!(finished(send()).await[0].starts_with("250 "));
    assert_eq!((server.stored(first), server.stored(second)), (2, 1));
}

/// Who has the message cannot be looked up. Nobody gets it then, so that the
/// client can send it again.
#[tokio::test]
async fn mail_without_a_sender_waits_for_the_database() {
    let (first, second) = ("look-one@example.test", "look-two@example.test");
    let server = Server::new(&[first, second]);
    let conn = rmail_common::sqlite_pool::connection(&server.db).unwrap();
    let rename = |from: &str, to: &str| {
        conn.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap()
    };
    rename("part_delivered", "elsewhere");
    let send = |to: &[&str]| server.converse(SmtpService::Mta, "", to, 1);
    assert!(finished(send(&[first, second])).await[0].starts_with("451 4.3.0"));
    assert_eq!((server.stored(first), server.stored(second)), (0, 0));
    // The reply for one recipient says it all.
    assert!(finished(send(&[first])).await[0].starts_with("250 "));
    rename("elsewhere", "part_delivered");
    assert!(finished(send(&[first, second])).await[0].starts_with("250 "));
    assert_eq!((server.stored(first), server.stored(second)), (2, 1));
}

/// When the server is to stop, the clients of messages that wait are told to
/// come back, and nothing is stored that they send again.
#[tokio::test]
async fn messages_that_wait_are_let_go_on_shutdown() {
    let (busy, filtered, calm) = (
        "stop@example.test",
        "stop-filter@example.test",
        "stop-calm@example.test",
    );
    let server = Server::new(&[busy, filtered, calm]);
    server.script(filtered, "keep;");
    let turn = ACCOUNT_STORES.take(busy, PATIENCE, 0).await.unwrap();
    let mut runs = Vec::new();
    for _ in 0..2 {
        runs.push(ACCOUNT_RUNS.take(filtered, PATIENCE, 0).await.unwrap());
    }
    let sender = "a@remote.test";
    let mut sessions: Vec<_> = (0..5)
        .map(|_| server.converse(SmtpService::Mta, sender, &[busy, calm], 2))
        .collect();
    // Recipients behind the one that waits are not served either.
    sessions.push(server.converse(SmtpService::Lmtp, sender, &[busy, calm], 3));
    // One has the message; it is not lost for the other.
    let part = server.converse(SmtpService::Mta, "", &[calm, busy], 2);
    let told = server.converse(SmtpService::Mta, sender, &[calm, busy], 2);
    queued(busy, 9).await;
    let script = server.converse(SmtpService::Mta, sender, &[filtered], 2);
    while ACCOUNT_RUNS.queue(filtered) != 3 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.shutdown.send_replace(true);
    sessions.extend([part, told, script]);
    for (index, session) in sessions.into_iter().enumerate() {
        let replies = finished(session).await;
        assert_eq!(replies.len(), if index == 5 { 2 } else { 1 }, "{replies:?}");
        for reply in replies {
            assert!(reply.starts_with("421 4.3.2 "), "{reply}");
        }
    }
    // The turns were held all along.
    drop((turn, runs));
    assert_eq!(
        [busy, filtered, calm].map(|to| server.stored(to)),
        [0, 0, 2]
    );
}

/// Unless others have the message and its sender would hear that it failed.
#[tokio::test]
async fn a_message_others_have_waits_on_during_shutdown() {
    let (calm, busy) = ("on-calm@example.test", "on-busy@example.test");
    let mut server = Server::new(&[calm, busy]);
    // It could not be told from a new one if it came again.
    server.fields = "";
    let turn = ACCOUNT_STORES.take(busy, PATIENCE, 0).await.unwrap();
    let session = server.converse(SmtpService::Mta, "a@remote.test", &[calm, busy], 1);
    queued(busy, 2).await;
    server.shutdown.send_replace(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!session.is_finished());
    drop(turn);
    assert!(finished(session).await[0].starts_with("250 "));
    assert_eq!((server.stored(calm), server.stored(busy)), (1, 1));
}
