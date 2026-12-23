//! Messages that wait to be stored. A test holds an account's turn, so that
//! nothing here depends on how fast the disk is.

use std::time::Duration;

use tokio::task::JoinHandle;

use super::*;
use crate::session::ACCOUNT_STORES;

/// Long enough for anything that does not wait for a turn.
const PATIENCE: Duration = Duration::from_secs(60);

struct Server {
    _td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db: std::path::PathBuf,
    sessions: usize,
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
            _td: td,
            mail_root,
            db,
            sessions: 1000,
        }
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
        let (local, domain) = account.split_once('@').unwrap();
        rmail_common::imap_state::load_folder(&self.mail_root, domain, local, "INBOX")
            .unwrap()
            .1
            .len()
    }
}

async fn finished(session: JoinHandle<bool>) -> bool {
    tokio::time::timeout(PATIENCE, session)
        .await
        .expect("the session waits")
        .unwrap()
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
