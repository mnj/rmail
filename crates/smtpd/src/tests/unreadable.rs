//! The settings database cannot be read between the commands of a message.
//! That says nothing about whose the message is: the client keeps it.

use rmail_common::test_support::{SetAside, Unreadable};

use super::*;

const MESSAGE: &str = "From: a@sender.test\r\nMessage-ID: <1@sender.test>\r\nDate: Mon, 1 Jun 2026 10:00:00 +0000\r\nSubject: hi\r\n\r\nbody\r\n";
const AUTH_USER: &str = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk";

struct Server {
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db: std::path::PathBuf,
    service: SmtpService,
    security: SecurityConfig,
}

/// A session that is spoken to line by line.
struct Client(BufReader<tokio::io::DuplexStream>);

impl Server {
    fn new(service: SmtpService) -> Self {
        let (td, mail_root, db) = setup_mailbox();
        Self {
            td,
            mail_root,
            db,
            service,
            security: SecurityConfig::default(),
        }
    }

    async fn client(&self) -> Client {
        let (client, server) = duplex(64 * 1024);
        tokio::spawn(process_stream(
            Box::new(server),
            self.mail_root.to_string_lossy().to_string(),
            None,
            Some(self.db.to_string_lossy().to_string()),
            None,
            true,
            false,
            true,
            Arc::new(self.security.clone()),
            self.service,
            None,
        ));
        let mut client = Client(BufReader::new(client));
        client.reply().await;
        let hello = match self.service {
            SmtpService::Lmtp => "LHLO client.test",
            _ => "EHLO client.test",
        };
        assert!(client.say(hello).await.starts_with("250 "));
        if self.service == SmtpService::Submission {
            assert!(client.say(AUTH_USER).await.starts_with("235 "));
        }
        client
    }

    /// Offer a message up to its content, which `finish` sends.
    async fn offer(&self, from: &str, to: &[&str]) -> Client {
        let mut client = self.client().await;
        let mail = client.say(&format!("MAIL FROM:<{from}>")).await;
        assert!(mail.starts_with("250 "), "{mail}");
        for to in to {
            let rcpt = client.say(&format!("RCPT TO:<{to}>")).await;
            assert!(rcpt.starts_with("250 "), "{rcpt}");
        }
        assert!(client.say("DATA").await.starts_with("354 "));
        client
    }

    fn inbox(&self, local: &str) -> usize {
        rmail_common::imap_state::load_folder(&self.mail_root, "example.test", local, "INBOX")
            .map_or(0, |(_, messages)| messages.len())
    }

    fn change(&self, sql: &str) {
        let conn = rmail_common::sqlite_pool::connection(&self.db).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn queued(&self) -> usize {
        queued_messages(&self.td).len()
    }
}

impl Client {
    async fn say(&mut self, line: &str) -> String {
        let line = format!("{line}\r\n");
        self.0.get_mut().write_all(line.as_bytes()).await.unwrap();
        self.reply().await
    }

    /// The last line of a reply.
    async fn reply(&mut self) -> String {
        loop {
            let mut line = String::new();
            assert_ne!(self.0.read_line(&mut line).await.unwrap(), 0, "closed");
            if line.as_bytes()[3] == b' ' {
                return line.trim_end().to_string();
            }
        }
    }

    async fn finish(&mut self, message: &str) -> String {
        self.say(&format!("{message}.")).await
    }
}

#[tokio::test]
async fn a_message_waits_with_its_client_and_is_delivered_once() {
    for (service, from, to) in [
        (SmtpService::Mta, "a@sender.test", "user@example.test"),
        (SmtpService::Mta, "a@sender.test", "team@example.test"),
        // Nobody could be told that it was lost.
        (SmtpService::Mta, "", "team@example.test"),
        (
            SmtpService::Submission,
            "user@example.test",
            "team@example.test",
        ),
    ] {
        let server = Server::new(service);
        let message = MESSAGE.replace(
            "a@sender.test",
            if from.is_empty() { "x@y.test" } else { from },
        );
        let rcpts = [to, "postmaster@example.test"];
        let mut client = server.offer(from, &rcpts).await;
        let locked = Unreadable::new(&server.db);
        let reply = client.finish(&message).await;
        locked.release();
        assert!(reply.starts_with("451 "), "{service:?} {reply}");
        // Not sent out as if the recipients were of another server, nor
        // reported as failed while the client goes on trying.
        assert_eq!(server.queued(), 0, "{service:?}");
        assert_eq!((server.inbox("user"), server.inbox("postmaster")), (0, 0));

        let mut client = server.offer(from, &rcpts).await;
        let reply = client.finish(&message).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!((server.inbox("user"), server.inbox("postmaster")), (1, 1));
        assert_eq!(server.queued(), 0);
    }
}

#[tokio::test]
async fn lmtp_says_so_for_each_recipient() {
    let server = Server::new(SmtpService::Lmtp);
    let to = ["user@example.test", "postmaster@example.test"];
    let mut client = server.offer("a@sender.test", &to).await;
    let locked = Unreadable::new(&server.db);
    let replies = [client.finish(MESSAGE).await, client.reply().await];
    locked.release();
    for (reply, to) in replies.iter().zip(to) {
        assert!(reply.starts_with("451 ") && reply.contains(to), "{reply}");
    }
    assert_eq!((server.inbox("user"), server.inbox("postmaster")), (0, 0));
}

#[tokio::test]
async fn recipients_and_senders_are_not_refused_for_good() {
    let server = Server::new(SmtpService::Lmtp);
    rmail_common::db::add_alias(&server.db, "me@example.test", &["user@example.test"]).unwrap();
    let mut client = server.client().await;
    assert!(
        client
            .say("MAIL FROM:<a@sender.test>")
            .await
            .starts_with("250 ")
    );
    let locked = Unreadable::new(&server.db);
    for to in ["user@example.test", "me@example.test", "who@example.test"] {
        let reply = client.say(&format!("RCPT TO:<{to}>")).await;
        assert!(reply.starts_with("451 "), "{to}: {reply}");
    }
    locked.release();
    let reply = client.say("RCPT TO:<me@example.test>").await;
    assert!(reply.starts_with("250 "), "{reply}");
}

/// Whose the address is depends on whether there is another account with it in
/// this spelling.
#[tokio::test]
async fn a_sender_in_capitals_is_not_refused_for_good() {
    let server = Server::new(SmtpService::Submission);
    let mut client = server.client().await;
    let mail = "MAIL FROM:<User@example.test>";
    let locked = Unreadable::new(&server.db);
    let reply = client.say(mail).await;
    locked.release();
    assert!(reply.starts_with("451 "), "{reply}");
    let reply = client.say(mail).await;
    assert!(reply.starts_with("250 "), "{reply}");
}

/// What an address leads to cannot be read, though the address itself can.
#[tokio::test]
async fn a_target_that_cannot_be_read_is_not_a_missing_one() {
    let server = Server::new(SmtpService::Lmtp);
    rmail_common::db::add_alias(&server.db, "me@example.test", &["user@example.test"]).unwrap();
    rmail_common::db::set_catchall(&server.db, "example.test", "user@example.test").unwrap();
    let mut client = server.client().await;
    client.say("MAIL FROM:<a@sender.test>").await;
    // No quota is negative.
    server.change("UPDATE mailboxes SET quota_bytes = -1 WHERE address = 'user@example.test'");
    for to in ["me@example.test", "any@example.test"] {
        let reply = client.say(&format!("RCPT TO:<{to}>")).await;
        assert!(reply.starts_with("451 "), "{to}: {reply}");
    }
    server.change("UPDATE mailboxes SET quota_bytes = NULL");
    for to in ["me@example.test", "any@example.test"] {
        let reply = client.say(&format!("RCPT TO:<{to}>")).await;
        assert!(reply.starts_with("250 "), "{to}: {reply}");
    }
}

#[tokio::test]
async fn an_alias_with_damaged_targets_is_not_an_empty_one() {
    for service in [SmtpService::Mta, SmtpService::Lmtp] {
        let server = Server::new(service);
        server.change("UPDATE aliases SET targets = 'not a list'");
        let mut client = server.client().await;
        client.say("MAIL FROM:<a@sender.test>").await;
        let reply = client.say("RCPT TO:<team@example.test>").await;
        assert!(reply.starts_with("451 "), "{reply}");
    }
}

/// Signed in while the aliases could not be read, an account may use them
/// once they can be, and is not told that they are someone else's before.
#[tokio::test]
async fn an_alias_is_not_taken_for_a_strangers_address() {
    let server = Server::new(SmtpService::Submission);
    rmail_common::db::add_alias(&server.db, "me@example.test", &["user@example.test"]).unwrap();
    let aliases = SetAside::new(&server.db, "aliases", "targets");
    let mut client = server.client().await;
    let own = client.say("MAIL FROM:<user@example.test>").await;
    assert!(own.starts_with("250 "), "{own}");
    client.say("RSET").await;
    let reply = client.say("MAIL FROM:<me@example.test>").await;
    assert!(reply.starts_with("451 "), "{reply}");
    aliases.put_back();
    let reply = client.say("MAIL FROM:<other@example.test>").await;
    assert!(reply.starts_with("553 "), "{reply}");
    let reply = client.say("MAIL FROM:<me@example.test>").await;
    assert!(reply.starts_with("250 "), "{reply}");
}

/// The same for the author the message names.
#[tokio::test]
async fn an_alias_in_the_from_field_is_looked_up_again() {
    let mut server = Server::new(SmtpService::Submission);
    server.security.submission_require_from_alignment = true;
    rmail_common::db::add_alias(&server.db, "me@example.test", &["user@example.test"]).unwrap();
    let message = MESSAGE.replace("a@sender.test", "me@example.test");
    let to = ["postmaster@example.test"];
    // Not when signing in, so the message's own From field may be an alias.
    let aliases = SetAside::new(&server.db, "aliases", "targets");
    let mut client = server.offer("user@example.test", &to).await;
    let reply = client.finish(&message).await;
    assert!(reply.starts_with("451 "), "{reply}");
    let mut client = server.offer("user@example.test", &to).await;
    aliases.put_back();
    let reply = client.finish(&message).await;
    assert!(reply.starts_with("250 "), "{reply}");
    let mut client = server.offer("user@example.test", &to).await;
    let strangers = message.replace("me@example.test", "other@example.test");
    let reply = client.finish(&strangers).await;
    assert!(reply.starts_with("553 "), "{reply}");
}

/// A script may refuse the message or send it on. Without it, nothing is
/// filed; the archive gets no copy of what was not delivered.
#[tokio::test]
async fn filter_rules_and_archives_are_not_skipped() {
    let server = Server::new(SmtpService::Mta);
    rmail_common::db::add_mailbox(&server.db, "archive@example.test", None, None, None).unwrap();
    let archive = Some("archive@example.test");
    rmail_common::journal::set(&server.db, "example.test", archive).unwrap();
    for (table, column) in [
        ("sieve_scripts", "content"),
        ("journal_policies", "archive"),
    ] {
        let mut client = server.offer("a@sender.test", &["user@example.test"]).await;
        let away = SetAside::new(&server.db, table, column);
        let reply = client.finish(MESSAGE).await;
        away.put_back();
        assert!(reply.starts_with("451 "), "{table}: {reply}");
        assert_eq!((server.inbox("user"), server.inbox("archive")), (0, 0));
    }
    let mut client = server.offer("a@sender.test", &["user@example.test"]).await;
    assert!(client.finish(MESSAGE).await.starts_with("250 "));
    assert_eq!((server.inbox("user"), server.inbox("archive")), (1, 1));
}

/// Only one recipient's rules cannot be read. That is found out before the
/// others have the message.
#[tokio::test]
async fn one_unread_script_keeps_the_message_with_its_client() {
    for service in [SmtpService::Mta, SmtpService::Submission] {
        let server = Server::new(service);
        let user = "user@example.test";
        rmail_common::db::put_sieve_script(&server.db, user, "main", "keep;").unwrap();
        rmail_common::db::set_active_sieve_script(&server.db, user, Some("main")).unwrap();
        server.change("UPDATE sieve_scripts SET content = x'ff00'");
        let from = match service {
            SmtpService::Submission => user,
            _ => "a@sender.test",
        };
        let message = MESSAGE.replace("a@sender.test", from);
        let to = ["postmaster@example.test", user];
        let mut client = server.offer(from, &to).await;
        let reply = client.finish(&message).await;
        assert!(reply.starts_with("451 "), "{reply}");
        assert_eq!((server.inbox("user"), server.inbox("postmaster")), (0, 0));
        assert_eq!(server.queued(), 0);
        server.change("UPDATE sieve_scripts SET content = 'keep;'");
        let mut client = server.offer(from, &to).await;
        assert!(client.finish(&message).await.starts_with("250 "));
        assert_eq!((server.inbox("user"), server.inbox("postmaster")), (1, 1));
    }
}

/// An archive may be a duty: that there is none is only said when the table
/// was read, not when it is gone.
#[tokio::test]
async fn mail_waits_while_the_archives_are_gone() {
    let server = Server::new(SmtpService::Mta);
    let to = ["user@example.test"];
    let mut client = server.offer("a@sender.test", &to).await;
    server.change("ALTER TABLE journal_policies RENAME TO away");
    let reply = client.finish(MESSAGE).await;
    assert!(reply.starts_with("451 "), "{reply}");
    // Looking does not make an empty one.
    server.change("ALTER TABLE away RENAME TO journal_policies");
    let mut client = server.offer("a@sender.test", &to).await;
    assert!(client.finish(MESSAGE).await.starts_with("250 "));
    assert_eq!(server.inbox("user"), 1);
}
