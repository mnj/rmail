//! Names are written with capitals, and the local part of our addresses has
//! no case: mail reaches the account all the same, and always in the one
//! directory it has.

use super::*;
use rmail_common::db;

struct Server {
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db_path: std::path::PathBuf,
}

const USER: &str = "user@example.test";

fn server() -> Server {
    let (td, mail_root, db_path) = setup_mailbox();
    Server {
        td,
        mail_root,
        db_path,
    }
}

impl Server {
    /// A mailbox as no program here makes one.
    fn old_mailbox(&self, address: &str, password: &str) {
        rmail_common::sqlite_pool::connection(&self.db_path)
            .unwrap()
            .execute(
                "INSERT INTO mailboxes (address, password_hash) VALUES (?1, ?2)",
                [address, &format!("plain:{password}")],
            )
            .unwrap();
    }

    fn alias(&self, address: &str, targets: &[&str]) {
        db::add_alias(&self.db_path, address, targets).unwrap();
    }

    async fn run(&self, service: SmtpService, commands: &str) -> Vec<String> {
        let hello = match service {
            SmtpService::Lmtp => "LHLO",
            _ => "EHLO",
        };
        let input = format!("{hello} client.test\r\n{commands}QUIT\r\n");
        let (client, server) = duplex(64 * 1024);
        let server = tokio::spawn(process_stream(
            Box::new(server),
            self.mail_root.to_string_lossy().to_string(),
            None,
            Some(self.db_path.to_string_lossy().to_string()),
            None,
            service == SmtpService::Submission,
            false,
            true,
            Arc::new(SecurityConfig {
                srs_domain: "srs.test".to_string(),
                ..SecurityConfig::default()
            }),
            service,
            None,
        ));
        let (mut read, mut write) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            let _ = write.write_all(input.as_bytes()).await;
            write
        });
        let mut replies = String::new();
        read.read_to_string(&mut replies).await.unwrap();
        server.await.unwrap().unwrap();
        drop(writer.await);
        replies
            .split_inclusive("\r\n")
            .map(str::to_string)
            .collect()
    }

    /// One message to `to`; whatever the server said to it.
    async fn send(&self, service: SmtpService, sign_in: &str, from: &str, to: &[&str]) -> String {
        let rcpts: String = to.iter().map(|to| format!("RCPT TO:<{to}>\r\n")).collect();
        let commands = format!(
            "{sign_in}MAIL FROM:<{from}>\r\n{rcpts}DATA\r\nFrom: <{from}>\r\nSubject: hi\r\n\r\nhello\r\n.\r\n"
        );
        self.run(service, &commands).await.concat()
    }

    fn inbox(&self, account: &str) -> usize {
        let (local, domain) = account.split_once('@').unwrap();
        rmail_common::imap_state::load_folder(&self.mail_root, domain, local, "INBOX")
            .unwrap()
            .1
            .len()
    }

    /// The account directories of the domain.
    fn directories(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.mail_root.join("example.test"))
            .map(|entries| entries.flatten().collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn plain(user: &str, password: &str) -> String {
    let response = BASE64_ENGINE.encode(format!("\0{user}\0{password}"));
    format!("AUTH PLAIN {response}\r\n")
}

#[tokio::test]
async fn capitals_reach_the_mailbox_over_smtp_and_lmtp() {
    let server = server();
    for service in [SmtpService::Mta, SmtpService::Lmtp] {
        for to in ["User@example.test", "USER@Example.TEST", USER] {
            let said = server.send(service, "", "x@sender.test", &[to]).await;
            assert!(!said.contains("\r\n550"), "{service:?} {to}: {said}");
        }
    }
    assert_eq!(server.inbox(USER), 6);
    assert_eq!(server.directories(), ["user"]);
    // One account named twice gets one copy.
    let to = ["User@example.test", "uSER@example.test"];
    server
        .send(SmtpService::Mta, "", "x@sender.test", &to)
        .await;
    assert_eq!(server.inbox(USER), 7);
    // And nobody else is let in.
    let said = server
        .send(
            SmtpService::Mta,
            "",
            "x@sender.test",
            &["Users@example.test"],
        )
        .await;
    assert!(said.contains("550 5.1.1 No such user"), "{said}");
}

#[tokio::test]
async fn aliases_groups_catchalls_and_tags_are_found_in_any_case() {
    let server = server();
    server.alias("sales@example.test", &["User@example.test"]);
    server.alias(
        "all@example.test",
        &["USER@example.test", "Bob.Smith@Far.test"],
    );
    server.alias("user+news@example.test", &[USER]);
    for to in [
        "Sales@example.test",
        "ALL@example.test",
        "User+News@example.test",
    ] {
        let said = server
            .send(SmtpService::Mta, "", "x@sender.test", &[to])
            .await;
        assert!(said.contains("250 2.1.5 Recipient OK"), "{to}: {said}");
    }
    assert_eq!(server.inbox(USER), 3);
    // The far server may tell the case apart.
    assert_eq!(queued_for(&server.td, "Bob.Smith@far.test").len(), 1);
    assert_eq!(queued_messages(&server.td).len(), 1);
    let lmtp = server
        .send(
            SmtpService::Lmtp,
            "",
            "x@sender.test",
            &["SALES@example.test"],
        )
        .await;
    assert!(lmtp.contains("250 2.1.5 Delivered"), "{lmtp}");

    db::set_catchall(&server.db_path, "example.test", "User@example.test").unwrap();
    let said = server
        .send(
            SmtpService::Mta,
            "",
            "x@sender.test",
            &["Who.Ever@example.test"],
        )
        .await;
    assert!(said.contains("250 2.1.5 Recipient OK"), "{said}");
    assert_eq!(server.inbox(USER), 5);
    assert_eq!(server.directories(), ["user"]);
}

#[tokio::test]
async fn bounces_of_forwarded_mail_find_the_sender_in_any_case() {
    let server = server();
    for sender in ["User@example.test", "Bob.Smith@far.test"] {
        let to = rmail_common::srs::forward(sender, "srs.test", crate::srs_key()).unwrap();
        let said = server.send(SmtpService::Mta, "", "", &[&to]).await;
        assert!(said.contains("250 2.1.5 Recipient OK"), "{said}");
    }
    assert_eq!(server.inbox(USER), 1);
    assert_eq!(server.directories(), ["user"]);
    assert_eq!(queued_for(&server.td, "Bob.Smith@far.test").len(), 1);
}

#[tokio::test]
async fn submission_takes_the_users_address_in_any_case() {
    let server = server();
    server.alias("sales@example.test", &["User@example.test"]);
    for from in ["User@example.test", "SALES@example.test"] {
        let said = server
            .send(
                SmtpService::Submission,
                &plain("USER@example.test", "password"),
                from,
                &["Postmaster@example.test", "Bob.Smith@far.test"],
            )
            .await;
        assert!(said.contains("235 2.7.0"), "{said}");
        assert!(!said.contains("\r\n55"), "{said}");
    }
    assert_eq!(server.inbox("postmaster@example.test"), 2);
    assert_eq!(queued_for(&server.td, "Bob.Smith@far.test").len(), 2);
    let said = server
        .send(
            SmtpService::Submission,
            &plain(USER, "password"),
            "Postmaster@example.test",
            &["x@far.test"],
        )
        .await;
    assert!(said.contains("553 5.7.1"), "{said}");
}

#[tokio::test]
async fn accounts_that_differ_in_case_only_stay_apart() {
    let server = server();
    server.old_mailbox("User@example.test", "other");
    db::put_sieve_script(&server.db_path, USER, "main", "redirect \"x@far.test\";").unwrap();
    db::set_active_sieve_script(&server.db_path, USER, Some("main")).unwrap();
    // As it is written, else the one in lower case.
    for to in ["User@example.test", "USER@example.test"] {
        server
            .send(SmtpService::Mta, "", "x@sender.test", &[to])
            .await;
    }
    assert_eq!(server.inbox("User@example.test"), 1);
    // The filter is of the one account only.
    assert_eq!(queued_for(&server.td, "x@far.test").len(), 1);
    // In one transaction they are two recipients.
    let both = ["User@example.test", USER];
    server
        .send(SmtpService::Mta, "", "x@sender.test", &both)
        .await;
    assert_eq!(server.inbox("User@example.test"), 2);
    assert_eq!(queued_for(&server.td, "x@far.test").len(), 2);

    // Neither signs in with the other's password, nor sends as the other.
    for (user, password, other) in [
        (USER, "password", "User@example.test"),
        ("User@example.test", "other", USER),
    ] {
        let send = |from: &'static str| {
            let server = &server;
            async move {
                server
                    .send(
                        SmtpService::Submission,
                        &plain(user, password),
                        from,
                        &["y@far.test"],
                    )
                    .await
            }
        };
        let own = if other == USER {
            "User@example.test"
        } else {
            USER
        };
        assert!(!send(own).await.contains("\r\n55"), "{user}");
        assert!(send(other).await.contains("553 5.7.1"), "{user}");
        let wrong = plain(other, password);
        let said = server.run(SmtpService::Submission, &wrong).await.concat();
        assert!(said.contains("535 5.7.8"), "{said}");
    }
}

#[tokio::test]
async fn an_old_row_with_capitals_keeps_its_directory() {
    let server = server();
    server.old_mailbox("Old@example.test", "password");
    server.alias("info@example.test", &["old@example.test"]);
    for to in ["old@example.test", "OLD@example.test", "Info@example.test"] {
        server
            .send(SmtpService::Mta, "", "x@sender.test", &[to])
            .await;
    }
    assert_eq!(server.inbox("Old@example.test"), 3);
    assert_eq!(server.directories(), ["Old"]);
}
