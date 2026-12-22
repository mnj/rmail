//! What Sieve scripts do to a delivery beyond the basics in the parent.

use super::*;

const ACCOUNT: &str = "user@example.test";

/// One session over a prepared store, unauthenticated unless `auth`.
struct Server {
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db: std::path::PathBuf,
    service: SmtpService,
}

impl Server {
    fn new() -> Self {
        let (td, mail_root, db) = setup_mailbox();
        Self {
            td,
            mail_root,
            db,
            service: SmtpService::Mta,
        }
    }

    fn script(self, account: &str, script: &str) -> Self {
        rmail_common::db::put_sieve_script(&self.db, account, "main", script).unwrap();
        rmail_common::db::set_active_sieve_script(&self.db, account, Some("main")).unwrap();
        self
    }

    /// Send `commands` (without the greeting and QUIT) and return the replies
    /// after the greeting's.
    async fn session(self, commands: &str) -> (Vec<String>, Self) {
        let hello = if self.service == SmtpService::Lmtp {
            "LHLO"
        } else {
            "EHLO"
        };
        let (responses, td) = run_prepared_session(
            format!("{hello} localhost\r\n{commands}QUIT\r\n").into_bytes(),
            64 * 1024,
            SecurityConfig::default(),
            false,
            self.service,
            self.td,
            self.mail_root.clone(),
            self.db.clone(),
        )
        .await;
        (responses, Self { td, ..self })
    }

    fn stored(&self, account: &str, folder: &str) -> usize {
        let (local, domain) = account.split_once('@').unwrap();
        let maildir = self
            .td
            .path()
            .join(format!("mail/{domain}/{local}/Maildir"));
        files_in(match folder {
            "INBOX" => maildir.join("new"),
            _ => maildir.join(format!(".{folder}/new")),
        })
    }
}

fn message(from: &str, rcpts: &[&str], message: &str) -> String {
    let rcpts: String = rcpts
        .iter()
        .map(|rcpt| format!("RCPT TO:<{rcpt}>\r\n"))
        .collect();
    format!("MAIL FROM:<{from}>\r\n{rcpts}DATA\r\n{message}\r\n.\r\n")
}

#[tokio::test]
async fn sieve_asks_the_account_which_folders_exist() {
    let script = "require [\"fileinto\", \"mailbox\"]; if mailboxexists \"Lists.rust\" { fileinto \"Seen\"; } else { fileinto :create \"Lists.rust\"; }";
    let mail = message("a@remote.test", &[ACCOUNT], "Subject: x\r\n\r\nb");
    let (responses, server) = Server::new()
        .script(ACCOUNT, script)
        .session(&mail.repeat(2))
        .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "Lists.rust"), 1);
    assert_eq!(server.stored(ACCOUNT, "Seen"), 1);
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 0);
}

/// Mail for a folder that cannot be made stays in the inbox.
#[tokio::test]
async fn sieve_folder_names_from_messages_are_checked() {
    let server = Server::new().script(
        ACCOUNT,
        "require [\"fileinto\", \"variables\"]; if header :matches \"subject\" \"*\" { fileinto \"${1}\"; }",
    );
    let long = "x".repeat(300);
    let mail = ["Topic", "../../etc", &long]
        .map(|subject| {
            message(
                "a@remote.test",
                &[ACCOUNT],
                &format!("Subject: {subject}\r\n\r\nb"),
            )
        })
        .concat();
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 3, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "Topic"), 1);
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 2);
}

/// `envelope "to"` is the address the client gave, alias or not, and never
/// one from an earlier message.
#[tokio::test]
async fn sieve_sees_the_recipient_as_given() {
    let server = Server::new().script(
        ACCOUNT,
        "require [\"envelope\", \"subaddress\", \"variables\", \"fileinto\"]; if envelope :matches :detail \"to\" \"*\" { fileinto \"${1}\"; }",
    );
    rmail_common::db::add_alias(&server.db, "user+shop@example.test", &[ACCOUNT]).unwrap();
    let body = "Subject: x\r\n\r\nb";
    let mail = message("a@remote.test", &["user+shop@example.test"], body)
        + &message("a@remote.test", &[ACCOUNT], body);
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "shop"), 1);
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
}
