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

    fn mailbox(self, address: &str) -> Self {
        rmail_common::db::add_mailbox(&self.db, address, Some("plain:password"), None, None)
            .unwrap();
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

const OTHER: &str = "other@example.test";

fn refusing(account: &str, command: &str) -> Server {
    let mut server = Server::new();
    if account != ACCOUNT {
        server = server.mailbox(account);
    }
    server.script(
        account,
        &format!("require [\"reject\", \"ereject\"]; {command} \"Not here.\r\nTry elsewhere.\";"),
    )
}

/// The refusal is the reply to the message, so nobody has to send a report.
#[tokio::test]
async fn sieve_reject_is_the_reply_when_nobody_accepts() {
    for command in ["reject", "ereject"] {
        let mail = message("a@remote.test", &[ACCOUNT], "Subject: x\r\n\r\nb");
        let (responses, server) = refusing(ACCOUNT, command).session(&mail).await;
        let refusal = responses.iter().position(|line| line.starts_with("550"));
        assert_eq!(
            responses[refusal.unwrap()..][..2],
            [
                "550-5.7.1 Not here.\r\n".to_string(),
                "550 5.7.1 Try elsewhere.\r\n".to_string()
            ]
        );
        assert_eq!(accepted(&responses), 0, "{responses:?}");
        assert_eq!(server.stored(ACCOUNT, "INBOX"), 0);
        assert!(queued_eml(&server.td).is_empty());
    }
}

/// One reply covers both recipients, and anyone can write a sender address:
/// a report to it would be backscatter. The refusing account keeps the mail.
#[tokio::test]
async fn sieve_reject_never_reports_to_an_unverified_sender() {
    for command in ["reject", "ereject"] {
        for from in ["victim@remote.test", ""] {
            let mail = message(from, &[OTHER, ACCOUNT], "Subject: x\r\n\r\nb");
            let (responses, server) = refusing(OTHER, command).session(&mail).await;
            assert_eq!(accepted(&responses), 1, "{responses:?}");
            assert!(queued_eml(&server.td).is_empty());
            assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
            assert_eq!(server.stored(OTHER, "INBOX"), 1);
        }
    }
}

/// LMTP replies for each recipient, so each refusal is its own.
#[tokio::test]
async fn sieve_reject_over_lmtp_is_per_recipient() {
    let mut server = refusing(OTHER, "ereject");
    server.service = SmtpService::Lmtp;
    let mail = message("a@remote.test", &[OTHER, ACCOUNT], "Subject: x\r\n\r\nb");
    let (responses, server) = server.session(&mail).await;
    let data = responses
        .iter()
        .position(|line| line.starts_with("354"))
        .unwrap();
    let replies = &responses[data + 1..responses.len() - 1];
    assert!(replies[0].starts_with("550"), "{replies:?}");
    assert_eq!(
        replies.last().unwrap(),
        "250 2.1.5 Delivered <user@example.test>\r\n"
    );
    assert_eq!(server.stored(OTHER, "INBOX"), 0);
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
    assert!(queued_eml(&server.td).is_empty());
}

/// A sender that signed in is told about the recipient that refused, under
/// the address it wrote, and gets the headers only.
#[tokio::test]
async fn sieve_reject_reports_to_an_authenticated_sender() {
    let submit = |server: Server, notify: &str| {
        let auth = BASE64_ENGINE.encode("\0user@example.test\0password");
        let commands = format!(
            "AUTH PLAIN {auth}\r\nMAIL FROM:<{ACCOUNT}>\r\nRCPT TO:<sales@example.test>{notify}\r\nRCPT TO:<{ACCOUNT}>\r\nDATA\r\nFrom: {ACCOUNT}\r\nMessage-ID: <m1@x.test>\r\nSubject: offer\r\n\r\nsecret text\r\n.\r\n"
        );
        let hello = "EHLO localhost\r\n";
        async move {
            rmail_common::db::add_alias(&server.db, "sales@example.test", &[OTHER]).unwrap();
            let (responses, td) = run_prepared_session(
                format!("{hello}{commands}QUIT\r\n").into_bytes(),
                64 * 1024,
                SecurityConfig::default(),
                true,
                SmtpService::Submission,
                server.td,
                server.mail_root.clone(),
                server.db.clone(),
            )
            .await;
            (responses, Server { td, ..server })
        }
    };
    for (command, kind, field) in [
        ("ereject", "delivery-status", "Status: 5.7.1\r\n"),
        (
            "reject",
            "disposition-notification",
            "Disposition: automatic-action/MDN-sent-automatically; deleted\r\n",
        ),
    ] {
        let (responses, server) = submit(refusing(OTHER, command), "").await;
        assert_eq!(accepted(&responses), 1, "{responses:?}");
        assert_eq!(server.stored(OTHER, "INBOX"), 0);
        assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
        let reports = queued_for(&server.td, ACCOUNT);
        assert_eq!(reports.len(), 1, "{reports:?}");
        let report = &reports[0];
        assert!(report.contains(&format!("report-type={kind};")), "{report}");
        assert!(report.contains(field), "{report}");
        assert!(report.contains("Final-Recipient: rfc822; sales@example.test\r\n"));
        assert!(report.contains("Not here."));
        assert!(report.contains("Subject: offer\r\n"));
        assert!(!report.contains("secret text"));
        assert!(!report.contains(OTHER), "{report}");
        assert!(!report.contains("X-RMail-Envelope-From: user@"), "{report}");
    }
    // It asked not to be told, so the message stays where it was sent.
    let (_, server) = submit(refusing(OTHER, "ereject"), " NOTIFY=NEVER").await;
    assert!(queued_eml(&server.td).is_empty());
    assert_eq!(server.stored(OTHER, "INBOX"), 1);
}

/// The copy that was to be kept did not fit. That is a failed delivery like
/// any other, and the sender hears of it.
#[tokio::test]
async fn sieve_reject_that_cannot_be_kept_is_a_failed_delivery() {
    let server = refusing(OTHER, "reject");
    rmail_common::db::set_mailbox_quota(&server.db, OTHER, Some(50)).unwrap();
    let mail = message("a@remote.test", &[OTHER, ACCOUNT], "Subject: x\r\n\r\nb");
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(server.stored(OTHER, "INBOX"), 0);
    let reports = queued_for(&server.td, "a@remote.test");
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].contains("Status: 5.2.2\r\n"), "{}", reports[0]);
    assert!(!reports[0].contains("Not here."));
}

/// Another target may still get the message, so the client is asked to try
/// again rather than told of the refusal.
#[tokio::test]
async fn sieve_reject_does_not_hide_a_failure_behind_the_same_address() {
    let server = refusing(OTHER, "reject");
    rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, Some(50)).unwrap();
    rmail_common::db::add_alias(&server.db, "sales@example.test", &[OTHER, ACCOUNT]).unwrap();
    let mail = message(
        "a@remote.test",
        &["sales@example.test"],
        "Subject: x\r\n\r\nb",
    );
    let (responses, server) = server.session(&mail).await;
    assert!(
        responses.contains(&"452 4.2.2 Mailbox storage limit exceeded\r\n".to_string()),
        "{responses:?}"
    );
    assert!(queued_eml(&server.td).is_empty());
}

/// A script that refuses and files is broken; the message is kept.
#[tokio::test]
async fn sieve_reject_with_another_action_keeps_the_message() {
    let mail = message("a@remote.test", &[ACCOUNT], "Subject: x\r\n\r\nb");
    let (responses, server) = Server::new()
        .script(
            ACCOUNT,
            "require [\"reject\", \"fileinto\"]; fileinto \"A\"; reject \"no\";",
        )
        .session(&mail)
        .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
}

/// An automatic reply goes to the envelope sender like a report, so one whose
/// domain disowns the message gets none. The message arrives all the same.
#[tokio::test]
async fn vacation_does_not_answer_a_disowned_sender() {
    use rmail_common::mail_auth::AuthenticationResults;
    let body = format!("To: {ACCOUNT}\r\nSubject: x\r\n\r\nb");
    for (spf, dmarc, replies) in [
        ("fail", None, 0),
        ("pass", Some("quarantine"), 0),
        ("none", None, 1),
    ] {
        for sieve in [true, false] {
            let mut server = Server::new();
            if sieve {
                server = server.script(ACCOUNT, "require \"vacation\"; vacation \"away\";");
            } else {
                let response = rmail_common::db::VacationResponse {
                    enabled: true,
                    text_body: Some("away".to_string()),
                    ..Default::default()
                };
                rmail_common::db::set_vacation_response(&server.db, ACCOUNT, &response).unwrap();
            }
            let results = AuthenticationResults {
                spf: Some(spf.to_string()),
                dmarc: dmarc.map(str::to_string),
                ..Default::default()
            };
            let from = "victim@remote.test";
            crate::session::test_results::set(&server.mail_root, from, results);
            let (responses, server) = server.session(&message(from, &[ACCOUNT], &body)).await;
            assert_eq!(accepted(&responses), 1, "{responses:?}");
            // A quarantine policy files the message in Junk, unanswered.
            let kept = server.stored(ACCOUNT, "INBOX") + server.stored(ACCOUNT, "Junk");
            assert_eq!(kept, 1);
            assert_eq!(queued_for(&server.td, from).len(), replies, "{spf} {sieve}");
        }
    }
}

/// A script over a limit does nothing at all, and the message is kept.
#[tokio::test]
async fn sieve_scripts_over_a_limit_keep_the_message() {
    let redirects: String = (0..5)
        .map(|n| format!("redirect \"r{n}@remote.test\";"))
        .collect();
    let replies = "vacation :handle \"a\" \"x\"; vacation :handle \"b\" \"x\";";
    let work = "header :matches \"subject\" \"*a*a*a*b\",".repeat(20_000);
    for script in [
        redirects,
        format!("require \"vacation\"; {replies}"),
        format!("if anyof({work} true) {{ discard; }}"),
    ] {
        let mail = message(
            "a@remote.test",
            &[ACCOUNT],
            &format!(
                "To: {ACCOUNT}\r\nSubject: {}\r\n\r\nb",
                format!("{}\r\n ", "a".repeat(900)).repeat(20)
            ),
        );
        let (responses, server) = Server::new().script(ACCOUNT, &script).session(&mail).await;
        assert_eq!(accepted(&responses), 1, "{responses:?}");
        assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);
        assert!(queued_eml(&server.td).is_empty());
    }
}

#[tokio::test]
async fn sieve_duplicate_drops_the_second_copy() {
    let script = "require \"duplicate\"; if duplicate { discard; }";
    let mail = |id: &str| {
        message(
            "a@remote.test",
            &[ACCOUNT],
            &format!("Message-ID: {id}\r\nSubject: x\r\n\r\nb"),
        )
    };
    let commands = [mail("<1@x>"), mail("<1@x>"), mail("<2@x>")].concat();
    let (responses, server) = Server::new()
        .script(ACCOUNT, script)
        .session(&commands)
        .await;
    assert_eq!(accepted(&responses), 3, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 2);
}

/// A message that could not be stored comes again and is not a duplicate of
/// itself; one the script refused is refused each time.
#[tokio::test]
async fn sieve_duplicate_counts_only_delivered_messages() {
    let mail = message(
        "a@remote.test",
        &[ACCOUNT],
        "Message-ID: <1@x>\r\nSubject: x\r\n\r\nb",
    );
    let server = Server::new().script(ACCOUNT, "require \"duplicate\"; if duplicate { discard; }");
    rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, Some(50)).unwrap();
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 0, "{responses:?}");
    rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, None).unwrap();
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "INBOX"), 1);

    let (responses, _) = Server::new()
        .script(
            ACCOUNT,
            "require [\"duplicate\", \"reject\"]; if duplicate { discard; } else { reject \"no\"; }",
        )
        .session(&mail.repeat(2))
        .await;
    assert_eq!(accepted(&responses), 0, "{responses:?}");
}

/// A full mailbox is told to the client whatever else the script does, and
/// what it does happens once, when the message is stored.
#[tokio::test]
async fn sieve_reports_an_own_copy_that_failed() {
    let mail = message(
        "a@remote.test",
        &[ACCOUNT],
        &format!("To: {ACCOUNT}\r\nSubject: x\r\n\r\nb"),
    );
    for (script, sent) in [
        ("require \"fileinto\"; fileinto \"X\"; discard;", vec![]),
        (
            "require \"copy\"; redirect :copy \"x@forward.test\";",
            vec!["x@forward.test"],
        ),
        ("redirect \"x@forward.test\"; keep;", vec!["x@forward.test"]),
        (
            "require \"vacation\"; vacation \"away\";",
            vec!["a@remote.test"],
        ),
    ] {
        let server = Server::new().script(ACCOUNT, script);
        rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, Some(50)).unwrap();
        let (responses, server) = server.session(&mail.repeat(2)).await;
        assert_eq!(accepted(&responses), 0, "{script}: {responses:?}");
        assert!(
            responses.iter().any(|reply| reply.starts_with("452")),
            "{script}: {responses:?}"
        );
        assert!(queued_eml(&server.td).is_empty(), "{script}");

        rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, None).unwrap();
        let (responses, server) = server.session(&mail).await;
        assert_eq!(accepted(&responses), 1, "{script}: {responses:?}");
        let stored = server.stored(ACCOUNT, "INBOX") + server.stored(ACCOUNT, "X");
        assert_eq!(stored, 1, "{script}");
        assert_eq!(queued_eml(&server.td).len(), sent.len(), "{script}");
        for address in sent {
            assert_eq!(queued_for(&server.td, address).len(), 1, "{script}");
        }
    }
}

/// When another recipient took the message nobody sends it again, so the
/// redirect goes out and the sender hears about the copy that failed.
#[tokio::test]
async fn sieve_redirects_what_others_accepted() {
    let other = "other@example.test";
    for rcpts in [[ACCOUNT, other], [other, ACCOUNT]] {
        for service in [SmtpService::Mta, SmtpService::Lmtp] {
            let mut server = Server::new().mailbox(other).script(
                ACCOUNT,
                "require \"copy\"; redirect :copy \"x@forward.test\";",
            );
            server.service = service;
            rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, Some(50)).unwrap();
            let mail = message("a@remote.test", &rcpts, "Subject: x\r\n\r\nb");
            let (responses, server) = server.session(&mail).await;
            assert_eq!(server.stored(other, "INBOX"), 1);
            assert_eq!(server.stored(ACCOUNT, "INBOX"), 0);
            // LMTP has a reply for each, and the message comes again.
            let due = usize::from(service != SmtpService::Lmtp);
            assert_eq!(queued_for(&server.td, "x@forward.test").len(), due);
            assert_eq!(queued_for(&server.td, "a@remote.test").len(), due);
            assert_eq!(
                responses.iter().any(|reply| reply.starts_with("452")),
                due == 0,
                "{responses:?}"
            );
        }
    }
}

#[tokio::test]
async fn sieve_files_by_special_use() {
    let server = Server::new().script(
        ACCOUNT,
        "require [\"fileinto\", \"special-use\"]; if header :is \"subject\" \"junk\" { fileinto :specialuse \"\\\\Junk\" \"Spam\"; } else { fileinto :specialuse \"\\\\Archive\" \"Old\"; }",
    );
    // The account's own junk folder has another name than the script says.
    let folders = |server: &Server| {
        rmail_common::imap_state::list_folders(&server.mail_root, "example.test", "user").unwrap()
    };
    let named = |server: &Server, attribute: &str| {
        folders(server)
            .into_iter()
            .find(|folder| folder.special_use.as_deref() == Some(attribute))
            .map(|folder| folder.name)
    };
    assert_eq!(named(&server, "\\Junk").as_deref(), Some("Junk"));
    let archived = named(&server, "\\Archive");
    let mail = message("a@remote.test", &[ACCOUNT], "Subject: junk\r\n\r\nb")
        + &message("a@remote.test", &[ACCOUNT], "Subject: x\r\n\r\nb");
    let (responses, server) = server.session(&mail).await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(server.stored(ACCOUNT, "Junk"), 1);
    assert!(!folders(&server).iter().any(|folder| folder.name == "Spam"));
    let archive = archived.unwrap_or_else(|| "Old".to_string());
    assert_eq!(named(&server, "\\Archive"), Some(archive.clone()));
    assert_eq!(server.stored(ACCOUNT, &archive), 1);
}

/// Two folders that cannot be used, or one and a `keep`, are one copy in the
/// inbox.
#[tokio::test]
async fn sieve_falls_back_to_one_inbox_copy() {
    for actions in [
        "fileinto \"../../etc\"; fileinto \"a/../../b\";",
        "keep; fileinto \"../../etc\";",
        "fileinto \"../../etc\"; fileinto \"inbox\";",
    ] {
        let script = format!("require \"fileinto\"; {actions}");
        let mail = message("a@remote.test", &[ACCOUNT], "Subject: x\r\n\r\nb");
        let (responses, server) = Server::new().script(ACCOUNT, &script).session(&mail).await;
        assert_eq!(accepted(&responses), 1, "{actions}: {responses:?}");
        assert_eq!(server.stored(ACCOUNT, "INBOX"), 1, "{actions}");
    }
}

/// A script does not run on a header it cannot read in full, so padding must
/// not take a message past it.
#[tokio::test]
async fn sieve_is_not_avoided_with_a_padded_header() {
    let script = "if header :is \"subject\" \"spam\" { discard; }";
    let deliver = async |service, padding: String| {
        let mail = message(
            "a@remote.test",
            &[ACCOUNT],
            &format!("{padding}Subject: spam\r\n\r\nb"),
        );
        let mut server = Server::new().script(ACCOUNT, script);
        server.service = service;
        let (responses, server) = server.session(&mail).await;
        let refused = responses.iter().any(|reply| reply.starts_with("552 5.3.4"));
        assert_eq!(server.stored(ACCOUNT, "INBOX"), 0);
        (refused, server.stored(ACCOUNT, "Junk"))
    };
    let long = format!("X: {}\r\n", "a".repeat(900));
    for padding in ["X: y\r\n".repeat(5_000), long.repeat(600)] {
        assert_eq!(deliver(SmtpService::Mta, padding.clone()).await, (true, 0));
        // The relay has accepted it already, and would send a bounce.
        assert_eq!(deliver(SmtpService::Lmtp, padding).await, (false, 1));
    }
    for padding in ["X: y\r\n".repeat(4_999), long.repeat(500)] {
        for service in [SmtpService::Mta, SmtpService::Lmtp] {
            assert_eq!(deliver(service, padding.clone()).await, (false, 0));
        }
    }
}

/// The size limits and the scripts have to agree on where the header ends:
/// what one of them takes for the body must not be a header too long for the
/// other.
#[tokio::test]
async fn sieve_reads_the_header_the_limits_were_checked_on() {
    let script = "if header :is \"subject\" \"spam\" { discard; }";
    let body = "x:\r\n".repeat(12_000);
    for end in ["\n\r\n", "\r\n\n", "\n\n", "\r\n\r\n"] {
        let data = format!("Subject: spam{end}{body}");
        let mail = format!(
            "MAIL FROM:<a@remote.test> BODY=BINARYMIME\r\nRCPT TO:<{ACCOUNT}>\r\nBDAT {} LAST\r\n{data}",
            data.len()
        );
        for service in [SmtpService::Mta, SmtpService::Lmtp] {
            let mut server = Server::new().script(ACCOUNT, script);
            server.service = service;
            let (responses, server) = server.session(&mail).await;
            assert!(
                responses.iter().rev().nth(1).unwrap().starts_with("250 "),
                "{responses:?}"
            );
            for folder in ["INBOX", "Junk"] {
                assert_eq!(server.stored(ACCOUNT, folder), 0, "{end:?} {folder}");
            }
        }
    }
}

/// A line that is no header field is common enough, and no reason to refuse a
/// message or to file it in Junk; the DMARC check copes with it.
#[tokio::test]
async fn a_malformed_line_before_the_author_is_no_reason_to_refuse() {
    let from = "From: A <a@remote.test>\r\n";
    for text in [
        format!("From a@remote.test\r\n{from}\r\nb"),
        format!(">From a@remote.test\r\n{from}\r\nb"),
        format!("Subject: a long\r\nsubject\r\n{from}\r\nb"),
        format!("To: a@example.test,\r\nb@example.test\r\n{from}\r\nb"),
        format!("Received: from a by b;\r\nMon, 1 Jun 2026 at ten\r\n{from}\r\nb"),
        format!("DKIM-Signature: v=1;\r\nb=Zm9v\r\n{from}\r\nb"),
        format!("   \r\n{from}\r\nb"),
        "Hello,\r\nFrom: the team\r\nwith regards".to_string(),
    ] {
        for service in [SmtpService::Mta, SmtpService::Lmtp] {
            let mut server = Server::new();
            server.service = service;
            let mail = message("a@remote.test", &[ACCOUNT], &text);
            let (responses, server) = server.session(&mail).await;
            assert_eq!(server.stored(ACCOUNT, "INBOX"), 1, "{text:?} {responses:?}");
        }
    }
}

/// All the copies or one in the inbox: a client that is told of a failure
/// sends the message again, so none may be there then.
#[tokio::test]
async fn sieve_keeps_one_copy_when_not_all_fit() {
    let script = "require \"fileinto\"; fileinto \"A\"; fileinto \"B\";";
    let text = format!("Subject: x\r\n\r\n{}", "0123456789\r\n".repeat(1_000));
    for (quota, stored) in [(40_000, [0, 1, 1]), (16_000, [1, 0, 0]), (8_000, [0, 0, 0])] {
        let server = Server::new().script(ACCOUNT, script);
        rmail_common::db::set_mailbox_quota(&server.db, ACCOUNT, Some(quota)).unwrap();
        let mail = message("a@remote.test", &[ACCOUNT], &text);
        let (responses, server) = server.session(&mail).await;
        let taken = stored.iter().any(|count| *count > 0);
        assert_eq!(accepted(&responses), usize::from(taken), "{responses:?}");
        assert_eq!(
            ["INBOX", "A", "B"].map(|folder| server.stored(ACCOUNT, folder)),
            stored
        );
    }
}
