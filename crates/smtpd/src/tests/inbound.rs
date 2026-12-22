//! What happens to mail on its way in: sender policy, loops, trace headers,
//! recipients that fail, size limits and tolerated malformed content.

use rmail_common::mail_auth::AuthenticationResults;

use super::*;
use crate::session::test_results;

/// A session against the standard test mailboxes.
struct Fixture {
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    security: SecurityConfig,
    service: SmtpService,
    enforce_dmarc: bool,
    /// TLS-protected, so AUTH is offered.
    encrypted: bool,
}

const AUTH_USER: &str = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";

impl Fixture {
    fn new() -> Self {
        let (td, mail_root, db_path) = setup_mailbox();
        Self {
            td,
            mail_root,
            db_path,
            security: SecurityConfig::default(),
            service: SmtpService::Mta,
            enforce_dmarc: false,
            encrypted: false,
        }
    }

    fn submission() -> Self {
        Self {
            service: SmtpService::Submission,
            encrypted: true,
            ..Self::new()
        }
    }

    /// How mail from `from` authenticates.
    fn results(&self, from: &str, results: AuthenticationResults) {
        test_results::set(&self.mail_root, from, results);
    }

    fn alias(self, address: &str, targets: &[&str]) -> Self {
        rmail_common::db::add_alias(&self.db_path, address, targets).unwrap();
        self
    }

    fn script(self, script: &str) -> Self {
        let user = "user@example.test";
        rmail_common::db::put_sieve_script(&self.db_path, user, "main", script).unwrap();
        rmail_common::db::set_active_sieve_script(&self.db_path, user, Some("main")).unwrap();
        self
    }

    fn quota(self, address: &str, bytes: u64) -> Self {
        rmail_common::db::set_mailbox_quota(&self.db_path, address, Some(bytes)).unwrap();
        self
    }

    /// Send the commands after the greeting (EHLO or LHLO is added, and QUIT)
    /// and return every reply.
    async fn run(&self, commands: impl AsRef<[u8]>) -> Vec<String> {
        let hello: &[u8] = if self.service == SmtpService::Lmtp {
            b"LHLO client.test\r\n"
        } else {
            b"EHLO client.test\r\n"
        };
        let input = [hello, commands.as_ref(), b"QUIT\r\n"].concat();
        let (client, server) = duplex(64 * 1024);
        let server = tokio::spawn(process_stream(
            Box::new(server),
            self.mail_root.to_string_lossy().to_string(),
            None,
            Some(self.db_path.to_string_lossy().to_string()),
            None,
            self.encrypted,
            self.enforce_dmarc,
            true,
            Arc::new(self.security.clone()),
            self.service,
            None,
        ));
        let (read, mut write) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            // The server may close first, which some tests are about.
            let _ = write.write_all(&input).await;
            write
        });
        let mut reader = BufReader::new(read);
        let mut replies = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read reply");
            let bye = line.starts_with("221 2.0.0 Bye");
            if line.is_empty() {
                break;
            }
            replies.push(line);
            if bye {
                break;
            }
        }
        server.await.expect("join").expect("session");
        drop(writer.await);
        replies
    }

    /// One message, returning the reply to it: the last, or the one before
    /// QUIT's when the server did not hang up.
    async fn send(&self, from: &str, to: &[&str], message: impl AsRef<[u8]>) -> String {
        let mut commands = Vec::new();
        if self.service == SmtpService::Submission {
            commands.extend_from_slice(AUTH_USER.as_bytes());
        }
        commands.extend(mail(from, to, message));
        let replies = self.run(commands).await;
        let reply = replies
            .iter()
            .rfind(|reply| !reply.starts_with("221 "))
            .expect("a reply");
        reply.trim_end().to_string()
    }

    fn folder(&self, account: &str, folder: &str) -> Vec<String> {
        self.folder_bytes(account, folder)
            .into_iter()
            .map(|message| String::from_utf8(message).expect("text"))
            .collect()
    }

    fn folder_bytes(&self, account: &str, folder: &str) -> Vec<Vec<u8>> {
        let (local, domain) = account.split_once('@').unwrap();
        rmail_common::imap_state::load_folder(&self.mail_root, domain, local, folder)
            .map(|(_, messages)| messages)
            .unwrap_or_default()
            .into_iter()
            .map(|message| std::fs::read(message.path).expect("read message"))
            .collect()
    }

    fn inbox(&self) -> Vec<String> {
        self.folder("user@example.test", "INBOX")
    }

    fn junk(&self) -> Vec<String> {
        self.folder("user@example.test", "Junk")
    }

    fn queued_for(&self, recipient: &str) -> Vec<String> {
        queued_for(&self.td, recipient)
    }
}

/// MAIL, RCPT and DATA for `message`, which must end with CRLF.
fn mail(from: &str, to: &[&str], message: impl AsRef<[u8]>) -> Vec<u8> {
    let mut commands = format!("MAIL FROM:<{from}>\r\n").into_bytes();
    for to in to {
        commands.extend_from_slice(format!("RCPT TO:<{to}>\r\n").as_bytes());
    }
    commands.extend_from_slice(b"DATA\r\n");
    commands.extend_from_slice(message.as_ref());
    commands.extend_from_slice(b".\r\n");
    commands
}

const ACCEPTED: &str = "250 2.0.0 Message accepted";
const MESSAGE: &str = "From: a@sender.test\r\nSubject: hi\r\n\r\nbody\r\n";

fn dmarc(result: &str, undecided: bool) -> AuthenticationResults {
    AuthenticationResults {
        dkim: Some("none".into()),
        spf: Some(if undecided { "temperror" } else { "fail" }.into()),
        dmarc: Some(result.into()),
        dmarc_policy: Some("reject".into()),
        dmarc_undecided: undecided,
        header_from: Some("a@sender.test".into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn an_undecided_dmarc_result_is_deferred_not_refused() {
    let from = "undecided@sender.test";
    let mut fixture = Fixture::new();
    fixture.results(from, dmarc("temperror", true));
    fixture.enforce_dmarc = true;
    let reply = fixture.send(from, &["user@example.test"], MESSAGE).await;
    assert!(reply.starts_with("451 4.7.1 "), "{reply}");
    assert!(fixture.inbox().is_empty() && fixture.junk().is_empty());

    // Not enforcing, nothing is refused: the message did not pass a policy
    // that asks for action, so it goes to Junk.
    fixture.enforce_dmarc = false;
    let reply = fixture.send(from, &["user@example.test"], MESSAGE).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (0, 1));
}

#[tokio::test]
async fn a_reject_policy_is_enforced_or_means_junk() {
    let from = "rejected@sender.test";
    let mut fixture = Fixture::new();
    fixture.results(from, dmarc("reject", false));
    let reply = fixture.send(from, &["user@example.test"], MESSAGE).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (0, 1));

    fixture.enforce_dmarc = true;
    let reply = fixture.send(from, &["user@example.test"], MESSAGE).await;
    assert!(reply.starts_with("554 5.7.1 "), "{reply}");
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (0, 1));
}

/// Implicit-TLS submission is set up from the port 25 settings, enforcement
/// included, and a home connection never passes the domain's own SPF.
#[tokio::test]
async fn signed_in_users_are_not_held_to_their_own_dmarc_policy() {
    let mut fixture = Fixture::submission();
    fixture.results("user@example.test", dmarc("reject", false));
    fixture.enforce_dmarc = true;
    let reply = fixture
        .send(
            "user@example.test",
            &["user@example.test"],
            "From: user@example.test\r\nSubject: note\r\n\r\nto self\r\n",
        )
        .await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (1, 0));
}

// Recipients an accepted message does not reach.

/// Reporting to a null or repudiated sender would be backscatter, so the
/// client keeps the message instead and nobody gets half of it.
// Loops.

/// What the next hop sends back: the queued copy without our queue headers.
/// A list that also keeps a copy here loses nothing when the remote member
/// sends the mail back, so nobody is told of a failure.
// Trace headers.

// Submission.

/// Queueing signs what it is given, so these are part of what is signed.
// Size and form.

#[tokio::test]
async fn the_largest_message_is_a_setting() {
    let mut fixture = Fixture::new();
    fixture.security.max_message_bytes = 2000;
    let to = ["user@example.test"];
    let fits = format!("Subject: x\r\n\r\n{}\r\n", "x".repeat(1984));
    assert_eq!(fits.len(), 2000);
    assert_eq!(fixture.send("a@sender.test", &to, &fits).await, ACCEPTED);
    let reply = fixture
        .send("a@sender.test", &to, format!("X: y\r\n{fits}"))
        .await;
    assert!(reply.starts_with("552 5.3.4 "), "{reply}");
    let commands = [
        &b"MAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nBDAT 2001 LAST\r\n"[..],
        &[b'x'; 2001],
    ]
    .concat();
    let replies = fixture.run(commands).await;
    assert!(
        replies.iter().any(|r| r.starts_with("552 5.3.4 ")),
        "{replies:?}"
    );
    assert_eq!(fixture.inbox().len(), 1);
}

/// Other servers accept these, so refusing them loses mail.
#[tokio::test]
async fn sloppy_mail_from_other_servers_is_delivered_as_it_came() {
    let long = "x".repeat(20_000);
    let mail: [&[u8]; 3] = [
        &format!("Subject: long\r\n\r\n{long}\r\n").into_bytes(),
        b"Subject: caf\xe9\r\n\r\nbody\r\n",
        b"Subject: hi\r\n\r\nna\xefve\r\n",
    ];
    for service in [SmtpService::Mta, SmtpService::Lmtp] {
        let mut fixture = Fixture::new();
        fixture.service = service;
        for message in mail {
            let reply = fixture
                .send("a@sender.test", &["user@example.test"], message)
                .await;
            assert!(reply.starts_with("250 "), "{reply}");
            let bdat = [
                format!(
                    "MAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nBDAT {} LAST\r\n",
                    message.len()
                )
                .as_bytes(),
                message,
            ]
            .concat();
            let replies = fixture.run(bdat).await;
            assert!(
                replies[replies.len() - 2].starts_with("250 "),
                "{replies:?}"
            );
            let stored = fixture.folder_bytes("user@example.test", "INBOX");
            assert_eq!(
                stored
                    .iter()
                    .filter(|stored| stored.ends_with(message))
                    .count(),
                2
            );
        }
    }
}

/// Tolerating long lines and 8-bit text must not reach line endings.
#[tokio::test]
async fn sloppy_mail_does_not_loosen_the_smuggling_checks() {
    let long = "\u{e9}".repeat(2000);
    for end in [
        "\r\n.\n",
        "\n.\n",
        "\n.\r\n",
        "\r\n.\r",
        "\r.\r\n",
        "\r\n\r.\r\n",
        "\r\n.\r\r\n",
    ] {
        let fixture = Fixture::new();
        let replies = fixture
            .run(format!("MAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: {long}\r\n\r\n{long}{end}MAIL FROM:<ceo@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: smuggled\r\n\r\nx\r\n.\r\n"))
            .await;
        let count = |code: &str| replies.iter().filter(|r| r.starts_with(code)).count();
        assert_eq!(
            (count("354 "), count("250 2.1.0")),
            (1, 1),
            "{end:?}: {replies:?}"
        );
        assert!(count("554 ") >= 1, "{end:?}: {replies:?}");
        assert!(
            fixture
                .folder_bytes("user@example.test", "INBOX")
                .is_empty(),
            "{end:?}"
        );
    }
    // Bare CR and LF in the content, and in BDAT text, are refused as well.
    for body in ["a\nb\r\nend\r\n", "a\rb\r\nend\r\n"] {
        let fixture = Fixture::new();
        let message = format!("Subject: {long}\r\n\r\n{body}");
        let reply = fixture
            .send("a@sender.test", &["user@example.test"], &message)
            .await;
        assert!(reply.starts_with("554 5.6.0 "), "{reply}");
        let replies = fixture
            .run(format!("MAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nBDAT {} LAST\r\n{message}", message.len()))
            .await;
        assert!(
            replies.iter().any(|r| r.starts_with("554 5.6.0 ")),
            "{replies:?}"
        );
    }
}

#[tokio::test]
async fn sloppy_mail_is_put_right_when_forwarded() {
    let fixture = Fixture::new()
        .alias("a@example.test", &["b@them.test"])
        .script("redirect \"c@them.test\";");
    let message = format!(
        "From: \"Ren\u{e9}\" <a@sender.test>\r\nSubject: caf\u{e9}\r\n\r\n{}\r\n",
        "x".repeat(3000)
    );
    let reply = fixture
        .send(
            "a@sender.test",
            &["a@example.test", "user@example.test"],
            &message,
        )
        .await;
    assert_eq!(reply, ACCEPTED);
    for to in ["b@them.test", "c@them.test"] {
        let copy = fixture.queued_for(to).remove(0);
        assert!(copy.is_ascii(), "{copy}");
        assert!(copy.lines().all(|line| line.len() <= 998), "{copy}");
        assert!(copy.matches('x').count() >= 3000);
        let decoded = rmail_common::mime::decode_rfc2047_words(&copy);
        assert!(decoded.contains("Subject: caf\u{e9}\r\n"), "{decoded}");
        assert!(
            decoded.contains("From: Ren\u{e9} <a@sender.test>\r\n"),
            "{decoded}"
        );
    }
}

#[tokio::test]
async fn a_message_has_one_from_field() {
    let two = "From: user@example.test\r\nfrom : user@example.test\r\nSubject: hi\r\n\r\nFrom: in the body\r\n";
    let one = "From: user@example.test\r\nSubject: hi\r\n\r\nFrom: in the body\r\n";
    let to = ["user@example.test"];
    for fixture in [Fixture::new(), Fixture::submission()] {
        let reply = fixture.send("user@example.test", &to, two).await;
        assert!(reply.starts_with("554 5.6.0 "), "{reply}");
        let reply = fixture.send("user@example.test", &to, one).await;
        assert_eq!(reply, ACCEPTED);
        assert_eq!((fixture.inbox().len(), fixture.junk().len()), (1, 0));
    }
    let mut fixture = Fixture::new();
    fixture.service = SmtpService::Lmtp;
    let reply = fixture.send("a@sender.test", &to, two).await;
    assert!(reply.starts_with("250 "), "{reply}");
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (0, 1));
}

/// Every author has to be the sender's own, not only the first.
#[tokio::test]
async fn submission_checks_every_author() {
    let mut fixture = Fixture::submission();
    fixture.security.submission_require_from_alignment = true;
    let message = "From: user@example.test, boss@them.test\r\nSubject: hi\r\n\r\nbody\r\n";
    let reply = fixture
        .send("user@example.test", &["user@example.test"], message)
        .await;
    assert!(reply.starts_with("553 5.7.1 "), "{reply}");
}
