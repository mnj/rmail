//! What happens to mail on its way in: sender policy, loops, trace headers,
//! recipients that fail, size limits and tolerated malformed content.

use rmail_common::mail_auth::AuthenticationResults;

use super::*;
use crate::session::test_results;

mod history;
mod signing;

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
    /// The name the client gives.
    helo: &'static str,
}

const AUTH_USER: &str = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";

/// An account for tests that send more than one message: the limits on
/// submission are the process's.
const REPORTS: &str = "reports@example.test";
const AUTH_REPORTS: &str = "AUTH PLAIN AHJlcG9ydHNAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";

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
            helo: "client.test",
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

    fn reports_user() -> Self {
        let fixture = Self::submission();
        rmail_common::db::add_mailbox(
            &fixture.db_path,
            REPORTS,
            Some("plain:password"),
            None,
            None,
        )
        .unwrap();
        fixture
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
        let hello = match self.service {
            SmtpService::Lmtp => "LHLO",
            _ => "EHLO",
        };
        let hello = format!("{hello} {}\r\n", self.helo);
        let input = [hello.as_bytes(), commands.as_ref(), b"QUIT\r\n"].concat();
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

/// Over the listeners as the server starts them, with one setting for all.
#[tokio::test]
async fn only_port_25_enforces_dmarc() {
    use crate::listener::{ListenerContext, run_listener};
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::ServerName;

    let from = "user@example.test";
    let fixture = Fixture::new();
    fixture.results(from, dmarc("reject", false));
    let (cert, key) = rmail_common::test_support::localhost_cert();
    let tls = crate::tls::load_tls_context(cert, key).unwrap();
    let (_sender, tls) = tokio::sync::watch::channel(Some(tls));
    let template = ListenerContext {
        mail_root: fixture.mail_root.to_string_lossy().to_string(),
        tls,
        db_path: Some(fixture.db_path.to_string_lossy().to_string()),
        enforce_dmarc: true,
        security: Arc::new(fixture.security.clone()),
        session_limit: Arc::new(tokio::sync::Semaphore::new(10)),
        service: SmtpService::Mta,
        implicit_tls: false,
        shutdown: rmail_common::runtime::GracefulShutdown::new(),
    };
    let message = "From: user@example.test\r\nSubject: note\r\n\r\nto self\r\n";
    for (service, implicit_tls, expected) in [
        (SmtpService::Submission, true, ACCEPTED),
        (
            SmtpService::Mta,
            false,
            "554 5.7.1 Message rejected by DMARC policy",
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let context = template.serving(service, implicit_tls);
        let server = tokio::spawn(run_listener(address.to_string(), listener, context));
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut stream: Box<dyn crate::AsyncStream + Send> = if implicit_tls {
            let connector = TlsConnector::from(Arc::new(pinned_tls_client_config().0));
            let name = ServerName::try_from("localhost").unwrap();
            Box::new(connector.connect(name, tcp).await.unwrap())
        } else {
            Box::new(tcp)
        };
        let mut commands = b"EHLO client.test\r\n".to_vec();
        if service == SmtpService::Submission {
            commands.extend_from_slice(AUTH_USER.as_bytes());
        }
        commands.extend(mail(from, &["user@example.test"], message));
        commands.extend_from_slice(b"QUIT\r\n");
        stream.write_all(&commands).await.unwrap();
        stream.flush().await.unwrap();
        let replies = read_until(&mut BufReader::new(stream), "221 2.0.0 Bye").await;
        assert!(replies.contains(expected), "{service:?}: {replies}");
        server.abort();
    }
    assert_eq!((fixture.inbox().len(), fixture.junk().len()), (1, 0));
}

// Recipients an accepted message does not reach.

const TWO: &[&str] = &["postmaster@example.test", "user@example.test"];

#[tokio::test]
async fn a_full_mailbox_is_refused_at_rcpt() {
    // The size is declared, so it is known before the upload.
    let fixture = Fixture::new().quota("user@example.test", 500);
    let replies = fixture
        .run(b"MAIL FROM:<a@sender.test> SIZE=501\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<postmaster@example.test>\r\nRSET\r\nMAIL FROM:<a@sender.test> SIZE=100\r\nRCPT TO:<user@example.test>\r\n")
        .await;
    let rcpt: Vec<&str> = replies
        .iter()
        .filter(|reply| reply.starts_with("452") || reply.starts_with("250 2.1.5"))
        .map(|reply| reply.trim_end())
        .collect();
    assert_eq!(
        rcpt,
        [
            "452 4.2.2 Mailbox storage limit exceeded",
            "250 2.1.5 Recipient OK",
            "250 2.1.5 Recipient OK"
        ]
    );

    // Full already: no size is needed. An alias with room left is accepted.
    let fixture = Fixture::new().quota("user@example.test", 0);
    let replies = fixture
        .run(b"MAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<team@example.test>\r\n")
        .await;
    assert!(
        replies.iter().any(|r| r.starts_with("452 4.2.2 ")),
        "{replies:?}"
    );
    assert!(
        replies.iter().any(|r| r.starts_with("250 2.1.5 ")),
        "{replies:?}"
    );

    // The account may only forward its mail, which needs no room here.
    let fixture = fixture.script("redirect \"b@them.test\";");
    let reply = fixture
        .send("a@sender.test", &["user@example.test"], MESSAGE)
        .await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!(fixture.queued_for("b@them.test").len(), 1);
}

#[tokio::test]
async fn the_sender_hears_about_a_recipient_the_message_did_not_reach() {
    // Small enough to pass RCPT, too large to store.
    let fixture = Fixture::new().quota("user@example.test", 50);
    let reply = fixture.send("a@sender.test", TWO, MESSAGE).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!(fixture.folder("postmaster@example.test", "INBOX").len(), 1);
    assert!(fixture.inbox().is_empty());

    let reports = fixture.queued_for("a@sender.test");
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert!(!report.contains("X-RMail-Envelope-From: "), "{report}");
    assert!(
        report.contains(
            "Final-Recipient: rfc822; user@example.test\r\nAction: failed\r\nStatus: 5.2.2\r\n"
        ),
        "{report}"
    );
    assert!(!report.contains("postmaster@example.test"), "{report}");
    // The sender did not sign in, so the content is not sent back.
    assert!(report.contains("Subject: hi\r\n"), "{report}");
    assert!(!report.contains("\r\nbody\r\n"), "{report}");
}

#[tokio::test]
async fn a_failure_report_names_the_alias_and_honours_notify() {
    let fixture = Fixture::new()
        .quota("user@example.test", 50)
        .alias("desk@example.test", &["user@example.test"]);
    let commands = [
        b"MAIL FROM:<a@sender.test> ENVID=job7\r\nRCPT TO:<postmaster@example.test>\r\nRCPT TO:<desk@example.test> ORCPT=rfc822;d@old.test\r\nRCPT TO:<user@example.test> NOTIFY=NEVER\r\nDATA\r\n",
        MESSAGE.as_bytes(),
        b".\r\n",
    ]
    .concat();
    let replies = fixture.run(commands).await;
    assert!(
        replies.iter().any(|r| r.starts_with(ACCEPTED)),
        "{replies:?}"
    );
    let reports = fixture.queued_for("a@sender.test");
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert!(
        report.contains("Final-Recipient: rfc822; desk@example.test\r\n"),
        "{report}"
    );
    assert!(
        report.contains("Original-Recipient: rfc822; d@old.test\r\n"),
        "{report}"
    );
    assert!(
        report.contains("Original-Envelope-Id: job7\r\n"),
        "{report}"
    );
    assert!(!report.contains("user@example.test"), "{report}");
}

/// Reporting to a null or repudiated sender would be backscatter, so the
/// client keeps the message instead and nobody gets half of it.
#[tokio::test]
async fn senders_that_cannot_be_told_keep_the_message() {
    let forged = "victim@sender.test";
    for from in ["", forged] {
        let fixture = Fixture::new().quota("user@example.test", 50);
        fixture.results(
            forged,
            AuthenticationResults {
                spf: Some("fail".into()),
                ..Default::default()
            },
        );
        let reply = fixture.send(from, TWO, MESSAGE).await;
        assert_eq!(
            reply, "452 4.2.2 Mailbox storage limit exceeded",
            "{from:?}"
        );
        assert!(
            fixture
                .folder("postmaster@example.test", "INBOX")
                .is_empty()
        );
        assert!(queued_messages(&fixture.td).is_empty());
    }
}

/// An alias that reaches someone does not wait for the member whose mailbox
/// is full, even when that cannot be reported.
#[tokio::test]
async fn a_full_mailbox_behind_an_alias_does_not_stop_the_others() {
    let forged = "forged@sender.test";
    let fixture = Fixture::new()
        .quota("user@example.test", 50)
        .alias("staff@example.test", TWO)
        .alias("away@example.test", &["user@example.test"]);
    fixture.results(
        forged,
        AuthenticationResults {
            spf: Some("fail".into()),
            ..Default::default()
        },
    );
    let received = || fixture.folder("postmaster@example.test", "INBOX").len();
    for (count, from) in ["", forged].into_iter().enumerate() {
        let reply = fixture.send(from, &["staff@example.test"], MESSAGE).await;
        assert_eq!(reply, ACCEPTED, "{from:?}");
        assert_eq!(received(), count + 1);
    }
    // One that reaches nobody still keeps the message with the client.
    let to = ["staff@example.test", "away@example.test"];
    let reply = fixture.send("", &to, MESSAGE).await;
    assert!(reply.starts_with("452 4.2.2 "), "{reply}");
    assert_eq!(received(), 2);
    assert!(queued_messages(&fixture.td).is_empty());
}

#[tokio::test]
async fn a_partly_reached_alias_is_reported_as_such() {
    let fixture = Fixture::new()
        .quota("user@example.test", 50)
        .alias("staff@example.test", TWO);
    let to = ["staff@example.test"];
    assert_eq!(fixture.send("a@sender.test", &to, MESSAGE).await, ACCEPTED);
    let report = fixture.queued_for("a@sender.test").remove(0);
    assert!(
        report.contains("Subject: Mail not delivered to everyone\r\n"),
        "{report}"
    );
    assert!(
        report.contains(
            "<staff@example.test>: Not delivered to everyone this address stands for\r\n"
        ),
        "{report}"
    );
    assert!(report.contains("\r\nStatus: 5.0.0\r\n"), "{report}");
    // Neither who they are nor what is wrong.
    for hidden in ["user@example.test", "postmaster@", "storage limit"] {
        assert!(!report.contains(hidden), "{hidden}: {report}");
    }
}

/// Mail forwarded with its envelope sender unchanged fails SPF, but the
/// signature shows that it is the sender's.
#[tokio::test]
async fn a_dmarc_pass_makes_the_sender_known() {
    let results = AuthenticationResults {
        spf: Some("fail".into()),
        dkim: Some("pass".into()),
        dmarc: Some("pass".into()),
        dmarc_from: Some("sender.test".into()),
        ..Default::default()
    };
    let fixture = Fixture::new().quota("user@example.test", 50);
    for from in ["signed@sender.test", "bystander@other.test"] {
        fixture.results(from, results.clone());
    }
    let reply = fixture.send("signed@sender.test", TWO, MESSAGE).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!(fixture.queued_for("signed@sender.test").len(), 1);
    // It says nothing about an envelope sender elsewhere.
    let reply = fixture.send("bystander@other.test", TWO, MESSAGE).await;
    assert!(reply.starts_with("452 4.2.2 "), "{reply}");
    assert!(fixture.queued_for("bystander@other.test").is_empty());
}

/// Only headers go back to a sender who did not sign in, wherever they end.
#[tokio::test]
async fn a_report_returns_no_content_as_headers() {
    let fixture = Fixture::new().quota("user@example.test", 50);
    let many = "X-Filler: some text to repeat\r\n".repeat(4000);
    let messages = [
        format!("Subject: one\r\nbuy things at http://spam.test/\r\n{MESSAGE}"),
        format!("Subject: two\r\n{many}\r\nbody\r\n"),
    ];
    for (from, message) in ["one@sender.test", "two@sender.test"].iter().zip(messages) {
        assert_eq!(fixture.send(from, TWO, message).await, ACCEPTED);
        let report = fixture.queued_for(from).remove(0);
        assert!(!report.contains("spam.test"), "{report}");
        assert!(!report.contains("\r\nbody\r\n"));
        assert!(report.len() < 40 * 1024, "{}", report.len());
    }
}

#[tokio::test]
async fn signed_in_senders_get_their_message_back() {
    let fixture = Fixture::submission().quota("postmaster@example.test", 50);
    let reply = fixture
        .send(
            "user@example.test",
            TWO,
            "From: user@example.test\r\nSubject: hi\r\n\r\nthe body\r\n",
        )
        .await;
    assert_eq!(reply, ACCEPTED);
    let reports = fixture.queued_for("user@example.test");
    assert_eq!(reports.len(), 1);
    assert!(
        reports[0].contains("Content-Type: message/rfc822\r\n"),
        "{}",
        reports[0]
    );
    assert!(reports[0].contains("\r\nthe body\r\n"), "{}", reports[0]);
}

/// What a report returns follows the same rule as for mail that left the
/// server and failed there.
#[tokio::test]
async fn reports_return_headers_when_asked_and_with_requiretls() {
    for option in ["RET=HDRS", "REQUIRETLS"] {
        let fixture = Fixture::submission().quota("postmaster@example.test", 50);
        let commands = format!(
            "{AUTH_USER}MAIL FROM:<user@example.test> {option}\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\nFrom: user@example.test\r\nSubject: hi\r\n\r\nthe body\r\n.\r\n"
        );
        let replies = fixture.run(commands).await;
        assert!(
            replies.iter().any(|r| r.starts_with(ACCEPTED)),
            "{option}: {replies:?}"
        );
        let report = fixture.queued_for("user@example.test").remove(0);
        assert!(
            report.contains("Content-Type: text/rfc822-headers\r\n"),
            "{report}"
        );
        assert!(!report.contains("the body"), "{report}");
        assert_eq!(
            report.contains("X-RMail-Require-TLS: yes\r\n"),
            option == "REQUIRETLS",
            "{report}"
        );
    }
}

#[tokio::test]
async fn a_message_that_reaches_nobody_is_not_reported_as_well() {
    let fixture = Fixture::new().quota("user@example.test", 50);
    let reply = fixture
        .send("a@sender.test", &["user@example.test"], MESSAGE)
        .await;
    assert_eq!(reply, "452 4.2.2 Mailbox storage limit exceeded");
    assert!(queued_messages(&fixture.td).is_empty());
}

// Loops.

fn with_hops(count: usize) -> String {
    "Received: from a by b; Mon, 1 Jan 2024 00:00:00 +0000\r\n".repeat(count) + MESSAGE
}

#[tokio::test]
async fn too_many_hops_are_a_loop() {
    for service in [SmtpService::Mta, SmtpService::Lmtp] {
        let mut fixture = Fixture::new();
        fixture.service = service;
        let to = ["user@example.test"];
        let reply = fixture.send("a@sender.test", &to, with_hops(101)).await;
        assert!(reply.starts_with("554 5.4.6 "), "{reply}");
        assert!(fixture.inbox().is_empty());
        let reply = fixture.send("a@sender.test", &to, with_hops(100)).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(fixture.inbox().len(), 1);
    }
}

/// What the next hop sends back: the queued copy without our queue headers.
fn returned(queued: &str) -> String {
    queued
        .split_once("\r\n\r\n")
        .expect("queue headers")
        .1
        .to_string()
}

#[tokio::test]
async fn a_forward_that_comes_back_stops() {
    let fixture = Fixture::new().alias("a@example.test", &["b@them.test"]);
    let reply = fixture
        .send("x@sender.test", &["a@example.test"], MESSAGE)
        .await;
    assert_eq!(reply, ACCEPTED);
    let copies = fixture.queued_for("b@them.test");
    assert_eq!(copies.len(), 1);
    let message = returned(&copies[0]);
    assert!(message.starts_with("X-RMail-Forwarded: "), "{message}");
    assert!(!message.contains("a@example.test"), "{message}");

    let reply = fixture
        .send("x@sender.test", &["a@example.test"], &message)
        .await;
    assert!(reply.starts_with("554 5.4.6 "), "{reply}");
    assert_eq!(fixture.queued_for("b@them.test").len(), 1);

    // The same message to another forward, or to a mailbox, is no loop.
    let fixture = fixture
        .alias("c@example.test", &["d@them.test"])
        .alias("a@example.test", &["user@example.test"]);
    for to in ["c@example.test", "a@example.test", "user@example.test"] {
        let reply = fixture.send("x@sender.test", &[to], &message).await;
        assert_eq!(reply, ACCEPTED, "{to}");
    }
    assert_eq!(fixture.queued_for("d@them.test").len(), 1);
    assert_eq!(fixture.inbox().len(), 2);
}

/// A list that also keeps a copy here loses nothing when the remote member
/// sends the mail back, so nobody is told of a failure.
#[tokio::test]
async fn a_returning_forward_with_a_local_copy_is_no_failure() {
    let fixture = Fixture::new().alias("list@example.test", &["user@example.test", "b@them.test"]);
    let to = ["list@example.test"];
    assert_eq!(fixture.send("x@sender.test", &to, MESSAGE).await, ACCEPTED);
    let copy = returned(&fixture.queued_for("b@them.test").remove(0));
    assert_eq!(fixture.send("x@sender.test", &to, copy).await, ACCEPTED);
    assert_eq!(fixture.inbox().len(), 2);
    assert_eq!(queued_messages(&fixture.td).len(), 1);
}

/// Senders cannot mark a message as forwarded already, which would keep it
/// from the remote members of a list.
#[tokio::test]
async fn a_made_up_loop_marker_changes_nothing() {
    let fixture = Fixture::new().alias("list@example.test", &["user@example.test", "b@them.test"]);
    let message = format!(
        "Delivered-To: list@example.test\r\nX-RMail-Forwarded: 0123456789abcdef0123456789abcdef\r\nX-RMail-Forwarded: list@example.test\r\n{MESSAGE}"
    );
    let to = ["list@example.test"];
    assert_eq!(fixture.send("x@sender.test", &to, message).await, ACCEPTED);
    assert_eq!(fixture.inbox().len(), 1);
    assert_eq!(fixture.queued_for("b@them.test").len(), 1);
}

/// The sender cannot do anything about a loop, and may not have sent it.
#[tokio::test]
async fn loops_are_reported_to_signed_in_senders_only() {
    let outside = Fixture::new().alias("a@example.test", &["b@them.test"]);
    let to = ["user@example.test", "a@example.test"];
    outside.send("x@sender.test", &to, MESSAGE).await;
    let looped = returned(&outside.queued_for("b@them.test").remove(0));
    let reply = outside.send("x@sender.test", &to, &looped).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!(outside.inbox().len(), 2);
    assert!(outside.queued_for("x@sender.test").is_empty());

    let inside = Fixture::submission().alias("a@example.test", &["b@them.test"]);
    let own = MESSAGE.replace("a@sender.test", "user@example.test");
    inside.send("user@example.test", &to, &own).await;
    let looped = returned(&inside.queued_for("b@them.test").remove(0));
    let reply = inside.send("user@example.test", &to, &looped).await;
    assert_eq!(reply, ACCEPTED);
    let report = inside.queued_for("user@example.test").remove(0);
    assert!(report.contains("Status: 5.4.6\r\n"), "{report}");
}

#[tokio::test]
async fn a_loop_does_not_hide_that_somebody_else_missed_the_message() {
    let fixture = Fixture::new()
        .quota("user@example.test", 50)
        .alias("a@example.test", &["b@them.test", "user@example.test"]);
    let from = "x@sender.test";
    let to = ["postmaster@example.test", "a@example.test"];
    fixture.send(from, &to, MESSAGE).await;
    let looped = returned(&fixture.queued_for("b@them.test").remove(0));
    let told = fixture.queued_for(from).len();
    assert_eq!(fixture.send(from, &to, &looped).await, ACCEPTED);
    let reports = fixture.queued_for(from);
    assert_eq!(reports.len(), told + 1);
    let not_everyone = "<a@example.test>: Not delivered to everyone this address stands for\r\n";
    for report in reports {
        assert!(report.contains(not_everyone), "{report}");
        assert!(!report.contains("loop"), "{report}");
        assert!(!report.contains("storage limit"), "{report}");
    }

    // With nobody else to reach, it is worth another try.
    let reply = fixture.send(from, &to[1..], &looped).await;
    assert!(reply.starts_with("452 4.2.2 "), "{reply}");
}

/// An alias with a remote member the message comes back from, one whose
/// script refuses it and one who takes it, next to an account without room
/// that also redirects its mail.
fn mixed(service: SmtpService) -> Fixture {
    let fixture = Fixture {
        service,
        encrypted: service == SmtpService::Submission,
        ..Fixture::new()
    };
    let db = &fixture.db_path;
    let other = "other@example.test";
    rmail_common::db::add_mailbox(db, other, Some("plain:password"), None, None).unwrap();
    for (account, script) in [
        (other, "require \"ereject\"; ereject \"Not here.\";"),
        (
            "postmaster@example.test",
            "require \"copy\"; redirect :copy \"x@forward.test\";",
        ),
    ] {
        rmail_common::db::put_sieve_script(db, account, "main", script).unwrap();
        rmail_common::db::set_active_sieve_script(db, account, Some("main")).unwrap();
    }
    fixture
        .quota("postmaster@example.test", 50)
        .alias("nobody@example.test", &["b@them.test", other])
        .alias(
            "a@example.test",
            &["b@them.test", other, "user@example.test"],
        )
}

/// `message` as it comes back after it was forwarded for `address`.
async fn come_back(address: &str, message: &str) -> String {
    let fixture = Fixture::new().alias(address, &["b@them.test"]);
    fixture.send("x@sender.test", &[address], message).await;
    returned(&fixture.queued_for("b@them.test").remove(0))
}

#[tokio::test]
async fn a_loop_a_refusal_and_a_delivery_behind_one_address() {
    let from = "x@sender.test";
    let to = ["a@example.test", "postmaster@example.test"];
    let looped = come_back("a@example.test", MESSAGE).await;
    let fixture = mixed(SmtpService::Mta);
    let mut commands = mail(from, &to, &looped);
    commands.extend_from_slice(b"NOOP\r\n");
    let replies = fixture.run(commands).await;
    let data = replies.iter().position(|r| r.starts_with("354")).unwrap();
    assert_eq!(replies[data + 1], format!("{ACCEPTED}\r\n"));
    assert_eq!(replies.len(), data + 4, "one reply: {replies:?}");
    // The refusal cannot be told to a stranger, so that copy is kept.
    assert_eq!(fixture.inbox().len(), 1);
    assert_eq!(fixture.folder("other@example.test", "INBOX").len(), 1);
    assert!(fixture.queued_for("b@them.test").is_empty());
    // The redirect waited for the account's own copy, and goes out since
    // nobody sends the message again.
    assert_eq!(fixture.queued_for("x@forward.test").len(), 1);
    let reports = fixture.queued_for(from);
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].contains("rfc822; postmaster@example.test\r\n"));
    assert!(!reports[0].contains("a@example.test>:"), "{}", reports[0]);
}

#[tokio::test]
async fn a_signed_in_sender_hears_of_the_refusal_and_not_of_the_loop() {
    let from = "user@example.test";
    // Complete, or submission would add to it and it would be another.
    let own = format!(
        "Date: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.test>\r\n{}",
        MESSAGE.replace("a@sender.test", from)
    );
    for alias in ["a@example.test", "nobody@example.test"] {
        let looped = come_back(alias, &own).await;
        let fixture = mixed(SmtpService::Submission);
        let mut to = vec![alias, "postmaster@example.test"];
        if alias == "nobody@example.test" {
            to.push(from);
        }
        assert_eq!(fixture.send(from, &to, &looped).await, ACCEPTED);
        assert_eq!(fixture.inbox().len(), 1);
        assert!(fixture.folder("other@example.test", "INBOX").is_empty());
        assert!(fixture.queued_for("b@them.test").is_empty());
        let reports = fixture.queued_for(from);
        assert_eq!(reports.len(), 2, "{reports:?}");
        let about = |text: &str| reports.iter().filter(|r| r.contains(text)).count();
        assert_eq!(about(&format!("rfc822; {alias}\r\n")), 1);
        assert_eq!(about("rfc822; postmaster@example.test\r\n"), 1);
        assert_eq!(about("Not here."), 1);
        assert_eq!(about("5.4.6"), 0);
        assert_eq!(about("other@example.test"), 0);
    }
    // Nobody took it: the refusal is the answer.
    let looped = come_back("nobody@example.test", &own).await;
    let fixture = mixed(SmtpService::Submission);
    let reply = fixture.send(from, &["nobody@example.test"], &looped).await;
    assert_eq!(reply, "550 5.7.1 Not here.");
    assert!(queued_messages(&fixture.td).is_empty());
}

#[tokio::test]
async fn lmtp_answers_once_for_each_address() {
    // An alias for more than one mailbox is refused at RCPT.
    let fixture = mixed(SmtpService::Lmtp).alias("one@example.test", &["other@example.test"]);
    let to = [
        "a@example.test",
        "one@example.test",
        "postmaster@example.test",
        "user@example.test",
    ];
    let replies = fixture.run(mail("x@sender.test", &to, MESSAGE)).await;
    let data = replies.iter().position(|r| r.starts_with("354")).unwrap();
    assert_eq!(
        replies[data + 1..replies.len() - 1],
        [
            "550 5.7.1 Not here.\r\n",
            "452 4.2.2 Mailbox storage limit exceeded <postmaster@example.test>\r\n",
            "250 2.1.5 Delivered <user@example.test>\r\n",
        ]
    );
    // Those that failed get it again, so the redirect waits for that.
    assert_eq!(fixture.inbox().len(), 1);
    assert!(queued_messages(&fixture.td).is_empty());
}

#[tokio::test]
async fn a_redirect_that_comes_back_is_kept() {
    let fixture = Fixture::new().script("redirect \"b@them.test\";");
    let to = ["user@example.test"];
    assert_eq!(fixture.send("x@sender.test", &to, MESSAGE).await, ACCEPTED);
    let copies = fixture.queued_for("b@them.test");
    assert_eq!((copies.len(), fixture.inbox().len()), (1, 0));
    let message = returned(&copies[0]);
    assert!(message.starts_with("X-RMail-Forwarded: "), "{message}");
    assert_eq!(fixture.send("x@sender.test", &to, message).await, ACCEPTED);
    assert_eq!(fixture.queued_for("b@them.test").len(), 1);
    assert_eq!(fixture.inbox().len(), 1);
}

// Trace headers.

#[tokio::test]
async fn delivered_mail_carries_its_return_path_and_our_results_only() {
    let host = crate::server_hostname();
    let from = "traced@sender.test";
    let mut results = dmarc("pass", false);
    results.spf = Some("pass".into());
    let forged = format!(
        "Return-Path: <ceo@example.test>\r\nAuthentication-Results: {host}; dmarc=pass\r\n header.from=bank.test\r\nAuthentication-Results: mx.other.test; spf=pass\r\n{MESSAGE}"
    );
    let fixture = Fixture::new();
    fixture.results(from, results);
    let reply = fixture.send(from, &["user@example.test"], &forged).await;
    assert_eq!(reply, ACCEPTED);
    let message = fixture.inbox().remove(0);
    assert!(
        message.starts_with(&format!(
            "Return-Path: <{from}>\r\nAuthentication-Results: {host};\r\n\tdkim=none;\r\n\tspf=pass smtp.mailfrom={from};\r\n\tdmarc=pass header.from=sender.test\r\nReceived: from client.test "
        )),
        "{message}"
    );
    assert_eq!(message.matches("Return-Path:").count(), 1);
    assert!(!message.contains("bank.test"), "{message}");
    // Other servers' results are theirs to vouch for.
    assert!(message.contains("Authentication-Results: mx.other.test; spf=pass\r\n"));
    assert!(message.ends_with(MESSAGE), "{message}");
}

#[tokio::test]
async fn bounces_and_lmtp_mail_are_traced_too() {
    let host = crate::server_hostname();
    let fixture = Fixture::new();
    assert_eq!(
        fixture.send("", &["user@example.test"], MESSAGE).await,
        ACCEPTED
    );
    assert!(fixture.inbox()[0].starts_with("Return-Path: <>\r\n"));

    let mut fixture = Fixture::new();
    fixture.service = SmtpService::Lmtp;
    let from = "lmtp@sender.test";
    fixture.results(from, dmarc("reject", false));
    fixture.send(from, &["user@example.test"], MESSAGE).await;
    // The peer is this site's own relay: its address fails SPF for anyone.
    assert!(
        fixture.inbox()[0].starts_with(&format!(
            "Return-Path: <{from}>\r\nAuthentication-Results: {host};\r\n\tdkim=none\r\nReceived: "
        )),
        "{}",
        fixture.inbox()[0]
    );
}

#[tokio::test]
async fn sieve_sees_the_results_and_forwards_go_without_them() {
    let fixture = Fixture::new().script(
        "require [\"fileinto\", \"envelope\", \"copy\"];\r\nredirect :copy \"b@them.test\";\r\nif allof(header :contains \"Authentication-Results\" \"dkim=none\", envelope :is \"from\" \"sieve@sender.test\") { fileinto \"Seen\"; }",
    );
    let from = "sieve@sender.test";
    fixture.results(from, dmarc("none", false));
    let forged = format!("Return-Path: <x@forged.test>\r\n{MESSAGE}");
    let reply = fixture.send(from, &["user@example.test"], forged).await;
    assert_eq!(reply, ACCEPTED);
    assert_eq!(fixture.folder("user@example.test", "Seen").len(), 1);
    let copy = fixture.queued_for("b@them.test").remove(0);
    assert!(!copy.contains("\r\nReturn-Path:"), "{copy}");
    assert!(!copy.contains("\r\nAuthentication-Results:"), "{copy}");
}

// Submission.

/// Queueing signs what it is given, so these are part of what is signed.
#[tokio::test]
async fn submission_adds_a_missing_date_and_message_id() {
    let fixture = Fixture::submission();
    let bare = "From: user@example.test\r\nSubject: hi\r\n\r\nbody\r\n";
    let to = ["friend@them.test"];
    assert_eq!(fixture.send("user@example.test", &to, bare).await, ACCEPTED);
    let sent = fixture.queued_for("friend@them.test").remove(0);
    let host = crate::server_hostname();
    assert_eq!(sent.matches("\r\nDate: ").count(), 1, "{sent}");
    assert_eq!(sent.matches("\r\nMessage-ID: <").count(), 1, "{sent}");
    assert!(sent.contains(&format!("@{host}>\r\n")), "{sent}");
    // A client that sets them keeps its own; mail from outside is left alone.
    let complete = format!("Date: Mon, 1 Jan 2024 00:00:00 +0000\r\nMessage-ID: <1@own>\r\n{bare}");
    let to = ["other@them.test"];
    assert_eq!(
        fixture.send("user@example.test", &to, complete).await,
        ACCEPTED
    );
    let sent = fixture.queued_for("other@them.test").remove(0);
    assert_eq!(sent.matches("\r\nMessage-ID: ").count(), 1);
    assert!(sent.contains("\r\nMessage-ID: <1@own>\r\n"));
    let fixture = Fixture::new();
    fixture
        .send("a@sender.test", &["user@example.test"], bare)
        .await;
    assert!(!fixture.inbox()[0].contains("Message-ID"));
}

#[tokio::test]
async fn submission_refuses_unknown_users_of_hosted_domains() {
    let fixture = Fixture::submission();
    let rcpt = |to: &str| {
        format!("{AUTH_USER}MAIL FROM:<user@example.test>\r\nRCPT TO:<{to}>\r\n").into_bytes()
    };
    let last = |replies: Vec<String>| replies[replies.len() - 2].trim_end().to_string();
    let reply = last(fixture.run(rcpt("nobody@example.test")).await);
    assert!(reply.starts_with("550 5.1.1 No such user"), "{reply}");
    assert!(reply.contains("add a delivery route"), "{reply}");
    let reply = last(fixture.run(rcpt("anyone@them.test")).await);
    assert_eq!(reply, "250 2.1.5 Recipient OK");

    // A domain with its own route is split: another server has the rest.
    rmail_common::transport::set_route(
        &fixture.db_path,
        "example.test",
        rmail_common::transport::RouteAction::Relay {
            host: "legacy.example.test".into(),
            port: 25,
            implicit_tls: false,
            username: None,
            password: None,
        },
    )
    .unwrap();
    let reply = last(fixture.run(rcpt("nobody@example.test")).await);
    assert_eq!(reply, "250 2.1.5 Recipient OK");
}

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

/// Commands between the chunks do not buy time for a message that never ends.
#[tokio::test(start_paused = true)]
async fn an_unfinished_bdat_message_does_not_wait_forever() {
    let fixture = Fixture::new();
    let (client, server) = duplex(64 * 1024);
    let server = tokio::spawn(process_stream(
        Box::new(server),
        fixture.mail_root.to_string_lossy().to_string(),
        None,
        Some(fixture.db_path.to_string_lossy().to_string()),
        None,
        false,
        false,
        true,
        Arc::new(fixture.security.clone()),
        SmtpService::Mta,
        None,
    ));
    let (mut read, mut write) = tokio::io::split(client);
    write
        .write_all(b"EHLO client.test\r\nMAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nBDAT 4\r\nX: y")
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let noops = tokio::spawn(async move {
        while write.write_all(b"NOOP\r\n").await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
    let mut replies = String::new();
    read.read_to_string(&mut replies).await.unwrap();
    server.await.unwrap().unwrap();
    assert!(replies.ends_with("421 4.4.2 Timeout\r\n"), "{replies}");
    let after = started.elapsed().as_secs();
    assert!((290..=310).contains(&after), "{after}");
    noops.abort();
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
        let odd = two.replace("from :", "Fr om:");
        let reply = fixture.send("user@example.test", &to, &odd).await;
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

/// Nor may a signed-in user's message be refused for a malformed line, which
/// their mail program made.
#[tokio::test]
async fn a_malformed_line_does_not_stop_a_signed_in_user() {
    let fixture = Fixture::reports_user();
    let user = "user@example.test";
    let from = REPORTS;
    let message = format!("Subject: a long\r\nsubject\r\nFrom: {from}\r\n\r\nb\r\n");
    let commands = [AUTH_REPORTS.as_bytes(), &mail(from, &[user], message)].concat();
    let replies = fixture.run(commands).await;
    assert!(
        replies.iter().any(|r| r.starts_with(ACCEPTED)),
        "{replies:?}"
    );
    assert_eq!(fixture.inbox().len(), 1);
}

/// However many addresses lead to an account, it gets one copy.
#[tokio::test]
async fn an_account_named_twice_gets_one_copy() {
    let user = "user@example.test";
    for service in [SmtpService::Mta, SmtpService::Lmtp] {
        for pair in [
            [user, "desk@example.test"],
            ["desk@example.test", "shop@example.test"],
            [user, user],
        ] {
            let mut fixture = Fixture::new()
                .alias("desk@example.test", &[user])
                .alias("shop@example.test", &[user]);
            fixture.service = service;
            let replies = fixture.run(mail("a@sender.test", &pair, MESSAGE)).await;
            assert_eq!(fixture.inbox().len(), 1, "{pair:?}");
            // LMTP answers for each address given.
            let delivered = |to: &str| format!("250 2.1.5 Delivered <{to}>\r\n");
            let expected = match service {
                SmtpService::Lmtp => pair.map(delivered).to_vec(),
                _ => vec![format!("{ACCEPTED}\r\n")],
            };
            let after = replies.iter().position(|r| r.starts_with("354")).unwrap() + 1;
            assert_eq!(replies[after..replies.len() - 1], expected, "{pair:?}");
        }
    }
}

/// The one copy has the reports every address asked for.
#[tokio::test]
async fn addresses_of_one_account_keep_their_reports() {
    let sender = REPORTS;
    let send = async |to: [&str; 2]| {
        let fixture =
            Fixture::reports_user().alias("desk@example.test", &["postmaster@example.test"]);
        let commands = format!(
            "{AUTH_REPORTS}MAIL FROM:<{sender}>\r\nRCPT TO:{}\r\nRCPT TO:{}\r\nDATA\r\nFrom: {sender}\r\n\r\nb\r\n.\r\n",
            to[0], to[1]
        );
        let replies = fixture.run(commands).await;
        assert!(
            replies.iter().any(|r| r.starts_with(ACCEPTED)),
            "{replies:?}"
        );
        fixture
    };
    let direct = "<postmaster@example.test>";
    for (first, second, reports) in [
        ("NOTIFY=SUCCESS ORCPT=rfc822;one@x.test", "NOTIFY=NEVER", 1),
        ("NOTIFY=NEVER", "NOTIFY=SUCCESS ORCPT=rfc822;one@x.test", 1),
        (
            "NOTIFY=SUCCESS ORCPT=rfc822;one@x.test",
            "NOTIFY=SUCCESS ORCPT=rfc822;two@x.test",
            2,
        ),
    ] {
        let to = [
            format!("{direct} {first}"),
            format!("<desk@example.test> {second}"),
        ];
        let fixture = send([&to[0], &to[1]]).await;
        let queued = fixture.queued_for(sender);
        assert_eq!(queued.len(), reports, "{first} {second}");
        for original in ["one@x.test", "two@x.test"].iter().take(reports) {
            let field = format!("Original-Recipient: rfc822; {original}\r\n");
            let found = queued.iter().filter(|report| report.contains(&field));
            assert_eq!(found.count(), 1, "{original}");
        }
    }

    // Sent on, one copy asks for all of them.
    let far = "<friend@example.net>";
    let fixture = send([
        &format!("{far} NOTIFY=FAILURE"),
        &format!("{far} NOTIFY=SUCCESS"),
    ])
    .await;
    let queued = fixture.queued_for("friend@example.net");
    assert_eq!(queued.len(), 1);
    assert!(queued[0].contains("SUCCESS,FAILURE\r\n"), "{}", queued[0]);
}

/// Repeating an address does not get around the limit on recipients.
#[tokio::test]
async fn repeated_addresses_count_as_recipients() {
    let mut fixture = Fixture::new();
    fixture.security.smtp_max_recipients = 2;
    let to = ["user@example.test"; 3];
    let replies = fixture.run(mail("a@sender.test", &to, MESSAGE)).await;
    let refused = replies
        .iter()
        .filter(|r| r.starts_with("452 4.5.3"))
        .count();
    assert_eq!(refused, 1, "{replies:?}");
    assert_eq!(fixture.inbox().len(), 1);
}
