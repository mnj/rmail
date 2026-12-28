//! Whose DKIM signature a message leaves with. This server signs for a
//! domain when the sender signed in, or when the message arrived with a proof
//! that it is from there; not because an address is in a domain hosted here.

use rmail_common::mail_auth::DkimSignatureResult;

use super::*;

/// Hosted here, both with a key. Other tests use other domains: the signing
/// keys are the process's.
const OURS: &str = "signed-ours.test";
const ALSO_OURS: &str = "signed-also.test";
const ANN: &str = "ann@signed-ours.test";
const FAR: &str = "far@elsewhere.test";

fn signing_keys() {
    static KEYS: std::sync::LazyLock<tempfile::TempDir> = std::sync::LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("keys.db");
        rmail_common::db::init_db(&db).unwrap();
        for domain in [OURS, ALSO_OURS] {
            let algorithm = rmail_common::dkim::Algorithm::Ed25519;
            rmail_common::dkim::add_key(&db, domain, "s1", algorithm, None).unwrap();
        }
        rmail_common::dkim::use_database(&db);
        dir
    });
    std::sync::LazyLock::force(&KEYS);
}

/// The ways from an address here to one elsewhere.
const WAYS: [&str; 5] = [
    "alias@signed-ours.test",
    "alias-and-copy@signed-ours.test",
    "anything@signed-also.test",
    "redirects@signed-ours.test",
    "redirects-and-keeps@signed-ours.test",
];

fn server(service: SmtpService, srs_domain: &str) -> Fixture {
    signing_keys();
    let mut fixture = Fixture::new()
        .alias(WAYS[0], &[FAR])
        .alias(WAYS[1], &[FAR, "user@example.test"]);
    let db = &fixture.db_path;
    rmail_common::db::add_mailbox(db, "kept@signed-also.test", None, None, None).unwrap();
    rmail_common::db::set_catchall(db, ALSO_OURS, FAR).unwrap();
    for (account, script) in [
        (WAYS[3], format!("redirect \"{FAR}\";")),
        (
            WAYS[4],
            format!("require \"copy\"; redirect :copy \"{FAR}\";"),
        ),
    ] {
        rmail_common::db::add_mailbox(db, account, None, None, None).unwrap();
        rmail_common::db::put_sieve_script(db, account, "main", &script).unwrap();
        rmail_common::db::set_active_sieve_script(db, account, Some("main")).unwrap();
    }
    fixture.service = service;
    fixture.encrypted = service == SmtpService::Submission;
    fixture.security.srs_domain = srs_domain.to_string();
    fixture
}

/// A message that is like no other.
fn text(author: &str) -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!(
        "From: {author}\r\nSubject : hi\r\nDate: Mon, 28 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{id}@x.test>\r\n\r\nbody\r\n"
    )
}

fn arrived(spf: &str, signed_by: &[(&str, &str)]) -> AuthenticationResults {
    AuthenticationResults {
        spf: Some(spf.into()),
        dkim_signatures: signed_by
            .iter()
            .map(|(domain, result)| DkimSignatureResult {
                result: result.to_string(),
                domain: domain.to_string(),
                selector: "s1".into(),
                proves: true,
            })
            .collect(),
        ..Default::default()
    }
}

/// The domains of this server's signatures on a queued message.
fn signers(queued: &str) -> Vec<String> {
    let message = returned(queued);
    let head = message.split("\r\n\r\n").next().unwrap();
    head.replace("\r\n\t", " ")
        .replace("\r\n ", " ")
        .lines()
        .filter_map(|line| line.strip_prefix("DKIM-Signature:"))
        .map(|value| {
            let domain = value
                .split(';')
                .find_map(|tag| tag.trim().strip_prefix("d="));
            domain.unwrap().to_string()
        })
        .collect()
}

impl Fixture {
    /// The one copy of a message that `to` passes on.
    async fn passed_on(&self, from: &str, to: &str, message: &str) -> String {
        let before = self.queued_for(FAR);
        let reply = self.send(from, &[to], message).await;
        assert!(reply.starts_with("250 "), "{from} {to}: {reply}");
        let mut new = self.queued_for(FAR);
        new.retain(|copy| !before.contains(copy));
        assert_eq!(new.len(), 1, "{from} {to}");
        new.remove(0)
    }
}

/// Whatever domain a stranger writes, and also when the envelope is rewritten
/// to one of ours.
#[tokio::test]
async fn forwarded_mail_without_a_proof_is_not_signed() {
    for srs_domain in ["", OURS, ALSO_OURS] {
        let server = server(SmtpService::Mta, srs_domain);
        for from in [ANN, "x@signed-also.test", "x@sender.test"] {
            for spf in ["fail", "none"] {
                server.results(
                    from,
                    arrived(spf, &[(OURS, "fail"), ("sender.test", "pass")]),
                );
                for to in WAYS {
                    let copy = server.passed_on(from, to, &text(ANN)).await;
                    assert!(
                        signers(&copy).is_empty(),
                        "{srs_domain} {from} {to}: {copy}"
                    );
                    let rewritten = copy.contains("X-RMail-Envelope-From: SRS0=");
                    assert_eq!(rewritten, !srs_domain.is_empty() && from == "x@sender.test");
                }
            }
        }
    }
}

#[tokio::test]
async fn forwarded_mail_without_a_sender_is_not_signed() {
    let server = server(SmtpService::Mta, OURS);
    let copy = server.passed_on("", WAYS[0], &text(ANN)).await;
    assert!(signers(&copy).is_empty(), "{copy}");
    assert!(!copy.contains("X-RMail-Envelope-From"), "{copy}");
}

/// The redirect waits until another account's copy failed.
#[tokio::test]
async fn a_redirect_that_waited_is_not_signed_either() {
    let server = server(SmtpService::Mta, "").quota(WAYS[4], 10);
    server.results(ANN, arrived("softfail", &[]));
    let to = [WAYS[4], "user@example.test"];
    assert_eq!(server.send(ANN, &to, text(ANN)).await, ACCEPTED);
    let copies = server.queued_for(FAR);
    assert_eq!(copies.len(), 1);
    assert!(signers(&copies[0]).is_empty(), "{}", copies[0]);
}

#[tokio::test]
async fn forwarded_mail_that_proved_its_domain_is_signed_as_it_came() {
    // It passed, but does not cover what this server's signature would.
    let mut thin = arrived("pass", &[(OURS, "pass")]);
    thin.dkim_signatures[0].proves = false;
    for (results, author, signed) in [
        (arrived("fail", &[(OURS, "pass")]), ANN, true),
        (arrived("pass", &[(OURS, "pass")]), ANN, true),
        (thin, ANN, false),
        // Proof of another domain, however close.
        (arrived("fail", &[(ALSO_OURS, "pass")]), ANN, false),
        (
            arrived("fail", &[("sub.signed-ours.test", "pass")]),
            ANN,
            false,
        ),
    ] {
        for srs_domain in ["", ALSO_OURS] {
            let server = server(SmtpService::Mta, srs_domain);
            server.results(ANN, results.clone());
            for to in WAYS {
                let message = text(author);
                let copy = server.passed_on(ANN, to, &message).await;
                let expected: &[&str] = if signed { &[OURS] } else { &[] };
                assert_eq!(signers(&copy), expected, "{to} {author} {results:?}");
                assert!(copy.ends_with(&message), "{copy}");
            }
        }
    }
}

/// SPF is about the server that handed the message over: a second mail server
/// of the domain, a gateway or a relay passes on what others wrote.
#[tokio::test]
async fn spf_is_no_proof() {
    let results = AuthenticationResults {
        dmarc: Some("pass".into()),
        dmarc_from: Some(OURS.into()),
        ..arrived("pass", &[])
    };
    for srs_domain in ["", OURS] {
        let server = server(SmtpService::Mta, srs_domain);
        for from in [ANN, "SRS0=abcd=AB=sender.test=x@signed-ours.test"] {
            server.results(from, results.clone());
            for to in WAYS {
                let message = format!(
                    "Received: from client.test by mx2.signed-ours.test; Mon, 28 Dec 2026 10:00:00 +0000\r\n{}",
                    text(ANN)
                );
                let copy = server.passed_on(from, to, &message).await;
                assert!(signers(&copy).is_empty(), "{from} {to}: {copy}");
            }
        }
    }
}

#[tokio::test]
async fn mail_that_came_over_lmtp_is_signed_by_the_same_rule() {
    for (results, expected) in [
        (arrived("pass", &[]), &[][..]),
        (arrived("none", &[(OURS, "pass")]), &[OURS][..]),
    ] {
        let server = server(SmtpService::Lmtp, "");
        server.results(ANN, results);
        for to in &WAYS[3..] {
            let mut replies = server.run(mail(ANN, &[to], text(ANN))).await;
            replies.retain(|reply| reply.starts_with("250 2.1.5 Delivered"));
            assert_eq!(replies.len(), 1);
        }
        let copies = server.queued_for(FAR);
        assert_eq!(copies.len(), 2);
        for copy in copies {
            assert_eq!(signers(&copy), expected, "{copy}");
        }
    }
}

/// With a password or as webmail and JMAP do it; to an address elsewhere, or
/// to one here that leads there. The domain is the sender's, not the one of
/// return addresses.
#[tokio::test]
async fn mail_of_signed_in_senders_is_signed() {
    for srs_domain in ["", ALSO_OURS] {
        for (n, to) in WAYS.into_iter().chain([FAR]).enumerate() {
            let server = server(SmtpService::Submission, srs_domain);
            // One account for each message: the limits are the process's.
            let user = format!("user{n}{}@{OURS}", srs_domain.len());
            let password = Some("plain:password");
            rmail_common::db::add_mailbox(&server.db_path, &user, password, None, None).unwrap();
            // No matter how it looks from the address the user is at.
            server.results(&user, arrived("fail", &[]));
            let token =
                base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0password"));
            let sent = mail(&user, &[to], text(&user));
            let commands = [format!("AUTH PLAIN {token}\r\n").as_bytes(), &sent].concat();
            let replies = server.run(commands).await;
            assert!(
                replies.iter().any(|r| r.starts_with(ACCEPTED)),
                "{replies:?}"
            );
            let copies = server.queued_for(FAR);
            assert_eq!(copies.len(), 1, "{to}");
            assert_eq!(signers(&copies[0]), [OURS], "{to}: {}", copies[0]);
        }
    }
}

#[tokio::test]
async fn mail_from_webmail_is_signed() {
    let user = "webmail@signed-ours.test";
    let commands = mail(user, &[FAR], text(user));
    let commands = [commands, b"QUIT\r\n".to_vec()].concat();
    let (replies, td) = run_session_from(
        commands,
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| {
            signing_keys();
            let db = root.parent().unwrap().join("config.db");
            rmail_common::db::add_mailbox(&db, user, None, None, None).unwrap();
            webmail_auth(root, user, false)
        },
    )
    .await;
    assert!(
        replies.iter().any(|r| r.starts_with(ACCEPTED)),
        "{replies:?}"
    );
    let copies = queued_for(&td, FAR);
    assert_eq!(copies.len(), 1);
    assert_eq!(signers(&copies[0]), [OURS], "{}", copies[0]);
}

/// What the server writes about a stranger's message quotes it and is not
/// signed as it.
#[tokio::test]
async fn answers_and_reports_are_signed_for_this_server_only() {
    let server = server(SmtpService::Mta, "")
        .script("require \"vacation\"; vacation \"away\";")
        .quota("postmaster@example.test", 10);
    server.results(ANN, arrived("none", &[]));
    let to = ["user@example.test", "postmaster@example.test"];
    let message = text(ANN).replace("Subject", "To: user@example.test\r\nSubject");
    assert_eq!(server.send(ANN, &to, &message).await, ACCEPTED);
    let answers = server.queued_for(ANN);
    assert_eq!(answers.len(), 2, "{answers:?}");
    for answer in answers {
        assert!(signers(&answer).is_empty(), "{answer}");
        assert!(!answer.contains("X-RMail-Envelope-From"), "{answer}");
    }
}
