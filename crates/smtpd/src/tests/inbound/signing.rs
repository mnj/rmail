//! Whose DKIM signature a message leaves with. This server signs for a
//! domain when the sender signed in, or when the message arrived with a proof
//! that it is from there; not because an address is in a domain hosted here.

use std::time::Duration;

use rmail_common::mail_auth::DkimSignatureResult;

use super::*;
use crate::session::test_dns;

/// Hosted here, both with a key. Other tests use other domains: the signing
/// keys are the process's.
const OURS: &str = "signed-ours.test";
const ALSO_OURS: &str = "signed-also.test";
const ANN: &str = "ann@signed-ours.test";
const FAR: &str = "far@elsewhere.test";
/// An author no domain of this server is aligned with.
const AUTHOR: &str = "a@author.test";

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
    /// A message that `to`, one of [`WAYS`], does not pass on, and what
    /// became of it instead. Nobody is written to about it.
    async fn held_back(&self, from: &str, to: &str, message: &str) {
        let copies = |address: &str| self.folder(address, "INBOX").len();
        let own = match to {
            "alias-and-copy@signed-ours.test" => Some("user@example.test"),
            account if account.starts_with("redirects") => Some(account),
            _ => None,
        };
        let (queued, had) = (self.queued(), own.map(copies));
        let reply = self.send(from, &[to], message).await;
        match own {
            Some(own) => {
                assert_eq!(reply, ACCEPTED, "{from} {to}");
                assert_eq!(copies(own), had.unwrap() + 1, "{from} {to}");
            }
            None => assert!(
                reply.starts_with("550 5.7.1 Not forwarded: "),
                "{from} {to}: {reply}"
            ),
        }
        assert_eq!(self.queued(), queued, "{from} {to}");
    }

    /// How many files wait in the queue, for whomever.
    fn queued(&self) -> usize {
        let queue = self.mail_root.join("outbound/maildrop/queue");
        std::fs::read_dir(queue).map_or(0, Iterator::count)
    }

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
                    let copy = server.passed_on(from, to, &text(AUTHOR)).await;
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
    assert_eq!(server.send(ANN, &to, text(AUTHOR)).await, ACCEPTED);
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
        (arrived("fail", &[(ALSO_OURS, "pass")]), AUTHOR, false),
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
        server.results(ANN, results.clone());
        for to in WAYS {
            let message = format!(
                "Received: from client.test by mx2.signed-ours.test; Mon, 28 Dec 2026 10:00:00 +0000\r\n{}",
                text(ANN)
            );
            let copy = server.passed_on(ANN, to, &message).await;
            assert!(signers(&copy).is_empty(), "{to}: {copy}");
        }
    }
}

/// Nor is it for passing on mail that was forwarded before, here or elsewhere.
#[tokio::test]
async fn mail_passed_on_twice_needs_a_signature() {
    for srs_domain in ["", OURS] {
        let server = server(SmtpService::Mta, srs_domain).alias("first@signed-ours.test", &[FAR]);
        server.results(ANN, arrived("none", &[]));
        let first = server
            .passed_on(ANN, "first@signed-ours.test", &text(ANN))
            .await;
        assert!(signers(&first).is_empty());
        for (results, passed) in [
            (arrived("pass", &[]), false),
            (arrived("pass", &[(OURS, "pass")]), true),
        ] {
            server.results(ANN, results);
            for to in WAYS {
                let again = returned(&first);
                if passed {
                    let copy = server.passed_on(ANN, to, &again).await;
                    assert_eq!(signers(&copy), [OURS], "{to}: {copy}");
                } else {
                    server.held_back(ANN, to, &again).await;
                }
            }
        }
    }
    // Nor for a return address, whoever forwarded the message.
    let server = server(SmtpService::Mta, "");
    let from = "SRS0=abcd=AB=sender.test=x@signed-ours.test";
    server.results(from, arrived("pass", &[]));
    server.held_back(from, WAYS[0], &text(ANN)).await;
}

#[tokio::test]
async fn mail_that_came_over_lmtp_is_signed_by_the_same_rule() {
    for (results, passed) in [
        (arrived("pass", &[]), false),
        (arrived("none", &[]), false),
        (arrived("none", &[(OURS, "pass")]), true),
    ] {
        let server = server(SmtpService::Lmtp, "");
        server.results(ANN, results);
        for to in &WAYS[3..] {
            let mut replies = server.run(mail(ANN, &[to], text(ANN))).await;
            replies.retain(|reply| reply.starts_with("250 2.1.5 Delivered"));
            assert_eq!(replies.len(), 1);
        }
        let copies = server.queued_for(FAR);
        assert_eq!(copies.len(), if passed { 2 } else { 0 });
        for copy in copies {
            assert_eq!(signers(&copy), [OURS], "{copy}");
        }
        let kept = server.folder(WAYS[3], "INBOX").len();
        assert_eq!(kept, usize::from(!passed));
        assert_eq!(server.folder(WAYS[4], "INBOX").len(), 1);
    }
}

/// Mail that did not prove its author is not passed on, whichever domain it
/// leaves with.
#[tokio::test]
async fn mail_that_did_not_prove_its_author_is_not_passed_on() {
    let stranger = "x@sender.test";
    let theirs = ("sender.test", "pass");
    for (srs_domain, from, author, results) in [
        ("", ANN, ANN, arrived("fail", &[])),
        ("", ANN, ANN, arrived("softfail", &[(OURS, "fail")])),
        ("", ANN, ANN, arrived("neutral", &[theirs])),
        (ALSO_OURS, ANN, ANN, arrived("fail", &[])),
        // Relaxed: any domain of the organisation, either way.
        ("", ANN, "b@sub.signed-ours.test", arrived("fail", &[])),
        ("", "x@sub.signed-ours.test", ANN, arrived("fail", &[])),
        // One of several authors.
        (
            "",
            ANN,
            "a@author.test, ann@signed-ours.test",
            arrived("fail", &[("author.test", "pass")]),
        ),
        // Rewritten to a domain of the author's organisation. What the
        // sender's own domain proves is not about the author.
        (OURS, stranger, ANN, arrived("pass", &[theirs])),
        (OURS, stranger, ANN, arrived("none", &[])),
        ("fwd.signed-ours.test", stranger, ANN, arrived("pass", &[])),
    ] {
        let server = server(SmtpService::Mta, srs_domain);
        server.results(from, results);
        for to in WAYS {
            server.held_back(from, to, &text(author)).await;
        }
    }
}

#[tokio::test]
async fn mail_that_is_shown_to_be_genuine_or_no_concern_is_passed_on() {
    let stranger = "x@sender.test";
    for (srs_domain, from, author, results) in [
        // From the domain: by its own server, or signed.
        ("", ANN, ANN, arrived("pass", &[])),
        ("", ANN, ANN, arrived("fail", &[(OURS, "pass")])),
        // A service with return addresses of its own that signs for the
        // domain.
        (OURS, stranger, ANN, arrived("pass", &[(OURS, "pass")])),
        (
            OURS,
            stranger,
            ANN,
            arrived("pass", &[("sub.signed-ours.test", "pass")]),
        ),
        // The domain has no SPF record.
        ("", ANN, ANN, arrived("none", &[])),
        // The author's domain is not one this server sends for.
        ("", ANN, stranger, arrived("fail", &[])),
        (OURS, stranger, stranger, arrived("fail", &[])),
        ("", stranger, stranger, arrived("fail", &[])),
        ("", stranger, stranger, arrived("temperror", &[])),
        // The message leaves with the sender's domain, which does not name
        // this server.
        ("", stranger, ANN, arrived("fail", &[])),
    ] {
        let server = server(SmtpService::Mta, srs_domain);
        server.results(from, results);
        for to in WAYS {
            server.passed_on(from, to, &text(author)).await;
        }
    }
}

/// Without a sender SPF goes by the name of the server that sends.
#[tokio::test]
async fn a_message_without_a_sender_leaves_with_the_name_of_this_server() {
    let own = "mx.host.test";
    assert_eq!(crate::server_hostname(), own);
    for (helo, author, results, passed) in [
        ("client.test", "a@mx.host.test", arrived("fail", &[]), false),
        ("client.test", "a@host.test", arrived("none", &[]), false),
        ("client.test", "a@host.test", arrived("pass", &[]), false),
        ("client.test", ANN, arrived("fail", &[]), true),
        ("mail.host.test", "a@host.test", arrived("pass", &[]), true),
        ("mail.host.test", "a@host.test", arrived("none", &[]), false),
        // The server's own reports, without a key and without SPF.
        (own, "a@mx.host.test", arrived("none", &[]), true),
        (own, "a@mx.host.test", arrived("fail", &[]), false),
    ] {
        let mut server = server(SmtpService::Mta, OURS);
        server.helo = helo;
        server.results("", results);
        for to in WAYS {
            let message = text(author);
            match passed {
                true => drop(server.passed_on("", to, &message).await),
                false => server.held_back("", to, &message).await,
            }
        }
    }
}

/// An alias of an alias, or a redirect to a colleague.
#[tokio::test]
async fn mail_that_stays_on_this_server_needs_no_proof() {
    let colleague = "user@example.test";
    let second = "second@signed-ours.test";
    let first = "first@signed-ours.test";
    let own = crate::server_hostname();
    // The domain, and the server its MX record names.
    let mail_for = |domain: &str, exchange: Option<&str>, host: [u8; 4]| {
        let server = server(SmtpService::Mta, "")
            .alias(first, &[second])
            .alias(second, &[colleague])
            .script("keep;");
        server.results(ANN, arrived("fail", &[]));
        let mut names = test_dns::Names::default();
        if let Some(exchange) = exchange {
            names.mx.insert(domain.into(), exchange.into());
        }
        names.ips.insert(own.into(), host.into());
        names
            .ips
            .insert("mx.away.test".into(), [192, 0, 2, 9].into());
        test_dns::set(&server.mail_root, names);
        server
    };
    let public = [192, 0, 2, 1];
    let here = mail_for(OURS, Some(own), public);
    assert_eq!(here.send(ANN, &[first], text(ANN)).await, ACCEPTED);
    assert_eq!(here.queued_for(second).len(), 1);

    // A gateway takes the mail for the domain, DNS does not say who does, or
    // it does and this server does not know its own address.
    for (exchange, host, reply) in [
        (Some("mx.away.test"), public, "550 5.7.1 "),
        (None, public, "451 4.7.1 "),
        (Some("mx.away.test"), [10, 0, 0, 5], "550 5.7.1 "),
    ] {
        let server = mail_for(OURS, exchange, host);
        let said = server.send(ANN, &[first], text(ANN)).await;
        assert!(said.starts_with(reply), "{said}");
        assert_eq!(server.queued(), 0);
    }
    // So does a server that a route names, for this domain or for all.
    for domain in [OURS, "*"] {
        let server = mail_for(OURS, Some(own), public);
        let action = rmail_common::transport::RouteAction::Relay {
            host: "smarthost.test".into(),
            port: 25,
            implicit_tls: false,
            username: None,
            password: None,
        };
        rmail_common::transport::set_route(&server.db_path, domain, action).unwrap();
        let said = server.send(ANN, &[first], text(ANN)).await;
        assert!(said.starts_with("550 5.7.1 "), "{said}");
        assert_eq!(server.queued(), 0);
    }

    // It leads out of here in the end, for one of two or for all.
    for targets in [&[FAR][..], &[colleague, FAR], &["nobody@elsewhere.test"]] {
        let server = mail_for(OURS, Some(own), public);
        rmail_common::db::add_alias(&server.db_path, second, targets).unwrap();
        let said = server.send(ANN, &[first], text(ANN)).await;
        assert!(said.starts_with("550 5.7.1 "), "{targets:?}: {said}");
        assert_eq!(server.queued(), 0);
    }
    // Also when that is so only when the message is back: it comes from this
    // server's address then, with the mark of the first time.
    here.results(ANN, arrived("pass", &[]));
    let back = returned(&here.queued_for(second)[0]);
    rmail_common::db::add_alias(&here.db_path, second, &[FAR]).unwrap();
    let said = here.send(ANN, &[second], &back).await;
    assert!(said.starts_with("550 5.7.1 "), "{said}");
    assert!(here.queued_for(FAR).is_empty());

    // Each address of a redirect by itself.
    let server = mail_for("example.test", Some(own), public);
    let account = WAYS[3];
    let script = format!("redirect \"{colleague}\"; redirect \"{FAR}\";");
    rmail_common::db::put_sieve_script(&server.db_path, account, "main", &script).unwrap();
    assert_eq!(server.send(ANN, &[account], text(ANN)).await, ACCEPTED);
    assert_eq!(server.queued_for(colleague).len(), 1);
    assert!(server.queued_for(FAR).is_empty());
    assert_eq!(server.folder(account, "INBOX").len(), 1);
}

/// One question for each domain and message, however many addresses there are,
/// and one limit for all of them. The next message starts anew.
#[tokio::test(start_paused = true)]
async fn dns_is_not_asked_again_for_the_same_message() {
    for (delay, reply) in [(0, "250 "), (60, "451 4.7.1 ")] {
        let mut server = server(SmtpService::Mta, "");
        let mut names = test_dns::Names {
            delay: Duration::from_secs(delay),
            ..Default::default()
        };
        let targets: Vec<String> = (0..5).map(|n| format!("box{n}@{OURS}")).collect();
        for target in &targets {
            server = server.alias(target, &["user@example.test"]);
        }
        let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
        server = server.alias("all@signed-ours.test", &targets);
        names
            .mx
            .insert(OURS.into(), crate::server_hostname().into());
        let asked = names.asked.clone();
        test_dns::set(&server.mail_root, names);
        server.results(ANN, arrived("fail", &[]));
        let one = mail(ANN, &["all@signed-ours.test"], text(ANN));
        let started = tokio::time::Instant::now();
        let replies = server.run([one.clone(), one].concat()).await;
        let last = replies.iter().filter(|line| line.starts_with(reply));
        assert!(last.count() >= 2, "{replies:?}");
        let asked = asked.lock().unwrap();
        if delay == 0 {
            assert_eq!(asked.0, [OURS, OURS]);
            for target in targets {
                assert_eq!(server.queued_for(target).len(), 2, "{target}");
            }
        } else {
            assert_eq!(server.queued(), 0);
            let took = started.elapsed().as_secs();
            assert!((40..60).contains(&took), "{took}");
        }
        assert_eq!(asked.1.len(), 2, "{asked:?}");
    }
}

/// One author could be shown when DNS answers again, the other not.
#[tokio::test]
async fn an_author_without_a_proof_decides_wherever_they_stand() {
    for authors in ["a@one.go.de, b@two.go.de", "b@two.go.de, a@one.go.de"] {
        let server = server(SmtpService::Mta, "go.de");
        let stranger = "x@sender.test";
        server.results(stranger, arrived("fail", &[("one.go.de", "temperror")]));
        server.held_back(stranger, WAYS[0], &text(authors)).await;
        let reply = server.send(stranger, &[WAYS[0]], text("a@one.go.de")).await;
        assert!(reply.starts_with("451 4.7.1 "), "{reply}");
    }
}

/// As many authors as fit into a header, and many addresses to look at them
/// for.
#[tokio::test]
async fn many_authors_and_many_targets_take_no_longer() {
    let targets: Vec<String> = (0..80).map(|n| format!("far{n}@elsewhere.test")).collect();
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    let server = server(SmtpService::Mta, "").alias("all@signed-ours.test", &targets);
    server.results(ANN, arrived("fail", &[]));
    let mut from = String::new();
    for n in 0.. {
        from += &format!("a@{n:x}.te,");
        if from.len() > 480_000 {
            break;
        }
        if n % 50 == 49 {
            from += "\r\n ";
        }
    }
    let message = text(&format!("{from}{ANN}"));
    let started = std::time::Instant::now();
    let reply = server.send(ANN, &["all@signed-ours.test"], &message).await;
    assert!(reply.starts_with("550 5.7.1 Not forwarded"), "{reply}");
    assert_eq!(server.queued(), 0);
    assert!(started.elapsed().as_secs() < 40, "{:?}", started.elapsed());
}

/// DNS did not answer: the client is to come back, and a mailbox keeps the
/// message.
#[tokio::test]
async fn mail_that_may_be_genuine_is_wanted_again() {
    const LATER: &str = "451 4.7.1 DNS failure";
    for results in [
        arrived("temperror", &[]),
        arrived("fail", &[(OURS, "temperror")]),
        // Nothing could be found out.
        AuthenticationResults::default(),
    ] {
        let server = server(SmtpService::Mta, "");
        server.results(ANN, results);
        let message = text(ANN);
        for to in [WAYS[0], WAYS[1], WAYS[2]] {
            let reply = server.send(ANN, &[to], &message).await;
            assert!(reply.starts_with(LATER), "{to}: {reply}");
        }
        assert_eq!(server.inbox().len(), 1);
        for to in &WAYS[3..] {
            assert_eq!(server.send(ANN, &[to], text(ANN)).await, ACCEPTED);
            assert_eq!(server.folder(to, "INBOX").len(), 1);
        }
        assert_eq!(server.queued(), 0);

        // It comes again: whoever has it does not get it twice.
        server.results(ANN, arrived("pass", &[(OURS, "pass")]));
        let copy = server.passed_on(ANN, WAYS[1], &message).await;
        assert_eq!(signers(&copy), [OURS]);
        assert_eq!(server.inbox().len(), 1);
    }
}

/// One that cannot be recognised when it comes again. Better twice in one
/// mailbox than lost for the other, or reported to who did not send it.
#[tokio::test]
async fn mail_without_an_id_is_wanted_again_as_well() {
    let server = server(SmtpService::Mta, "");
    server.results(ANN, arrived("temperror", &[]));
    let message = text(ANN).replace("Message-ID", "X-ID");
    let reply = server.send(ANN, &[WAYS[1]], &message).await;
    assert!(reply.starts_with("451 4.7.1 "), "{reply}");
    assert_eq!(server.inbox().len(), 1);
    assert_eq!(server.queued(), 0);
}

/// Others have the message, so there is no reply that says so; the sender's
/// address may be a bystander's and gets no report.
#[tokio::test]
async fn one_of_several_recipients_does_not_pass_it_on() {
    let server = server(SmtpService::Mta, "");
    server.results(ANN, arrived("softfail", &[]));
    let to = ["user@example.test", WAYS[0], WAYS[3]];
    assert_eq!(server.send(ANN, &to, text(ANN)).await, ACCEPTED);
    assert_eq!(server.inbox().len(), 1);
    assert_eq!(server.folder(WAYS[3], "INBOX").len(), 1);
    assert_eq!(server.queued(), 0);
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
