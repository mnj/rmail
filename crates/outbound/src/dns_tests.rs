//! What the answers of name servers mean for the mail that waits.

use super::*;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use rmail_common::dns::stub::{Reply, Stub, kind};
use std::net::IpAddr;

const TIMEOUT: Duration = Duration::from_millis(300);

/// A resolver that asks `servers` the way `outbound_resolver` does, and has a
/// search domain.
fn resolver(servers: &[&Stub], attempts: usize) -> Resolver {
    with_servers(
        servers.iter().map(|server| server.server()).collect(),
        attempts,
    )
}

fn with_servers(servers: Vec<NameServerConfig>, attempts: usize) -> Resolver {
    let mut options = ResolverOpts::default();
    options.timeout = TIMEOUT;
    options.attempts = attempts;
    options.use_hosts_file = ResolveHosts::Never;
    let search = vec!["search.test.".parse().unwrap()];
    Resolver::new(
        ResolverConfig::from_parts(None, search, servers),
        configure_resolver_options(options, false),
    )
    .unwrap()
}

/// The hosts for a domain, or how the message fails: for good with a status,
/// or for now with an empty one.
async fn hosts(resolver: &Resolver, domain: &str) -> Result<Vec<String>, String> {
    match mx_targets(resolver, domain).await {
        Ok(targets) => Ok(targets.into_iter().map(|target| target.host).collect()),
        Err(error) => Err(error
            .downcast_ref::<PermanentDeliveryError>()
            .map(|error| error.enhanced_status.clone().unwrap())
            .unwrap_or_default()),
    }
}

fn mx(host: &str) -> Reply {
    Reply::records(kind::MX, [Reply::mx(10, host)])
}

fn absent(code: u8, negative_ttl: u32) -> Reply {
    Reply {
        negative_ttl: Some(negative_ttl),
        ..Reply::code(code)
    }
}

/// An alias, followed by what the name it stands for has.
fn alias(target: &str, code: u8, record: Option<(u16, Vec<u8>)>) -> Reply {
    let mut answers = vec![(String::new(), kind::CNAME, 60, Reply::name(target))];
    answers.extend(record.map(|(record_type, data)| (target.to_string(), record_type, 60, data)));
    Reply {
        answers,
        ..Reply::code(code)
    }
}

#[tokio::test]
async fn every_answer_about_a_domain_says_what_becomes_of_its_mail() {
    let stub = Stub::start(|name, record_type| {
        assert_eq!(record_type, kind::MX, "{name}");
        Some(match name {
            "mx.test." => mx("mail.mx.test"),
            "none.test." => Reply::default(),
            "none-soa.test." => absent(0, 60),
            "gone.test." => Reply::code(Reply::NXDOMAIN),
            "gone-soa.test." => absent(Reply::NXDOMAIN, 60),
            "alias.test." => {
                let record = (kind::MX, Reply::mx(10, "mail.mx.test"));
                alias("mx.test", 0, Some(record))
            }
            "alias-none.test." => alias("none.test", 0, None),
            "alias-gone.test." => alias("gone.test", Reply::NXDOMAIN, None),
            "broken.test." => Reply::code(Reply::SERVFAIL),
            "refused.test." => Reply::code(Reply::REFUSED),
            "format.test." => Reply::code(1),
            "unsupported.test." => Reply::code(4),
            // Codes that no standard defines.
            "eleven.test." => Reply::code(11),
            "fifteen.test." => absent(15, 60),
            "twelve.test." => Reply {
                code: 12,
                ..mx("mail.test")
            },
            "xn--bcher-kva.test." => mx("mail.xn--bcher-kva.test"),
            _ => return None,
        })
    })
    .await;
    let resolver = resolver(&[&stub], 1);
    let one = |host: &str| Ok(vec![host.to_string()]);
    let gone = || Err("5.1.2".to_string());
    let later = || Err(String::new());
    for (domain, expected) in [
        ("mx.test", one("mail.mx.test")),
        ("none.test", one("none.test")),
        ("none-soa.test", one("none-soa.test")),
        ("gone.test", gone()),
        ("gone-soa.test", gone()),
        ("alias.test", one("mail.mx.test")),
        ("alias-none.test", one("alias-none.test")),
        ("alias-gone.test", gone()),
        ("broken.test", later()),
        ("refused.test", later()),
        ("format.test", later()),
        ("unsupported.test", later()),
        ("eleven.test", later()),
        ("fifteen.test", later()),
        ("twelve.test", one("mail.test")),
        ("silent.test", later()),
        ("xn--bcher-kva.test", one("mail.bücher.test")),
    ] {
        assert_eq!(hosts(&resolver, domain).await, expected, "{domain}");
    }
}

#[tokio::test]
async fn a_server_without_an_answer_does_not_hide_one_that_has_it() {
    for bad in [
        Some(Reply::code(Reply::SERVFAIL)),
        Some(Reply::code(Reply::REFUSED)),
        Some(Reply::code(Reply::NXDOMAIN)),
        Some(Reply::default()),
        None,
    ] {
        let what = bad.as_ref().map(|reply| reply.code);
        let bad = Stub::start(move |_, _| bad.clone()).await;
        // The other one takes longer.
        let good = Stub::start(|_, record_type| {
            std::thread::sleep(Duration::from_millis(50));
            Some(match record_type {
                kind::MX => mx("mail.test"),
                kind::A => Reply::records(kind::A, [vec![192, 0, 2, 1]]),
                _ => Reply::default(),
            })
        })
        .await;
        for servers in [[&bad, &good], [&good, &bad]] {
            let resolver = resolver(&servers, 1);
            assert_eq!(
                hosts(&resolver, "a.test").await,
                Ok(vec!["mail.test".to_string()]),
                "{what:?}"
            );
            assert_eq!(
                host_addresses(&resolver, "mail.test").await.unwrap(),
                ["192.0.2.1".parse::<IpAddr>().unwrap()],
                "{what:?}"
            );
        }
    }
}

#[tokio::test]
async fn the_last_of_several_servers_is_asked_when_the_others_are_silent() {
    let silent = [
        Stub::start(|_, _| None).await,
        Stub::start(|_, _| None).await,
    ];
    let good = Stub::start(|_, _| Some(mx("mail.test"))).await;
    let resolver = resolver(&[&silent[0], &silent[1], &good], 2);
    let found = hosts(&resolver, "a.test").await;
    assert_eq!(found, Ok(vec!["mail.test".to_string()]));
}

/// `RMAIL_REQUIRE_DNSSEC`: an answer without proof is none, and says nothing
/// about the domain either.
#[tokio::test]
async fn answers_without_proof_make_mail_wait_when_proof_is_required() {
    let stub = Stub::start(|name, _| {
        Some(match name {
            "mx.test." => mx("mail.test"),
            "none.test." => Reply::default(),
            _ => absent(Reply::NXDOMAIN, 60),
        })
    })
    .await;
    let options = configure_resolver_options(ResolverOpts::default(), true);
    let config = ResolverConfig::from_parts(None, vec![], vec![stub.server()]);
    let resolver = Resolver::new(config, options).unwrap();
    for domain in ["mx.test", "none.test", "gone.test"] {
        let found = hosts(&resolver, domain).await;
        assert_eq!(found, Err(String::new()), "{domain}");
    }
}

#[tokio::test]
async fn an_answer_counts_when_the_other_server_only_fails() {
    for failure in [Some(Reply::SERVFAIL), Some(Reply::REFUSED), None] {
        let failing = Stub::start(move |_, _| {
            std::thread::sleep(Duration::from_millis(50));
            failure.map(Reply::code)
        })
        .await;
        let answering = Stub::start(|name, _| {
            Some(match name {
                "none.test." => Reply::default(),
                _ => Reply::code(Reply::NXDOMAIN),
            })
        })
        .await;
        let resolver = resolver(&[&answering, &failing], 1);
        let found = hosts(&resolver, "none.test").await;
        assert_eq!(found, Ok(vec!["none.test".to_string()]), "{failure:?}");
        let found = hosts(&resolver, "gone.test").await;
        assert_eq!(found, Err("5.1.2".to_string()), "{failure:?}");
    }
}

#[tokio::test]
async fn long_answers_come_over_tcp() {
    let stub = Stub::start(|_, _| {
        let hosts = (0..200).map(|n| Reply::mx(n, &format!("mail{n}.a-long-name.test")));
        Some(Reply {
            truncated: true,
            ..Reply::records(kind::MX, hosts)
        })
    })
    .await;
    let found = hosts(&resolver(&[&stub], 1), "big.test").await.unwrap();
    assert_eq!(found.len(), 200);
    assert_eq!(found[7], "mail7.a-long-name.test");
    let over_udp = stub.asked().into_iter().map(|(_, _, udp)| udp);
    assert_eq!(over_udp.collect::<Vec<_>>(), [true, false]);
}

#[tokio::test]
async fn answers_are_kept_and_failures_are_not() {
    let stub = Stub::start(|name, _| {
        Some(match name {
            "mx.test." => mx("mail.test"),
            "none.test." => absent(0, 60),
            "gone.test." => absent(Reply::NXDOMAIN, 60),
            // Kept for the least time there is, not asked for each message.
            "gone-zero.test." => absent(Reply::NXDOMAIN, 0),
            _ => Reply::code(Reply::SERVFAIL),
        })
    })
    .await;
    let resolver = resolver(&[&stub], 1);
    for (domain, kept) in [
        ("mx.test", true),
        ("none.test", true),
        ("gone.test", true),
        ("gone-zero.test", true),
        ("broken.test", false),
    ] {
        let mut asked = Vec::new();
        for _ in 0..3 {
            let _ = hosts(&resolver, domain).await;
            asked.push(stub.asked().len());
        }
        assert_eq!(asked[0] == asked[2], kept, "{domain}: {asked:?}");
    }
}

#[tokio::test]
async fn a_silent_server_is_asked_again_and_given_up_in_time() {
    let stub = Stub::start(|_, _| None).await;
    for attempts in [1, 3] {
        let resolver = resolver(&[&stub], attempts);
        let before = stub.asked().len();
        let started = Instant::now();
        assert_eq!(hosts(&resolver, "silent.test").await, Err(String::new()));
        let limit = TIMEOUT * (attempts as u32 + 1) + Duration::from_millis(500);
        assert!(started.elapsed() < limit, "{:?}", started.elapsed());
        assert!(stub.asked().len() - before > attempts);
    }
}

#[tokio::test]
async fn addresses_follow_aliases_and_international_names() {
    let stub = Stub::start(|name, record_type| {
        let address = |last| (kind::A, vec![192, 0, 2, last]);
        Some(match (name, record_type) {
            ("mail.alias.test.", kind::A) => alias("host.test", 0, Some(address(9))),
            ("mail.alias.test.", _) => alias("host.test", 0, None),
            ("mail.xn--strae-oqa.test.", kind::A) => Reply::records(kind::A, [address(7).1]),
            ("mail.xn--bcher-kva.test.", kind::A) => Reply::records(kind::A, [address(8).1]),
            _ => Reply::code(Reply::NXDOMAIN),
        })
    })
    .await;
    let resolver = resolver(&[&stub], 1);
    for (host, address) in [
        ("mail.alias.test", Some("192.0.2.9")),
        ("mail.bücher.test", Some("192.0.2.8")),
        ("MAIL.xn--bcher-kva.TEST", Some("192.0.2.8")),
        // Not "strasse", which is another name.
        ("mail.straße.test", Some("192.0.2.7")),
        ("nowhere.test", None),
    ] {
        let expected = address.map(|it| it.parse::<IpAddr>().unwrap());
        assert_eq!(
            host_addresses(&resolver, host).await.unwrap(),
            expected.into_iter().collect::<Vec<_>>(),
            "{host}"
        );
    }
    let before = stub.asked().len();
    for host in ["[192.0.2.1]", "a b.test", "x..test"] {
        assert!(host_addresses(&resolver, host).await.is_err(), "{host}");
    }
    assert_eq!(stub.asked().len(), before, "no such names are asked for");
}

#[tokio::test]
async fn policies_are_those_of_the_domain_itself() {
    let stub = Stub::start(|name, record_type| {
        assert_eq!(record_type, kind::TXT);
        let txt = |parts: &[&str]| Reply::records(kind::TXT, [Reply::txt(parts)]);
        Some(match name {
            "_mta-sts.good.test." => txt(&["v=STSv1; ", "id=2026;"]),
            "_smtp._tls.good.test." => txt(&["v=TLSRPTv1; ", "rua=mailto:tls@good.test"]),
            // A search domain in which every name exists.
            name if name.ends_with(".search.test.") => match name.starts_with("_mta-sts") {
                true => txt(&["v=STSv1; id=other"]),
                false => txt(&["v=TLSRPTv1; rua=mailto:other@search.test"]),
            },
            name if name.ends_with("broken.test.") => Reply::code(Reply::SERVFAIL),
            _ => Reply::code(Reply::NXDOMAIN),
        })
    })
    .await;
    let resolver = resolver(&[&stub], 1);
    for domain in ["good.test", "none.test", "broken.test"] {
        let own = domain == "good.test";
        let id = mta_sts_dns_id(&resolver, domain).await;
        assert_eq!(id.as_deref(), own.then_some("2026"), "{domain}");
        let reports = tls_report_recipients(&resolver, domain).await.mail;
        let expected = own.then_some("tls@good.test");
        assert_eq!(reports, expected.into_iter().collect::<Vec<_>>());
    }
}

/// A server of its own that nobody listens at.
fn closed() -> NameServerConfig {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    rmail_common::dns::server(address.ip(), address.port())
}

/// Has no records for any domain, and says so with an SOA record.
async fn knows_nothing(code: u8) -> Stub {
    Stub::start(move |_, _| Some(absent(code, 60))).await
}

/// An undefined code says nothing about addresses and policies either.
#[tokio::test]
async fn an_undefined_code_is_a_failure_for_every_lookup() {
    let stub = Stub::start(|_, _| Some(Reply::code(11))).await;
    let resolver = resolver(&[&stub], 1);
    assert!(host_addresses(&resolver, "mail.test").await.is_err());
    assert!(txt_records(&resolver, "a.test.").await.is_err());
    assert!(resolver.lookup_ip("mail.test.").await.is_err());
}

/// Most domains lack a policy, so nearly every message meets this.
#[tokio::test]
async fn a_server_that_is_gone_costs_one_wait_and_not_one_for_each_message() {
    let silent = Stub::start(|_, _| None).await;
    for code in [Reply::NXDOMAIN, 0] {
        let good = knows_nothing(code).await;
        for servers in [
            vec![silent.server(), good.server()],
            vec![good.server(), silent.server()],
            vec![closed(), good.server()],
            vec![good.server(), closed()],
            vec![silent.server(), closed(), good.server()],
            vec![silent.server(), silent.server(), good.server()],
            vec![good.server(), closed(), silent.server()],
        ] {
            let count = servers.len();
            let resolver = with_servers(servers, 1);
            let started = Instant::now();
            for message in 0..40 {
                let domain = format!("d{message}.test");
                assert_eq!(mta_sts_dns_id(&resolver, &domain).await, None);
            }
            // A wait for each would be 24 seconds.
            let time = started.elapsed();
            assert!(time < Duration::from_secs(12), "{count} {code}: {time:?}");
        }
    }
}

#[tokio::test]
async fn messages_that_ask_the_same_at_once_ask_it_together() {
    let silent = Stub::start(|_, _| None).await;
    let good = knows_nothing(0).await;
    let resolver = Arc::new(resolver(&[&good, &silent], 1));
    for _ in 0..3 {
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let resolver = resolver.clone();
            all.spawn(async move { hosts(&resolver, "a.test").await });
        }
        while let Some(found) = all.join_next().await {
            assert_eq!(found.unwrap(), Ok(vec!["a.test".to_string()]));
        }
        assert_eq!(good.asked().len(), 1);
    }
}

/// The first messages after the start get their answer too, wherever in the
/// list the one good server is.
#[tokio::test]
async fn servers_that_are_gone_do_not_make_the_first_mail_wait() {
    let silent = Stub::start(|_, _| None).await;
    let good = Stub::start(|name, _| {
        Some(match name {
            "gone.test." => absent(Reply::NXDOMAIN, 60),
            "none.test." => absent(0, 60),
            _ => mx("mail.test"),
        })
    })
    .await;
    for place in 0..3 {
        for (domain, expected) in [
            ("a.test", Ok("mail.test")),
            ("none.test", Ok("none.test")),
            ("gone.test", Err("5.1.2")),
        ] {
            let expected = expected.map(|host| vec![host.to_string()]);
            let before = good.asked().len();
            let mut servers = vec![silent.server(), closed()];
            servers.insert(place, good.server());
            let found = hosts(&with_servers(servers, 1), domain).await;
            assert_eq!(found, expected.map_err(String::from), "{place}");
            // The first try, and not one after others had theirs.
            assert_eq!(good.asked().len() - before, 1, "{place}");
        }
    }
}

#[tokio::test]
async fn messages_to_many_domains_at_once_wait_once() {
    let silent = Stub::start(|_, _| None).await;
    let good = knows_nothing(0).await;
    for servers in [[&good, &silent], [&silent, &good]] {
        let before = good.asked().len();
        let resolver = Arc::new(resolver(&servers, 1));
        let started = Instant::now();
        for _ in 0..3 {
            let mut all = tokio::task::JoinSet::new();
            for message in 0..100 {
                let (resolver, domain) = (resolver.clone(), format!("d{message}.test"));
                all.spawn(async move { (hosts(&resolver, &domain).await, domain) });
            }
            while let Some(found) = all.join_next().await {
                let (found, domain) = found.unwrap();
                assert_eq!(found, Ok(vec![domain]));
            }
            assert_eq!(good.asked().len() - before, 100);
        }
        // One after the other would be a minute.
        assert!(started.elapsed() < Duration::from_secs(12));
    }
}

#[tokio::test]
async fn a_server_that_is_back_is_heard_again() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let up = Arc::new(AtomicBool::new(false));
    let back = up.clone();
    let knows = Stub::start(move |name, _| {
        let policy = Reply::records(kind::TXT, [Reply::txt(&["v=STSv1; id=1"])]);
        let known = name.starts_with("_mta-sts.");
        let reply = if known { policy } else { Reply::default() };
        back.load(Ordering::SeqCst).then_some(reply)
    })
    .await;
    let resolver = resolver(&[&knows_nothing(Reply::NXDOMAIN).await, &knows], 1);
    assert_eq!(mta_sts_dns_id(&resolver, "a.test").await, None);
    up.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let mut asked = 0;
    while mta_sts_dns_id(&resolver, &format!("d{asked}.test"))
        .await
        .is_none()
    {
        assert!(started.elapsed() < Duration::from_secs(30));
        asked += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // What was thought not to be there is asked for again, too.
    while mta_sts_dns_id(&resolver, "d0.test").await.is_none() {
        assert!(started.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Mail is only returned when every server had its time.
#[tokio::test]
async fn a_server_that_was_silent_is_asked_before_mail_is_returned() {
    let knows = Stub::start(|_, record_type| match record_type {
        kind::MX => Some(mx("mail.test")),
        _ => None,
    })
    .await;
    let other = knows_nothing(Reply::NXDOMAIN).await;
    for servers in [[&knows, &other], [&other, &knows]] {
        let resolver = resolver(&servers, 1);
        for message in 0..5 {
            let domain = format!("d{message}.test");
            assert_eq!(mta_sts_dns_id(&resolver, &domain).await, None);
            let found = hosts(&resolver, &domain).await;
            assert_eq!(found, Ok(vec!["mail.test".to_string()]));
        }
    }
}

/// `options timeout:30 attempts:5`
#[tokio::test]
async fn long_times_in_the_configuration_do_not_hold_mail_up() {
    let silent = Stub::start(|_, _| None).await;
    let good = Stub::start(|name, _| {
        Some(match name.starts_with("_mta-sts.") {
            true => absent(Reply::NXDOMAIN, 60),
            false => mx("mail.test"),
        })
    })
    .await;
    let look = async |servers: Vec<NameServerConfig>| {
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_secs(30);
        options.attempts = 5;
        let config = ResolverConfig::from_parts(None, vec![], servers);
        let options = configure_resolver_options(options, false);
        let resolver = Resolver::new(config, options).unwrap();
        for domain in ["a.test", "b.test", "c.test"] {
            assert_eq!(mta_sts_dns_id(&resolver, domain).await, None);
            let found = hosts(&resolver, domain).await;
            assert_eq!(found, Ok(vec!["mail.test".to_string()]));
        }
    };
    let started = Instant::now();
    tokio::join!(
        look(vec![silent.server(), good.server()]),
        look(vec![good.server(), silent.server()]),
        look(vec![silent.server(), silent.server(), good.server()]),
    );
    let time = started.elapsed();
    assert!(time < Duration::from_secs(25), "{time:?}");
}
