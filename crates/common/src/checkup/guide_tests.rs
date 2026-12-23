//! The setup guide: every step done and not done, what is stored about it and
//! what is not, and the presets of the services.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::guide::{self, Guide, Refused, State, Step};
use super::local::{CertificateFile, Local};
use super::outbound::Finding;
use super::presets::{Plan, Preset, plan, plans};
use super::probe::{Answer, Probes, Speaks};
use super::tests::{Server, healthy, probed, zone};
use super::*;
use crate::dnscheck::{Lookup, Status};

/// The guide on the healthy server after `change`.
async fn after(change: impl FnOnce(&mut Local, &mut Probes)) -> Guide {
    let mut local = healthy();
    let mut probes = probed(&local, &zone(&local)).await;
    change(&mut local, &mut probes);
    guide::evaluate(&local, &evaluate(&local, Some(&probes)))
}

fn state(guide: &Guide, step: Step) -> State {
    guide.steps[step as usize].state
}

/// As the console has it before anyone asked DNS.
fn at_first(server: &Server) -> Guide {
    let local = server.gather();
    let probes = Probes::without_names(&local, probe::Ports::default());
    guide::evaluate(&local, &evaluate(&local, Some(&probes)))
}

#[tokio::test]
async fn a_server_that_is_set_up_has_every_step_done() {
    let guide = after(|_, _| ()).await;
    for (step, at) in Step::ALL.into_iter().zip(&guide.steps) {
        assert_eq!((at.step, at.state), (step, State::Done), "{at:?}");
        assert!(at.holding.is_none() && at.waiting_for.is_none());
        assert!(!at.checks.is_empty(), "{step:?} has nothing to show");
    }
    assert!(guide.finished && !guide.offered && guide.next.is_none());
}

/// One way at least in which each step is not done, and that it is the only
/// one then.
#[tokio::test]
async fn a_step_is_open_when_its_checks_say_so() {
    type Change = fn(&mut Local, &mut Probes);
    let cases: [(Step, State, &str, Change); 28] = [
        (Step::TwoFactor, State::Open, "admin_two_factor", |it, _| {
            it.admin_two_factor = Ok(false);
        }),
        (Step::TwoFactor, State::Open, "admin_two_factor", |it, _| {
            it.config.global.web_admin_user = None;
        }),
        (
            Step::TwoFactor,
            State::Unknown,
            "admin_two_factor",
            |it, _| {
                it.admin_two_factor = Err("locked".into());
            },
        ),
        (Step::Name, State::Open, "host_name", |_, it| {
            it.host.addresses = Lookup::Missing;
        }),
        (Step::Name, State::Open, "reverse_dns", |_, it| {
            it.reverse[0].1.status = Status::Missing;
        }),
        (Step::Name, State::Open, "outbound_port25", |it, _| {
            it.outbound.as_mut().unwrap().port25 = Finding::Bad("Closed.".into());
        }),
        (Step::Name, State::Open, "blocklists", |it, _| {
            it.outbound.as_mut().unwrap().blocklists = Finding::Bad("Listed.".into());
        }),
        (Step::Name, State::Unknown, "outbound_port25", |it, _| {
            it.outbound = None;
        }),
        (Step::Services, State::Open, "listener_smtp", |it, _| {
            it.config.global.listeners.smtp = Some(vec!["127.0.0.1:25".into()]);
        }),
        (
            Step::Services,
            State::Open,
            "listener_submission",
            |it, _| {
                it.config.global.listeners.smtps = None;
            },
        ),
        (Step::Services, State::Open, "listener_imap", |it, _| {
            it.config.global.listeners.imaps = Some(vec![]);
        }),
        (Step::Services, State::Open, "listener_smtp", |_, it| {
            for (listener, answer) in &mut it.ports.listeners {
                if listener.kind == "smtp" {
                    *answer = Answer::Refused("refused".into());
                }
            }
        }),
        (Step::Certificate, State::Open, "certificate", |it, _| {
            it.certificate.file = CertificateFile::None;
        }),
        (
            Step::Certificate,
            State::Open,
            "certificate_renewal",
            |it, _| {
                it.renewal.as_mut().unwrap().failures = 2;
            },
        ),
        (
            Step::Domain,
            State::Open,
            "postmaster:example.com",
            |it, _| {
                let accounts = it.accounts.as_mut().unwrap();
                accounts.addresses.remove("abuse@example.com");
            },
        ),
        (Step::Dns, State::Open, "mx:example.com", |_, it| {
            missing(it, |record| record.kind == "MX");
        }),
        (Step::Dns, State::Open, "spf:example.com", |_, it| {
            missing(it, |record| record.value.starts_with("v=spf1"));
        }),
        (Step::Dns, State::Open, "dkim:example.com", |_, it| {
            missing(it, |record| record.name.contains("_domainkey"));
        }),
        (Step::Dns, State::Open, "dmarc:example.com", |_, it| {
            missing(it, |record| record.name.starts_with("_dmarc"));
        }),
        (Step::Dns, State::Unknown, "mx:example.com", |_, it| {
            it.domains.clear();
        }),
        (Step::Filter, State::Open, "spam_filter", |it, _| {
            it.config.security.rspamd_enabled = false;
        }),
        (Step::Filter, State::Open, "dmarc_enforcement", |it, _| {
            it.config.global.enforce_dmarc = None;
        }),
        (Step::Filter, State::Open, "sender_alignment", |it, _| {
            it.config.security.submission_require_from_alignment = false;
        }),
        (Step::Filter, State::Open, "sending_limits", |it, _| {
            it.config.security.submission_max_messages_per_user_per_day = 0;
        }),
        (Step::Backup, State::Open, "backup", |it, _| {
            it.backups.as_mut().unwrap().local = None;
        }),
        (Step::Test, State::Unknown, "outbound_delivered", |it, _| {
            it.delivered = Ok(last(None, None));
        }),
        (Step::Test, State::Unknown, "inbound_received", |it, _| {
            it.received = Ok(last(None, None));
        }),
        (Step::Backup, State::Open, "backup", |it, _| {
            it.backups.as_mut().unwrap().nightly = false;
        }),
    ];
    for (step, expected, check, change) in cases {
        let guide = after(change).await;
        for it in &guide.steps {
            let wanted = if it.step == step {
                expected
            } else {
                State::Done
            };
            assert_eq!(it.state, wanted, "{check}: {it:?}");
        }
        assert_eq!(guide.next, Some(step), "{check}");
        assert!(!guide.finished);
        let holding = guide.steps[step as usize].holding.as_ref().unwrap();
        assert_eq!(holding.id, check);
    }
}

fn missing(probes: &mut Probes, which: fn(&crate::dnscheck::RecordCheck) -> bool) {
    for record in &mut probes.domains.get_mut("example.com").unwrap().records {
        if which(record) {
            record.status = Status::Missing;
            record.published.clear();
        }
    }
}

/// Without a key both steps are open: there is a key to make, and then a
/// record for it.
#[tokio::test]
async fn a_key_is_one_step_and_its_record_another() {
    let guide = after(|local, probes| {
        let domain = &mut local.domains.as_mut().unwrap()[0];
        domain.dkim_keys = 0;
        domain.records.retain(|it| !it.name.contains("_domainkey"));
        let probe = probes.domains.get_mut("example.com").unwrap();
        probe.records.retain(|it| !it.name.contains("_domainkey"));
    })
    .await;
    assert_eq!(state(&guide, Step::Dkim), State::Open);
    assert_eq!(state(&guide, Step::Dns), State::Open);
    assert_eq!(guide.next, Some(Step::Dkim));
}

/// The ports that need a certificate open with the next step, which is no
/// reason to stay at this one.
#[tokio::test]
async fn ports_that_wait_for_the_certificate_do_not_hold_up_the_services() {
    let guide = after(|local, probes| {
        local.certificate.file = CertificateFile::None;
        for (listener, answer) in &mut probes.ports.listeners {
            if listener.speaks == Speaks::Tls && listener.service != "webmail" {
                *answer = Answer::Refused("refused".into());
            }
        }
    })
    .await;
    assert_eq!(state(&guide, Step::Services), State::Done);
    assert_eq!(state(&guide, Step::Certificate), State::Open);
}

/// What cannot be read, or was not read to its end, never makes a step done
/// that would not be, and never one that depends on it.
#[tokio::test]
async fn a_step_is_not_done_when_there_is_no_telling() {
    type Change = fn(&mut Local, String);
    // Cut short somewhere in the middle, where that is something else.
    const PART: Option<i64> = Some(tests::NOW - 7200);
    let facts: [(&str, &[Step], Change); 28] = [
        ("settings", &[], |it, why| it.settings = Err(why)),
        ("database", &[], |it, why| it.database = Err(why)),
        ("dismissed", &[], |it, why| it.dismissed = Err(why)),
        (
            "domains",
            &[Step::Domain, Step::Dkim, Step::Dns],
            |it, why| it.domains = Err(why),
        ),
        ("services", &[Step::Services], |it, why| {
            it.services = Err(why)
        }),
        ("renewal", &[], |it, why| it.renewal = Err(why)),
        ("accounts", &[Step::Domain], |it, why| {
            it.accounts = Err(why)
        }),
        ("two-factor", &[Step::TwoFactor], |it, why| {
            it.admin_two_factor = Err(why)
        }),
        ("smarthost", &[Step::Name, Step::Dns], |it, why| {
            it.smarthost = Err(why)
        }),
        ("refusals", &[], |it, why| it.refusals = Err(why)),
        ("reports", &[], |it, why| it.dmarc_reports = Err(why)),
        ("complaints", &[], |it, why| {
            it.unrecorded_feedback = Err(why)
        }),
        ("backups", &[Step::Backup], |it, why| it.backups = Err(why)),
        ("disks", &[], |it, why| it.disks = vec![Err(why)]),
        ("files", &[], |it, why| it.files = Err(why)),
        ("queue", &[], |it, why| it.queue = Err(why)),
        ("inbound", &[], |it, why| it.inbound = Err(why)),
        ("received", &[Step::Test], |it, why| it.received = Err(why)),
        ("delivered", &[Step::Test], |it, why| {
            it.delivered = Err(why)
        }),
        ("part of received", &[Step::Test], |it, _| {
            (it.received, it.history_from) = (Ok(last(None, PART)), PART);
        }),
        ("part of delivered", &[Step::Test], |it, _| {
            it.delivered = Ok(last(None, PART));
        }),
        ("part of the connections", &[], |it, _| {
            (it.inbound, it.history_from) = (Ok(None), PART);
        }),
        ("part of the queue", &[], |it, _| {
            it.queue.as_mut().unwrap().partly = Some(local::Cut::Time);
        }),
        ("part of the files", &[], |it, _| {
            it.files.as_mut().unwrap().partly = Some(local::Cut::Time);
        }),
        ("part of the sizes", &[], |it, _| {
            it.accounts.as_mut().unwrap().not_measured = 5;
        }),
        ("part of the database", &[], |it, _| {
            it.database.as_mut().unwrap().left = 5;
        }),
        ("guide", &[], |it, why| it.guide = Err(why)),
        ("certificate", &[Step::Certificate], |it, why| {
            it.certificate.file = CertificateFile::Unreadable(why);
        }),
    ];
    let (server, mut fresh) = fresh();
    fresh.guide = server.gather().guide;
    let of = |local: &Local| {
        let probes = Probes::without_names(local, probe::Ports::default());
        guide::evaluate(local, &evaluate(local, Some(&probes)))
    };
    let first = of(&fresh);
    let reasons = ["damaged", deadline::TOO_LONG, deadline::LOCKED];
    for ((fact, steps, change), why) in facts
        .into_iter()
        .flat_map(|it| reasons.map(|why| (it, why)))
    {
        let guide = after(|local, _| change(local, why.to_string())).await;
        for step in Step::ALL {
            let done = state(&guide, step) == State::Done;
            let named = steps.contains(&step);
            assert_eq!(
                done, !named,
                "{fact}, {why}: {:?}",
                guide.steps[step as usize]
            );
        }

        let mut local = fresh.clone();
        change(&mut local, why.to_string());
        let guide = of(&local);
        assert!(guide.offered && !guide.finished, "{fact}, {why}");
        for (before, after) in first.steps.iter().zip(&guide.steps) {
            assert!(
                after.state != State::Done || before.state == State::Done,
                "{fact}, {why}: {after:?}"
            );
        }
    }
}

fn last(at: Option<i64>, from: Option<i64>) -> local::Last {
    local::Last {
        at,
        from,
        begins: None,
    }
}

/// Where there is never time for all of the record, what was once seen of it
/// counts, and so does what is old: the step is about whether it can work.
#[tokio::test]
async fn a_message_that_passed_long_ago_keeps_the_step() {
    let guide = after(|local, _| {
        let long_ago = Some(local.now - 40 * 86_400);
        local.received = Ok(last(long_ago, Some(local.now - 60)));
        local.delivered = Ok(last(long_ago, Some(local.now - 60)));
    })
    .await;
    let step = &guide.steps[Step::Test as usize];
    assert_eq!(step.state, State::Done);
    for check in &step.checks {
        assert_eq!(check.result, Outcome::NotChecked, "{check:?}");
        assert!(check.detail.contains("40 days ago"), "{check:?}");
    }
}

/// The number that is suggested needs a day of history; the step does not.
#[tokio::test]
async fn limits_can_be_set_without_any_history() {
    for unread in [true, false] {
        let with = |limit: usize| {
            move |local: &mut Local, _: &mut Probes| {
                if unread {
                    local.inbound = Err(deadline::TOO_LONG.into());
                } else {
                    local.history_from = Some(local.now - 60);
                }
                let security = &mut local.config.security;
                security.submission_max_messages_per_domain_per_hour = 0;
                security.submission_max_messages_per_user_per_day = limit;
            }
        };
        let guide = after(with(0)).await;
        assert_eq!(state(&guide, Step::Filter), State::Open);
        assert_eq!(state(&after(with(500)).await, Step::Filter), State::Done);
    }
}

/// Not read, it must not look put away: the console would ask others.
#[tokio::test]
async fn a_guide_whose_notes_cannot_be_read_is_still_offered() {
    let guide = after(|local, _| {
        local.guide = Err("interrupted".into());
        local.admin_two_factor = Ok(false);
    })
    .await;
    assert!(guide.offered && !guide.put_away);
}

/// Without a domain nothing is asked again by itself, and with one the
/// console may have been off. What worked is not undone by that alone.
#[tokio::test]
async fn an_old_test_keeps_the_step_and_says_how_old_it_is() {
    let guide = after(|local, _| local.outbound.as_mut().unwrap().at -= 5 * 86_400).await;
    let step = &guide.steps[Step::Name as usize];
    assert_eq!(step.state, State::Done);
    let port = step.checks.iter().find(|it| it.id == "outbound_port25");
    let port = port.unwrap();
    assert_eq!(port.result, Outcome::NotChecked);
    assert!(port.detail.contains("last tested 5 days ago"), "{port:?}");

    let guide = after(|local, _| {
        let seen = local.outbound.as_mut().unwrap();
        (seen.at, seen.port25) = (seen.at - 5 * 86_400, Finding::Bad("Closed.".into()));
    })
    .await;
    assert_eq!(state(&guide, Step::Name), State::Unknown);
}

#[tokio::test]
async fn trouble_that_belongs_to_no_step_is_named_beside_them() {
    assert!(after(|_, _| ()).await.besides.is_empty());
    let guide = after(|local, _| local.admin_two_factor = Ok(false)).await;
    assert!(guide.besides.is_empty(), "{:?}", guide.besides);
    let guide = after(|local, _| {
        for disk in local.disks.iter_mut().flatten() {
            disk.free = 0;
        }
    })
    .await;
    let named = guide.besides.iter().map(|it| it.id.as_str());
    assert_eq!(named.collect::<Vec<_>>(), ["disk_space"]);
    assert!(guide.finished);
}

/// Advice may stay in some steps, and has to be decided on in others.
#[tokio::test]
async fn advice_that_was_dismissed_is_decided() {
    let guide = after(|local, _| {
        local.config.global.enforce_dmarc = None;
        local.dismissed = Ok([("dmarc_enforcement".into(), Default::default())].into());
    })
    .await;
    assert_eq!(state(&guide, Step::Filter), State::Done);
}

#[test]
fn a_fresh_server_begins_at_the_beginning() {
    let server = Server::new();
    crate::db::init_db(server.db()).unwrap();
    crate::settings::open(server.db()).unwrap();
    for _ in 0..2 {
        // Before the console of this version ran, and after.
        let guide = at_first(&server);
        assert!(guide.offered && !guide.put_away && !guide.finished);
        assert_eq!(guide.next, Some(Step::TwoFactor));
        for step in [Step::Dkim, Step::Dns, Step::Test] {
            let at = &guide.steps[step as usize];
            assert_eq!(
                (at.state, at.waiting_for),
                (State::Waiting, Some(Step::Domain))
            );
        }
        guide::start(&server.db()).unwrap();
    }
    // Setting it up does not put it away.
    server.sql("INSERT INTO mailboxes (address) VALUES ('alice@example.com')");
    guide::start(&server.db()).unwrap();
    assert!(at_first(&server).offered);
}

/// A database of an earlier version has no such table. Whoever uses that
/// server already is not sent through the guide.
#[test]
fn a_server_that_is_in_use_only_has_it_available() {
    for sql in [
        "INSERT INTO mailboxes (address) VALUES ('alice@example.com')",
        "INSERT INTO aliases (address, targets) VALUES ('info@example.com', '[]')",
        "INSERT INTO catchalls (domain, target) VALUES ('example.com', 'a@example.net')",
        // It passes mail on for others, and keeps none.
        "INSERT INTO transport_routes (domain, kind, host, port, updated_at) VALUES
         ('example.com', 'relay', 'mx.example.net', 25, 1)",
    ] {
        let server = Server::new();
        crate::db::init_db(server.db()).unwrap();
        crate::settings::open(server.db()).unwrap();
        server.sql(sql);
        server.sql("DROP TABLE IF EXISTS setup_guide");
        let before = at_first(&server);
        assert!(!before.offered && before.put_away, "{sql}");
        guide::start(&server.db()).unwrap();
        guide::start(&server.db()).unwrap();
        let after = at_first(&server);
        assert!(!after.offered && after.put_away, "{sql}");
        assert_eq!(before.steps, after.steps);
        // It can be had, and then stays.
        guide::put_away(&server.db(), false).unwrap();
        guide::start(&server.db()).unwrap();
        assert!(at_first(&server).offered);
    }
}

#[test]
fn a_skipped_step_stays_visible_until_it_is_done() {
    let server = Server::set_up();
    guide::skip(&server.db(), Step::Dkim, true).unwrap();
    guide::skip(&server.db(), Step::Filter, true).unwrap();
    let guide = at_first(&server);
    // It has a key, so there is nothing that was left out.
    assert_eq!(state(&guide, Step::Dkim), State::Done);
    assert_eq!(state(&guide, Step::Filter), State::Skipped);
    guide::skip(&server.db(), Step::Filter, false).unwrap();
    assert_eq!(state(&at_first(&server), Step::Filter), State::Open);
    for step in Step::ALL {
        guide::skip(&server.db(), step, true).unwrap();
    }
    let guide = at_first(&server);
    assert!(guide.finished && !guide.offered && guide.next.is_none());
}

fn enforce() -> BTreeMap<String, Value> {
    [("global.enforce_dmarc".to_string(), json!(true))].into()
}

#[test]
fn two_administrators_do_not_overwrite_each_other() {
    let server = Server::set_up();
    let seen = at_first(&server).revision;
    // Both looked at the same settings; the first one is faster.
    let change =
        |changes| guide::change(&server.gather(), Step::Filter, &changes, &[], seen).unwrap();
    let greylist = [("security.greylist_enabled".to_string(), json!(true))].into();
    assert_eq!(change(greylist), Ok(()));
    assert_eq!(change(enforce()), Err(Refused::Outdated));
    let local = server.gather();
    assert!(local.config.security.greylist_enabled);
    assert_eq!(local.config.global.enforce_dmarc, None);

    // One that puts it back to before does not take the other's change along.
    server.set(&[("security.greylist_enabled", json!(false))]);
    assert!(
        at_first(&server).steps[Step::Filter as usize]
            .undo
            .is_none()
    );
    assert_eq!(
        guide::undo(&server.gather(), Step::Filter).unwrap(),
        Err(Refused::Outdated)
    );
}

#[test]
fn a_change_can_be_undone_once() {
    let server = Server::set_up();
    let change = |changes: &BTreeMap<String, Value>| {
        let seen = at_first(&server).revision;
        guide::change(&server.gather(), Step::Filter, changes, &["x".into()], seen).unwrap()
    };
    assert_eq!(change(&enforce()), Ok(()));
    let undo = at_first(&server).steps[Step::Filter as usize].undo.clone();
    assert_eq!(undo.unwrap().before["global.enforce_dmarc"], Value::Null);
    let undone = guide::undo(&server.gather(), Step::Filter)
        .unwrap()
        .unwrap();
    assert_eq!(undone.dismissed, ["x"]);
    assert_eq!(server.gather().config.global.enforce_dmarc, None);
    assert_eq!(
        guide::undo(&server.gather(), Step::Filter).unwrap(),
        Err(Refused::Outdated)
    );

    // A value that makes no sense changes nothing and leaves no way back.
    let nonsense = [("security.dnsbl_zones".to_string(), json!(7))].into();
    assert!(matches!(change(&nonsense), Err(Refused::Invalid(_))));
    assert!(
        at_first(&server).steps[Step::Filter as usize]
            .undo
            .is_none()
    );
}

/// What was free then may be taken now, by the console above all.
#[test]
fn addresses_that_are_taken_by_now_are_not_given_back() {
    let server = Server::set_up();
    let mut seen = server.gather();
    // Whatever runs on this machine.
    seen.others_listening = Vec::new();
    let changes = plan(&seen, Preset::Webmail).changes;
    let revision = at_first(&server).revision;
    guide::change(&seen, Step::Services, &changes, &[], revision)
        .unwrap()
        .unwrap();
    let undo = |change: fn(&mut Local)| {
        let mut local = server.gather();
        local.others_listening = Vec::new();
        change(&mut local);
        guide::undo(&local, Step::Services).unwrap()
    };
    // Webmail is here without being set, and the console moved in meanwhile.
    server.set(&[("global.listeners.admin", json!(["127.0.0.1:8081"]))]);
    let Err(Refused::Unusable(why)) = undo(|_| ()) else {
        panic!("the console would be gone");
    };
    assert!(why.contains("127.0.0.1:8081") && why.contains("this console"));
    // One for every IPv6 address may take those over IPv4 as well.
    let both = "global.tcp_listener.ipv6_only";
    for console in ["[::]:8081", "[::ffff:127.0.0.1]:8081"] {
        server.set(&[
            (both, json!(false)),
            ("global.listeners.admin", json!([console])),
        ]);
        let Err(Refused::Unusable(why)) = undo(|_| ()) else {
            panic!("the console would be gone from {console}");
        };
        assert!(why.contains(console) && why.contains("webmail"), "{why}");
    }
    server.set(&[(both, Value::Null), ("global.listeners.admin", Value::Null)]);

    for (other, name) in [("0.0.0.0:143", "imapd"), ("[::]:143", "imapd")] {
        let mut local = server.gather();
        local.others_listening = vec![other.parse().unwrap()];
        let Err(Refused::Unusable(why)) = guide::undo(&local, Step::Services).unwrap() else {
            panic!("{other}");
        };
        assert!(why.contains(other) && why.contains(name), "{why}");
    }
    server.set(&[("global.listeners.pop3", json!(["0.0.0.0:143"]))]);
    assert!(matches!(undo(|_| ()), Err(Refused::Unusable(_))));
    server.set(&[("global.listeners.pop3", Value::Null)]);

    // Somebody was faster than the look at the server.
    let old = server.gather();
    server.set(&[("security.greylist_enabled", json!(true))]);
    assert_eq!(
        guide::undo(&old, Step::Services).unwrap(),
        Err(Refused::Outdated)
    );
    // Nothing of all that was changed, and now it goes through.
    assert!(undo(|_| ()).is_ok());
}

#[test]
fn the_name_of_the_server_is_taken_as_people_type_it() {
    for (typed, name) in [
        ("mail.example.com", "mail.example.com"),
        (" Mail.Example.com. ", "mail.example.com"),
        ("mail.b\u{fc}cher.example", "mail.xn--bcher-kva.example"),
    ] {
        assert_eq!(guide::server_name(typed).unwrap(), name);
    }
    for (typed, why) in [
        ("", "Enter a name"),
        (".", "Enter a name"),
        ("203.0.113.10", "is an address"),
        ("203.0.113.10:25", "is an address"),
        ("2001:db8::1", "is an address"),
        ("[2001:db8::1]", "is an address"),
        ("https://mail.example.com", "without https://"),
        ("mail.example.com/x", "without https://"),
        ("mail.example.com:443", "without a port"),
        ("me@example.com", "mail address"),
        ("ma il.example.com", "space"),
        ("mail_1.example.com", "underscore"),
        ("mail..example.com", "dot too many"),
        ("mail.example.com..", "dot too many"),
        ("mail", "full name"),
        ("-mail.example.com", "hyphen"),
        ("mail.example.com;x", "Only letters"),
    ] {
        let refused = guide::server_name(typed).unwrap_err();
        assert!(refused.contains(why), "{typed}: {refused}");
        assert!(refused.ends_with('.'));
    }
    let long = guide::server_name(&format!("{}.example.com", "x".repeat(64)));
    assert!(long.unwrap_err().contains("too long"));
}

/// The console is restarted by the guide itself, which is no reason to ask
/// DNS the same again.
#[tokio::test]
async fn what_dns_said_is_known_after_a_restart() {
    let server = Server::set_up();
    let mut local = server.gather();
    assert!(Probes::load_names(&local).is_none());
    let probes = probed(&local, &zone(&local)).await;
    probes.save_names(&server.mail_root()).unwrap();
    local.now = probes.at + 3 * 3600;
    let kept = Probes::load_names(&local).unwrap();
    assert!(kept.names_apply(&local) && kept.asked);
    let of = |probes: &Probes| {
        let probes = probes.that_apply(&local, probe::Ports::default());
        evaluate(&local, Some(&probes))
    };
    assert_eq!(of(&kept), of(&probes));
    assert_eq!(of(&kept).looked_up_at, Some(probes.at));

    // About another name of the server it says nothing, and about a domain
    // whose records are others by now nothing either.
    server.set(&[("global.hostname", json!("mx.example.com"))]);
    let renamed = server.gather();
    let kept = Probes::load_names(&renamed).unwrap();
    assert!(kept.domains.is_empty());
    let kept = kept.that_apply(&renamed, probe::Ports::default());
    assert!(!kept.asked);

    let file = server.mail_root().join("run/names.json");
    std::fs::write(&file, "{\"at\":1,").unwrap();
    assert!(Probes::load_names(&local).is_none());
}

/// Nothing in here opens the server to others, lets passwords through in the
/// clear or cuts off the console.
#[test]
fn a_step_only_changes_its_own_settings() {
    for step in Step::ALL {
        for key in step.settings() {
            assert!(crate::settings::spec_for(key).is_some(), "{key}");
            assert!(!key.contains("listeners") && !key.contains("tls"), "{key}");
            guide::allowed(step, &[(key.to_string(), Value::Null)].into()).unwrap();
        }
        for key in [
            "global.listeners.admin",
            "global.tls.web_http_only",
            "security.proxy_protocol_trusted_networks",
            "acme.directory_url",
            "global.mail_root",
        ] {
            let error = guide::allowed(step, &[(key.to_string(), Value::Null)].into());
            assert!(error.is_err(), "{key}");
        }
        assert!(guide::allowed(step, &BTreeMap::new()).is_err());
    }
}

// ---------------------------------------------------------------------------
// Presets

/// As installed, on a machine with IPv6 and nothing else on it.
fn fresh() -> (Server, Local) {
    let server = Server::new();
    crate::db::init_db(server.db()).unwrap();
    crate::settings::open(server.db()).unwrap();
    let mut local = server.gather();
    local.ipv6 = true;
    local.others_listening = Vec::new();
    (server, local)
}

fn apply(local: &mut Local, plan: &Plan) {
    let listeners = &mut local.config.global.listeners;
    for (key, value) in &plan.changes {
        let value = serde_json::from_value(value.clone()).unwrap();
        *match key.as_str() {
            "global.listeners.smtp" => &mut listeners.smtp,
            "global.listeners.submission" => &mut listeners.submission,
            "global.listeners.smtps" => &mut listeners.smtps,
            "global.listeners.imap" => &mut listeners.imap,
            "global.listeners.imaps" => &mut listeners.imaps,
            "global.listeners.pop3s" => &mut listeners.pop3s,
            "global.listeners.webmail" => &mut listeners.webmail,
            "global.listeners.http" => &mut listeners.http,
            other => panic!("{other} is none of a preset's"),
        } = Some(value);
    }
}

#[test]
fn a_preset_opens_what_it_says_and_nothing_else() {
    for (preset, ports) in [
        (Preset::Apps, vec![25, 80, 443, 465, 993]),
        (Preset::Webmail, vec![25, 80, 443]),
        (
            Preset::OlderApps,
            vec![25, 80, 143, 443, 465, 587, 993, 995],
        ),
    ] {
        let (server, mut local) = fresh();
        let plan = plan(&local, preset);
        let named = plan.ports.iter().map(|it| it.port).collect::<Vec<_>>();
        assert_eq!(named, ports, "{preset:?}");
        assert!(plan.left_out.is_empty(), "{plan:?}");
        // IMAP is open as installed.
        let closed = plan.closes.iter().map(|it| it.port).collect::<Vec<_>>();
        let older = preset == Preset::OlderApps;
        assert_eq!(closed, if older { vec![] } else { vec![143] });
        assert_eq!(
            plan.changes["global.listeners.smtp"],
            json!(["0.0.0.0:25", "[::]:25"])
        );
        // Webmail hands in what people send there.
        let submission = &plan.changes["global.listeners.submission"];
        let submission: Vec<String> = serde_json::from_value(submission.clone()).unwrap();
        crate::local_submit::local_submission_address(&submission).unwrap();

        // The settings take it as it is, and then there is nothing left to do.
        let changes = plan
            .changes
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect::<Vec<_>>();
        server.set(&changes);
        apply(&mut local, &plan);
        for again in plans(&local) {
            assert_eq!(
                again.changes.is_empty(),
                again.preset == preset,
                "{again:?}"
            );
        }
    }
}

/// Whichever port the console is on, it stays there and nothing else moves in.
#[test]
fn a_preset_never_takes_the_consoles_port() {
    for port in [8080, 443, 80, 25, 993] {
        for preset in [Preset::Apps, Preset::Webmail, Preset::OlderApps] {
            let (_server, mut local) = fresh();
            local.config.global.listeners.admin = Some(vec![format!("0.0.0.0:{port}")]);
            let plan = plan(&local, preset);
            assert!(!plan.changes.contains_key("global.listeners.admin"));
            let own = format!(":{port}");
            for (key, value) in &plan.changes {
                let taken = value.as_array().unwrap().iter();
                let mut taken = taken.filter(|it| it.as_str().unwrap().ends_with(&own));
                assert!(taken.next().is_none(), "{port}: {key} {value}");
            }
            let wanted = port != 8080 && !(preset == Preset::Webmail && port == 993);
            assert_eq!(plan.left_out.len(), usize::from(wanted), "{plan:?}");
            assert!(!plan.opens.contains(&port));
        }
    }
}

/// It may have the port on one address, and another service on a second.
#[test]
fn a_preset_does_not_spread_to_an_address_that_is_used() {
    for (webmail, admin, only) in [
        ("10.0.0.1:443", "127.0.0.1:443", true),
        ("[2001:db8::1]:443", "127.0.0.1:443", false),
        ("[::1]:443", "127.0.0.1:443", false),
    ] {
        let (_server, mut local) = fresh();
        let global = &mut local.config.global;
        global.tcp_listener.ipv6_only = only;
        global.listeners.webmail = Some(vec![webmail.into()]);
        global.listeners.admin = Some(vec![admin.into()]);
        let plan = plan(&local, Preset::Webmail);
        assert!(!plan.changes.contains_key("global.listeners.webmail"));
        let [why] = plan.left_out.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(why.contains("443") && why.contains("this console"), "{why}");
    }
}

/// Whatever was worked out, nothing is saved that takes the console away.
#[test]
fn saving_does_not_take_an_address_that_is_used() {
    let server = Server::set_up();
    let console = ("global.listeners.admin", json!(["[::]:8081"]));
    let elsewhere = ("global.listeners.webmail", json!(["127.0.0.1:8082"]));
    let one_for_both = ("global.tcp_listener.ipv6_only", json!(false));
    server.set(&[one_for_both, console, elsewhere]);
    let webmail = |at: &str| [("global.listeners.webmail".to_string(), json!([at]))].into();
    let mut local = server.gather();
    local.others_listening = Vec::new();
    let change = |changes: &BTreeMap<String, Value>| {
        let revision = at_first(&server).revision;
        guide::change(&local, Step::Services, changes, &[], revision).unwrap()
    };
    let before = at_first(&server).revision;
    let Err(Refused::Unusable(why)) = change(&webmail("127.0.0.1:8081")) else {
        panic!("the console would be gone");
    };
    assert!(why.contains("this console"), "{why}");
    assert_eq!(at_first(&server).revision, before);
    assert_eq!(change(&webmail("127.0.0.1:8083")), Ok(()));
}

#[test]
fn a_port_of_another_program_is_left_alone() {
    let (_server, mut local) = fresh();
    local.others_listening = vec!["0.0.0.0:443".parse().unwrap()];
    let plan = plan(&local, Preset::Apps);
    assert!(!plan.changes.contains_key("global.listeners.webmail"));
    assert_eq!(plan.opens, [25, 80, 465, 993]);
    let [why] = plan.left_out.as_slice() else {
        panic!("{plan:?}");
    };
    assert!(why.contains("0.0.0.0:443") && why.contains("sport = :443"));
}

/// Addresses that somebody chose stay, and what is closed is said.
#[test]
fn what_was_chosen_before_is_kept_or_named() {
    let (_server, mut local) = fresh();
    let listeners = &mut local.config.global.listeners;
    listeners.smtp = Some(vec!["0.0.0.0:25".into(), "10.0.0.1:2526".into()]);
    listeners.submission = Some(vec!["0.0.0.0:587".into()]);
    listeners.lmtp = Some(vec!["127.0.0.1:24".into()]);
    let apps = plan(&local, Preset::Apps);
    assert_eq!(
        apps.changes["global.listeners.smtp"],
        json!(["0.0.0.0:25", "[::]:25", "10.0.0.1:2526"])
    );
    let closed = apps.closes.iter().map(|it| it.port).collect::<Vec<_>>();
    assert_eq!(closed, [587, 143]);
    assert!(!apps.changes.contains_key("global.listeners.lmtp"));

    local.ipv6 = false;
    let without = plan(&local, Preset::Apps);
    assert_eq!(
        without.changes["global.listeners.imaps"],
        json!(["0.0.0.0:993"])
    );
}
