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
    let cases: [(Step, State, &str, Change); 27] = [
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
            it.delivered = Ok(None);
        }),
        (Step::Test, State::Unknown, "inbound_reachable", |it, _| {
            it.inbound = Ok(None);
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
    let db = server.db();
    let seen = at_first(&server).revision;
    // Both looked at the same settings; the first one is faster.
    let change = |changes| guide::change(&db, Step::Filter, &changes, &[], seen).unwrap();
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
        guide::undo(&db, Step::Filter).unwrap(),
        Err(Refused::Outdated)
    );
}

#[test]
fn a_change_can_be_undone_once() {
    let server = Server::set_up();
    let db = server.db();
    let change = |changes: &BTreeMap<String, Value>| {
        let seen = at_first(&server).revision;
        guide::change(&db, Step::Filter, changes, &["x".into()], seen).unwrap()
    };
    assert_eq!(change(&enforce()), Ok(()));
    let undo = at_first(&server).steps[Step::Filter as usize].undo.clone();
    assert_eq!(undo.unwrap().before["global.enforce_dmarc"], Value::Null);
    let undone = guide::undo(&db, Step::Filter).unwrap().unwrap();
    assert_eq!(undone.dismissed, ["x"]);
    assert_eq!(server.gather().config.global.enforce_dmarc, None);
    assert_eq!(
        guide::undo(&db, Step::Filter).unwrap(),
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
