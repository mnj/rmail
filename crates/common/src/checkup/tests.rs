//! Every check with a server where it passes, one where it does not and one
//! where there is no telling, and what the module as a whole promises.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::access::{Found, ServiceUser};
use super::chain::Chain;
use super::deadline::Deadline;
use super::dismissed::Extent;
use super::local::{
    self, Accounts, Cut, Disk, Files, Last, Looked, Passed, Queue, Quota, Refusal, Renewal,
    Service, Sizes,
};
use super::outbound::{Finding, Observed};
use super::probe::{self, Answer, Policy, Web, look_up_with};
use super::*;
use crate::acme::cert::CertificateInfo;
use crate::backup_state;
use crate::config::ScannerFailureAction;
use crate::discovery::MtaStsMode;
use crate::dmarc_reports::{DomainSummary, FailingSource};
use crate::dnscheck::Lookup;
use crate::heartbeat::State;
use crate::test_support::Zone;

pub(super) const DOMAIN: &str = "example.com";
pub(super) const HOST: &str = "mail.example.com";
pub(super) const IP: &str = "93.184.215.14";
pub(super) const NOW: i64 = 1_800_000_000;
pub(super) const DAY: i64 = 86_400;

/// A server's directories, with a database in them.
pub(super) struct Server {
    pub(super) dir: tempfile::TempDir,
}

impl Server {
    pub(super) fn new() -> Self {
        let server = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(server.mail_root()).unwrap();
        std::fs::write(
            server.config(),
            format!(
                "[global]\nmail_root = {:?}\ndb_path = {:?}\n",
                server.mail_root(),
                server.db()
            ),
        )
        .unwrap();
        server
    }

    /// With an account and a signing key.
    pub(super) fn set_up() -> Self {
        let server = Self::new();
        crate::db::init_db(server.db()).unwrap();
        crate::settings::open(server.db()).unwrap();
        server.set(&[("global.hostname", serde_json::json!(HOST))]);
        server.sql(
            "INSERT INTO mailboxes (address, password_hash) VALUES
             ('alice@example.com', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA')",
        );
        crate::dkim::add_key(
            &server.db(),
            DOMAIN,
            "default",
            crate::dkim::Algorithm::Ed25519,
            None,
        )
        .unwrap();
        server
    }

    pub(super) fn mail_root(&self) -> PathBuf {
        self.dir.path().join("mail")
    }

    pub(super) fn db(&self) -> PathBuf {
        self.dir.path().join("rmail.db")
    }

    fn config(&self) -> String {
        self.dir
            .path()
            .join("config.toml")
            .to_string_lossy()
            .into_owned()
    }

    pub(super) fn set(&self, values: &[(&str, serde_json::Value)]) {
        let changes = values
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect();
        crate::settings::update(&mut crate::settings::open(self.db()).unwrap(), &changes).unwrap();
    }

    pub(super) fn sql(&self, statement: &str) {
        Connection::open(self.db())
            .unwrap()
            .execute_batch(statement)
            .unwrap();
    }

    pub(super) fn gather(&self) -> Local {
        Local::gather_by(&self.config(), &Deadline::far(), &Memory::default()).unwrap()
    }
}

fn service(name: &'static str) -> Service {
    Service {
        name,
        state: State::Running,
        last_seen: Some(NOW),
        required: name != "classifier",
        started: true,
        pending: Vec::new(),
        outdated: false,
        read_only: Some(Vec::new()),
    }
}

/// A server that every check is content with, as far as it says itself.
pub(super) fn healthy() -> Local {
    static SAMPLE: std::sync::OnceLock<Local> = std::sync::OnceLock::new();
    SAMPLE.get_or_init(sample).clone()
}

/// Something that happened then, in a record that goes back far enough.
fn seen(at: i64) -> Last {
    Last {
        at: Some(at),
        ..Last::default()
    }
}

fn sample() -> Local {
    let mut local = Server::set_up().gather();
    local.now = NOW;
    local.ipv6 = true;
    local.others_listening = Vec::new();
    local.still_listening = Vec::new();
    local.user = Ok(ServiceUser::made(990, "rmail", &[(990, "rmail")]));
    let global = &mut local.config.global;
    let everywhere = |port: u16| Some(vec![format!("0.0.0.0:{port}"), format!("[::]:{port}")]);
    global.listeners.smtp = everywhere(25);
    global.listeners.smtps = everywhere(465);
    global.listeners.imaps = everywhere(993);
    global.listeners.webmail = everywhere(443);
    global.web_admin_user = Some("admin".to_string());
    global.web_admin_password_hash = Some("$argon2id$".to_string());
    global.enforce_dmarc = Some(true);
    let security = &mut local.config.security;
    security.rspamd_enabled = true;
    security.submission_require_from_alignment = true;
    security.submission_max_messages_per_user_per_day = 500;
    security.mta_sts_mode = MtaStsMode::Enforce;
    local.config.acme.enabled = true;
    let upload = &mut local.config.backup_upload;
    upload.target = "sftp".to_string();
    upload.sftp_host = "backup.example.net".to_string();
    upload.sftp_user = "rmail".to_string();
    upload.sftp_key_path = "/etc/rmail/backup_key".to_string();
    upload.sftp_path = "rmail".to_string();

    local.config.alerts.enabled = true;
    local.config.alerts.email = vec!["admin@example.net".to_string()];

    let domain = &local.domains.as_ref().unwrap()[0];
    let mut records = crate::discovery::dns_records(
        DOMAIN,
        &crate::discovery::ServiceEndpoints::from_global(&local.config.global),
        MtaStsMode::Enforce,
        local.config.security.mta_sts_max_age_secs,
        "postmaster@example.com",
    );
    records.extend(
        domain
            .records
            .iter()
            .filter(|record| record.name.contains("_domainkey"))
            .cloned(),
    );
    local.domains = Ok(vec![local::Domain {
        name: DOMAIN.to_string(),
        records,
        dkim_keys: 1,
    }]);
    local.services = Ok(crate::settings::SERVICES
        .iter()
        .map(|name| service(name))
        .collect());
    local.certificate = local::Certificate {
        file: local::CertificateFile::Installed(CertificateInfo {
            subject: String::new(),
            names: vec![HOST.to_string(), "mta-sts.example.com".to_string()],
            issuer: "Let's Encrypt".to_string(),
            not_before: NOW - 10 * DAY,
            not_after: NOW + 80 * DAY,
            serial: String::new(),
            self_signed: false,
        }),
        der: b"certificate".to_vec(),
        key_error: None,
        key_path: "/etc/rmail/key.pem".into(),
        key_exposed: false,
        key_files: Found::made(&[("/etc/rmail/key.pem", 990, 990, 0o600, false)]),
        key_defect: None,
        chain: Chain::Complete,
    };
    local.renewal = Ok(Renewal {
        last_success: Some(NOW - 10 * DAY),
        failures: 0,
        error: None,
    });
    local.accounts = Ok(Accounts {
        addresses: ["alice", "postmaster", "abuse"]
            .map(|name| format!("{name}@{DOMAIN}"))
            .into(),
        ..Accounts::default()
    });
    local.admin_two_factor = Ok(true);
    let done = |place: &str| {
        Some(backup_state::Outcome {
            place: place.to_string(),
            last_success: Some(NOW - 3600),
            last_failure: None,
            ..Default::default()
        })
    };
    local.backups = Ok(local::Backups {
        local: done("/var/backups/rmail"),
        offsite: done("sftp://backup.example.net"),
        nightly: true,
    });
    local.disks = vec![Ok(Disk {
        holds: vec!["mail", "the database"],
        path: "/opt/rmail/mail".into(),
        free: 100 << 30,
        total: 200 << 30,
        free_inodes: Some(90),
    })];
    local.files = Ok(Files::default());
    local.queue = Ok(Queue::default());
    local.inbound = Ok(Some(NOW - 3600));
    local.history_begins = None;
    local.received = Ok(seen(NOW - 3600));
    local.delivered = Ok(seen(NOW - 3600));
    local.outbound = Some(Observed {
        at: NOW - 600,
        port25: Finding::Good(None),
        blocklists: Finding::Good(None),
        addresses: vec![IP.parse().unwrap()],
    });
    local.sending = Some(sending::Library {
        name: "OpenSSL 3.5.1".into(),
        knows_hybrid: true,
        offers_hybrid: true,
    });
    local
}

pub(super) fn zone(local: &Local) -> Zone {
    let zone = Zone::of(HOST, IP).publish(&local.domains.as_ref().unwrap()[0].records);
    zone.txt(
        "_dmarc.example.com",
        &["v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"],
    )
}

const POLICY: &str =
    "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmax_age: 604800\r\n";

/// How a service encrypts that shows `certificate`.
pub(super) fn encrypted(certificate: &[u8]) -> probe::Encryption {
    probe::Encryption {
        certificate: certificate.to_vec(),
        hybrid: true,
    }
}

/// What the network says about [`healthy`], with DNS as `zone` has it.
pub(super) async fn probed(local: &Local, zone: &Zone) -> Probes {
    // The ports of the sample are not there to be tried, and its policy is
    // not there to be fetched.
    let options = Options {
        domain: Some("no.such.domain".to_string()),
    };
    let mut probes = probe(zone, local, &options).await;
    for domain in local.domains.as_ref().unwrap() {
        let records =
            crate::dnscheck::check_domain(zone, &domain.name, &probes.host, &domain.records).await;
        let published = records
            .iter()
            .flat_map(|record| record.published.clone())
            .filter(|record| record.starts_with("v=spf1"))
            .collect::<Vec<_>>();
        let soon = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        probes.domains.insert(
            domain.name.clone(),
            probe::DomainProbe {
                records,
                policy: Some(Policy::Served(POLICY.to_string())),
                included: probe::included(zone, &published, soon).await,
            },
        );
    }
    let ip = IP.parse().unwrap();
    if matches!(local.smarthost, Ok(None)) {
        let reverse = crate::deliverability::check_reverse(zone, &probes.host, ip).await;
        probes.reverse = vec![(ip, reverse)];
    }
    probes.ports.listeners = probe::listeners(&local.config.global)
        .into_iter()
        .map(|listener| {
            let encryption = matches!(listener.speaks, probe::Speaks::Tls | probe::Speaks::Smtp)
                .then(|| encrypted(&local.certificate.der));
            (listener, Answer::Fine(encryption))
        })
        .collect();
    probes.ports.scanners = vec![("rspamd", Ok(()))];
    probes
}

/// The result of one check, `None` when it was not made.
pub(super) fn result(report: &Report, id: &str) -> Option<Outcome> {
    let mut found = report.checks.iter().filter(|check| check.id == id);
    let check = found.next()?;
    assert!(found.next().is_none(), "{id} is there twice");
    Some(check.result)
}

pub(super) fn detail<'a>(report: &'a Report, id: &str) -> &'a str {
    &report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("{id} was not checked"))
        .detail
}

/// The outcome of `id` on the healthy server after `change`.
async fn after(id: &str, change: impl FnOnce(&mut Local, &mut Probes)) -> Option<Outcome> {
    let mut local = healthy();
    let mut probes = probed(&local, &zone(&local)).await;
    change(&mut local, &mut probes);
    result(&evaluate(&local, Some(&probes)), id)
}

#[tokio::test]
async fn a_healthy_server_has_nothing_to_do() {
    let local = healthy();
    let report = evaluate(&local, Some(&probed(&local, &zone(&local)).await));
    let not_ok = report
        .checks
        .iter()
        .filter(|check| check.result != Outcome::Ok)
        .collect::<Vec<_>>();
    assert!(not_ok.is_empty(), "{not_ok:#?}");
    assert_eq!(report.exit_code(), 0);
    let ids = report
        .checks
        .iter()
        .map(|check| &check.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), report.checks.len(), "an id is there twice");
}

/// Ids are kept in monitoring and in the list of dismissed advice.
#[tokio::test]
async fn ids_do_not_change() {
    let local = healthy();
    let report = evaluate(&local, None);
    let mut ids = report
        .checks
        .iter()
        .map(|check| check.id.as_str())
        .collect::<Vec<_>>();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "admin_two_factor",
            "alerts",
            "autoconfig:example.com",
            "backup",
            "backup_offsite",
            "blocklists",
            "catchalls",
            "certificate",
            "certificate_in_use",
            "certificate_key",
            "certificate_renewal",
            "data_permissions",
            "data_readable",
            "disk_space",
            "dkim:example.com",
            "dmarc:example.com",
            "dmarc_enforcement",
            "dns_resolver",
            "domains",
            "host_name",
            "inbound_reachable",
            "inbound_received",
            "later_decryption",
            "listener_imap",
            "listener_smtp",
            "listener_submission",
            "listener_web",
            "message_size",
            "mta_sts:example.com",
            "mx:example.com",
            "outbound_delivered",
            "outbound_port25",
            "password_storage",
            "plaintext_sign_in",
            "postmaster:example.com",
            "queue",
            "reverse_dns",
            "sender_alignment",
            "sending_limits",
            "service_write_access",
            "services",
            "spam_filter",
            "spf:example.com",
            "tls_rpt:example.com",
            "trusted_proxies",
            "unused_app_passwords",
            "version",
        ]
    );
}

#[tokio::test]
async fn services_that_stopped_or_never_started_are_named() {
    let state = |name: &'static str, state: State| {
        move |local: &mut Local, _: &mut Probes| {
            let services = local.services.as_mut().unwrap();
            let service = services.iter_mut().find(|it| it.name == name).unwrap();
            service.state = state;
        }
    };
    use Outcome::*;
    assert_eq!(
        after("services", state("outbound", State::Stopped)).await,
        Some(Problem)
    );
    assert_eq!(
        after("services", state("outbound", State::Unknown)).await,
        Some(Warning)
    );
    // Nobody asked for it.
    assert_eq!(
        after("services", state("classifier", State::Stopped)).await,
        Some(Ok)
    );
    assert_eq!(
        after("services", |local, _| local.services = Err("locked".into())).await,
        Some(NotChecked)
    );
    // One that never reported and does not answer is down, and is named once.
    let mut local = healthy();
    let mut probes = probed(&local, &zone(&local)).await;
    state("imapd", State::Unknown)(&mut local, &mut probes);
    for (listener, answer) in &mut probes.ports.listeners {
        if listener.service == "imapd" {
            *answer = Answer::Refused("refused".into());
        }
    }
    let report = evaluate(&local, Some(&probes));
    assert_eq!(result(&report, "services"), Some(Problem));
    assert_eq!(result(&report, "listener_imap"), Some(NotChecked));
    assert!(detail(&report, "listener_imap").contains("Services"));
}

#[tokio::test]
async fn ports_have_to_answer_and_be_open_to_others() {
    use Outcome::*;
    let answer = |kind: &'static str, answer: Answer| {
        move |_: &mut Local, probes: &mut Probes| {
            for (listener, was) in &mut probes.ports.listeners {
                if listener.kind == kind {
                    *was = answer.clone();
                }
            }
        }
    };
    for (kind, id) in [
        ("smtp", "listener_smtp"),
        ("smtps", "listener_submission"),
        ("imaps", "listener_imap"),
        ("webmail", "listener_web"),
    ] {
        let refused = Answer::Refused("refused".into());
        assert_eq!(after(id, answer(kind, refused)).await, Some(Problem));
        let wrong = Answer::Wrong("it said \"hello\"".into());
        assert_eq!(after(id, answer(kind, wrong)).await, Some(Problem));
        // Not tried yet.
        assert_eq!(
            after(id, |_, probes| probes.ports.listeners.clear()).await,
            Some(NotChecked)
        );
        assert_eq!(result(&evaluate(&healthy(), None), id), Some(NotChecked));
    }
    let listen = |address: &'static str| {
        move |local: &mut Local, _: &mut Probes| {
            let listeners = &mut local.config.global.listeners;
            listeners.smtp = Some(vec![address.to_string()]);
            listeners.smtps = Some(vec![address.to_string()]);
            listeners.imap = Some(vec![address.to_string()]);
            listeners.imaps = None;
        }
    };
    let here = "127.0.0.1:2525";
    assert_eq!(after("listener_smtp", listen(here)).await, Some(Warning));
    // Somebody came in, so a router passes port 25 on to it.
    let mapped = listen("0.0.0.0:2525");
    assert_eq!(after("listener_smtp", &mapped).await, Some(Ok));
    let unheard = |local: &mut Local, probes: &mut Probes| {
        mapped(local, probes);
        local.inbound = Result::Ok(None);
    };
    assert_eq!(after("listener_smtp", unheard).await, Some(Warning));
    let proxied = |local: &mut Local, probes: &mut Probes| {
        listen(here)(local, probes);
        local.config.security.proxy_protocol_trusted_networks = vec!["127.0.0.1/32".into()];
    };
    assert_eq!(after("listener_smtp", proxied).await, Some(Ok));
    assert_eq!(
        after("listener_submission", listen(here)).await,
        Some(Advice)
    );
    assert_eq!(after("listener_imap", listen(here)).await, Some(Advice));
    assert_eq!(
        after("listener_imap", listen("0.0.0.0:143")).await,
        Some(Advice)
    );
    let other = |answer: Answer| {
        move |local: &mut Local, probes: &mut Probes| {
            let address = "[::]:995".to_string();
            local.config.global.listeners.pop3s = Some(vec![address]);
            let listener = probe::listeners(&local.config.global)
                .into_iter()
                .find(|listener| listener.kind == "pop3s")
                .unwrap();
            probes.ports.listeners.push((listener, answer));
        }
    };
    assert_eq!(
        after("listener_other", other(Answer::Fine(None))).await,
        Some(Ok)
    );
    assert_eq!(
        after("listener_other", other(Answer::Refused(String::new()))).await,
        Some(Problem)
    );
    assert_eq!(after("listener_other", |_, _| ()).await, None);
}

/// Not finding a delivery is no finding: a small server may be quiet.
#[tokio::test]
async fn a_message_that_another_server_took_shows_that_mail_leaves() {
    use Outcome::*;
    let id = "outbound_delivered";
    assert_eq!(after(id, |_, _| ()).await, Some(Ok));
    for nothing in [Result::Ok(Last::default()), Err("damaged".to_string())] {
        let found = after(id, |local, _| local.delivered = nothing).await;
        assert_eq!(found, Some(NotChecked));
    }

    let server = Server::set_up();
    assert_eq!(server.gather().delivered.unwrap().at, None);
    let now = local::unix_now();
    let tracking = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(tracking.parent().unwrap()).unwrap();
    let conn = Connection::open(tracking).unwrap();
    conn.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
             direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT)",
    )
    .unwrap();
    let add = |service: &str, phase: &str, at: i64| {
        conn.execute(
            "INSERT INTO events (timestamp_ms, service, direction, kind, phase)
             VALUES (?1, ?2, 'outbound', 'delivery', ?3)",
            rusqlite::params![at * 1000, service, phase],
        )
        .unwrap();
    };
    add("outbound", "delivered", now - 40 * DAY);
    add("outbound", "attempting", now - 5);
    add("smtpd", "delivered", now - 5);
    assert_eq!(server.gather().delivered.unwrap().at, None);
    add("outbound", "delivered", now - 60);
    add("outbound", "deferred", now - 5);
    assert_eq!(server.gather().delivered, Result::Ok(seen(now - 60)));
}

#[tokio::test]
async fn whether_port_25_is_reachable_is_only_known_from_who_came_in() {
    use Outcome::*;
    let id = "inbound_reachable";
    assert_eq!(after(id, |_, _| ()).await, Some(Ok));
    assert_eq!(
        after(id, |local, _| local.inbound = Result::Ok(None)).await,
        Some(NotChecked)
    );
    assert_eq!(
        after(id, |local, _| local.inbound = Err("locked".into())).await,
        Some(NotChecked)
    );
}

/// Somebody trying the port has not brought any mail.
#[tokio::test]
async fn only_a_message_shows_that_mail_comes_in() {
    use Outcome::*;
    let id = "inbound_received";
    assert_eq!(after(id, |_, _| ()).await, Some(Ok));
    for nothing in [Result::Ok(Last::default()), Err("damaged".to_string())] {
        let found = after(id, |local, _| local.received = nothing).await;
        assert_eq!(found, Some(NotChecked));
    }

    let server = Server::set_up();
    server.set(&[("global.listeners.smtp", serde_json::json!(["[::]:25"]))]);
    assert_eq!(server.gather().received.unwrap().at, None);
    let tracking = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(tracking.parent().unwrap()).unwrap();
    let conn = Connection::open(tracking).unwrap();
    conn.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
             direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT)",
    )
    .unwrap();
    let now = local::unix_now();
    let add = |kind: &str, phase: &str, peer: &str, port: u16| {
        conn.execute(
            "INSERT INTO events (timestamp_ms, service, direction, kind, phase, peer_addr, local_addr)
             VALUES (?1, 'smtpd', 'inbound', ?2, ?3, ?4, ?5)",
            rusqlite::params![(now - 60) * 1000, kind, phase, peer, format!("192.168.1.2:{port}")],
        )
        .unwrap();
    };
    add("connection", "opened", "8.8.8.8:4000", 25);
    add("message", "recipient_refused", "8.8.8.8:4000", 25);
    // Handed in by somebody's mail app, or by webmail.
    add("message", "accepted", "8.8.8.8:4000", 465);
    add("message", "accepted", "127.0.0.1:4000", 25);
    let local = server.gather();
    assert_eq!(local.inbound, Result::Ok(Some(now - 60)));
    assert_eq!(local.received.unwrap().at, None);
    add("message", "accepted", "8.8.8.8:4000", 25);
    assert_eq!(server.gather().received.unwrap().at, Some(now - 60));
}

#[tokio::test]
async fn services_need_write_access_their_settings_and_the_new_program() {
    use Outcome::*;
    fn all(local: &mut Local, change: impl Fn(&mut Service)) {
        local.services.as_mut().unwrap().iter_mut().for_each(change);
    }
    let id = "service_write_access";
    let blocked = |local: &mut Local, _: &mut Probes| {
        all(local, |it| it.read_only = Some(vec!["/srv/mail".into()]));
    };
    assert_eq!(after(id, blocked).await, Some(Problem));
    let unknown = |local: &mut Local, _: &mut Probes| all(local, |it| it.read_only = None);
    assert_eq!(after(id, unknown).await, Some(NotChecked));

    let pending = |local: &mut Local, _: &mut Probes| {
        all(local, |it| {
            it.pending = vec!["global.listeners.smtp".into()];
        });
    };
    assert_eq!(after("restart_pending", pending).await, Some(Warning));
    assert_eq!(after("restart_pending", |_, _| ()).await, None);

    let outdated = |local: &mut Local, _: &mut Probes| all(local, |it| it.outdated = true);
    assert_eq!(after("version", outdated).await, Some(Warning));
}

#[tokio::test]
async fn the_certificate_is_judged_by_name_date_and_origin() {
    use Outcome::*;
    use local::CertificateFile;
    let id = "certificate";
    let with = |change: fn(&mut CertificateInfo)| {
        move |local: &mut Local, _: &mut Probes| {
            let CertificateFile::Installed(info) = &mut local.certificate.file else {
                panic!("the sample has a certificate");
            };
            change(info);
        }
    };
    let file = |file: CertificateFile| {
        move |local: &mut Local, _: &mut Probes| local.certificate.file = file
    };
    assert_eq!(after(id, with(|_| ())).await, Some(Ok));
    assert_eq!(
        after(id, with(|it| it.names = vec!["*.example.com".into()])).await,
        Some(Ok)
    );
    assert_eq!(
        after(id, with(|it| it.names = vec!["example.com".into()])).await,
        Some(Warning)
    );
    assert_eq!(
        after(id, with(|it| it.names = vec!["*.com".into()])).await,
        Some(Warning)
    );
    assert_eq!(after(id, with(|it| it.names.clear())).await, Some(Warning));
    assert_eq!(
        after(
            id,
            with(|it| {
                it.not_before = NOW - 87 * DAY;
                it.not_after = NOW + 3 * DAY;
            })
        )
        .await,
        Some(Warning)
    );
    // A certificate that lasts six days is fine with three left.
    assert_eq!(
        after(
            id,
            with(|it| {
                it.not_before = NOW - 3 * DAY;
                it.not_after = NOW + 3 * DAY;
            })
        )
        .await,
        Some(Ok)
    );
    assert_eq!(
        after(id, with(|it| it.not_after = NOW - 1)).await,
        Some(Problem)
    );
    assert_eq!(
        after(id, with(|it| it.not_before = NOW + DAY)).await,
        Some(Problem)
    );
    // Dates no clock has.
    for (from, to) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN), (0, i64::MAX)] {
        let mut local = healthy();
        if let CertificateFile::Installed(info) = &mut local.certificate.file {
            (info.not_before, info.not_after) = (from, to);
        }
        evaluate(&local, None);
    }
    assert_eq!(
        after(id, with(|it| it.self_signed = true)).await,
        Some(Warning)
    );
    assert_eq!(after(id, file(CertificateFile::None)).await, Some(Problem));
    assert_eq!(
        after(id, file(CertificateFile::Unreadable("denied".into()))).await,
        Some(Problem)
    );

    let id = "certificate_key";
    assert_eq!(
        after(id, |local, _| local.certificate.key_exposed = true).await,
        Some(Problem)
    );
    assert_eq!(
        after(id, |local, _| local.certificate.key_error =
            Some("no match".into()))
        .await,
        Some(Problem)
    );
    assert_eq!(after(id, file(CertificateFile::None)).await, None);
    let mut local = healthy();
    local.certificate.key_error = Some("no match".into());
    local.certificate.key_defect =
        Some("the private key does not belong to the certificate".into());
    for (acme, says) in [(true, "acme issue"), (false, "without a restart")] {
        local.config.acme.enabled = acme;
        let report = evaluate(&local, None);
        assert_eq!(result(&report, id), Some(Problem));
        assert!(detail(&report, id).contains("does not belong"));
        let check = report.checks.iter().find(|it| it.id == id).unwrap();
        let fix = check.fix.as_ref().unwrap();
        let text = format!("{} {}", fix.text, fix.commands.join(" "));
        assert!(
            text.contains(says) && !text.contains("service restart"),
            "{text}"
        );
    }
    // The ports that are encrypted from the start end every connection then,
    // which is no other problem.
    let unusable = |local: &mut Local, probes: &mut Probes| {
        local.certificate.key_error = Some("no match".into());
        for (listener, answer) in &mut probes.ports.listeners {
            *answer = match listener.kind {
                "smtps" | "imaps" => Answer::Wrong("it hung up".into()),
                "smtp" => Answer::Unencrypted,
                _ => Answer::Fine(Some(encrypted(b"self-signed"))),
            };
        }
    };
    for id in ["listener_imap", "listener_submission"] {
        assert_eq!(after(id, unusable).await, Some(NotChecked), "{id}");
    }
    assert_eq!(after("certificate_in_use", unusable).await, None);

    let id = "certificate_in_use";
    let shows = |answer: Answer| {
        move |_: &mut Local, probes: &mut Probes| probes.ports.listeners[0].1 = answer
    };
    assert_eq!(
        after(id, shows(Answer::Fine(Some(encrypted(b"old"))))).await,
        Some(Warning)
    );
    assert_eq!(after(id, shows(Answer::Unencrypted)).await, Some(Warning));
    assert_eq!(
        after(id, |_, probes| probes.ports.listeners.clear()).await,
        Some(NotChecked)
    );

    let id = "certificate_renewal";
    assert_eq!(
        after(id, |local, _| {
            local.renewal = Result::Ok(Renewal {
                failures: 3,
                error: Some("the challenge was not answered".into()),
                last_success: None,
            });
        })
        .await,
        Some(Warning)
    );
    assert_eq!(
        after(id, |local, _| local.config.acme.enabled = false).await,
        Some(NotChecked)
    );
    assert_eq!(
        after(id, |local, _| local.renewal =
            Result::Ok(Renewal::default()))
        .await,
        Some(NotChecked)
    );
    assert_eq!(
        after(id, |local, _| local.renewal = Err("locked".into())).await,
        Some(NotChecked)
    );
}

/// It says how things are, and never that something has to be done.
#[tokio::test]
async fn later_decryption_is_told_and_never_held_against_the_server() {
    let id = "later_decryption";
    let library = |name: &str, knows_hybrid, offers_hybrid| {
        Some(sending::Library {
            name: name.into(),
            knows_hybrid,
            offers_hybrid,
        })
    };
    let mut local = healthy();
    let mut probes = probed(&local, &zone(&local)).await;
    for (sending, says) in [
        (library("OpenSSL 3.5.1", true, true), "same protection"),
        (library("OpenSSL 3.5.1", true, false), "leave it out"),
        (library("OpenSSL 3.0.13", false, false), "Debian 13"),
        (None, "once the outbound service has started"),
    ] {
        local.sending = sending;
        for hybrid in [true, false] {
            for (_, answer) in &mut probes.ports.listeners {
                if let Answer::Fine(Some(encryption)) = answer {
                    encryption.hybrid = hybrid;
                }
            }
            let report = evaluate(&local, Some(&probes));
            assert_eq!(result(&report, id), Some(Outcome::Ok));
            let detail = detail(&report, id);
            assert!(detail.contains(says), "{detail}");
            assert_eq!(detail.contains("do not do this"), !hybrid, "{detail}");
            if let Some(library) = &local.sending {
                assert!(detail.contains(&library.name), "{detail}");
            }
        }
        let report = evaluate(&local, None);
        assert_eq!(result(&report, id), Some(Outcome::NotChecked));
        assert!(detail(&report, id).contains(says));
    }
    probes.ports.listeners.clear();
    let report = evaluate(&local, Some(&probes));
    assert_eq!(result(&report, id), Some(Outcome::NotChecked));
}

#[tokio::test]
async fn passwords_must_not_travel_in_the_open() {
    use Outcome::*;
    let id = "plaintext_sign_in";
    assert_eq!(
        after(id, |local, _| local.config.global.tls.web_http_only = true).await,
        Some(Warning)
    );
    // Behind a proxy on the same machine.
    assert_eq!(
        after(id, |local, _| {
            local.config.global.tls.web_http_only = true;
            local.config.global.listeners.webmail = Some(vec!["127.0.0.1:8081".into()]);
        })
        .await,
        Some(Ok)
    );
    let oauth = |url: &'static str| {
        move |local: &mut Local, _: &mut Probes| {
            local.config.security.oauth =
                serde_json::from_value(serde_json::json!({ "introspection_url": url })).unwrap();
        }
    };
    let id = "plaintext_oauth";
    assert_eq!(
        after(id, oauth("http://login.example.com/introspect")).await,
        Some(Warning)
    );
    assert_eq!(
        after(id, oauth("https://login.example.com/introspect")).await,
        None
    );
    assert_eq!(after(id, oauth("http://[::1]:9000/introspect")).await, None);
}

/// [`healthy`] with DNS as `zone` has it.
async fn with_zone(id: &str, change: impl FnOnce(Zone) -> Zone) -> Option<Outcome> {
    let local = healthy();
    let zone = change(zone(&local));
    result(&evaluate(&local, Some(&probed(&local, &zone).await)), id)
}

fn failing(mut zone: Zone) -> Zone {
    zone.failing = true;
    zone
}

#[tokio::test]
async fn names_and_addresses_have_to_match() {
    use Outcome::*;
    assert_eq!(with_zone("dns_resolver", failing).await, Some(Warning));
    assert_eq!(with_zone("host_name", failing).await, Some(NotChecked));
    assert_eq!(with_zone("reverse_dns", failing).await, Some(NotChecked));

    let id = "host_name";
    assert_eq!(
        with_zone(id, |zone| zone.without(HOST)).await,
        Some(Problem)
    );
    assert_eq!(
        with_zone(id, |zone| zone.ips(HOST, &["10.0.0.5"])).await,
        Some(NotChecked)
    );
    for name in ["localhost", "mailserver"] {
        assert_eq!(
            after(id, |local, _| {
                local.config.global.hostname = Some(name.to_string());
            })
            .await,
            Some(Problem),
            "{name}"
        );
    }

    let id = "reverse_dns";
    assert_eq!(
        with_zone(id, |zone| zone.without(HOST)).await,
        Some(Warning)
    );
    assert_eq!(
        after(id, |_, probes| probes.reverse.clear()).await,
        Some(NotChecked)
    );
    // A relay's address is what others see.
    assert_eq!(
        after(id, |local, probes| {
            probes.reverse.clear();
            local.smarthost = Result::Ok(Some("relay.example.net".into()));
        })
        .await,
        Some(Ok)
    );
}

#[tokio::test]
async fn what_only_others_can_tell_comes_from_the_last_test() {
    use Outcome::*;
    let seen = |change: fn(&mut Observed)| {
        move |local: &mut Local, _: &mut Probes| change(local.outbound.as_mut().unwrap())
    };
    for id in ["outbound_port25", "blocklists"] {
        let bad = |seen: &mut Observed| {
            seen.port25 = Finding::Bad("blocked".into());
            seen.blocklists = Finding::Bad("listed".into());
        };
        let unknown = |seen: &mut Observed| {
            seen.port25 = Finding::Unknown("no answer".into());
            seen.blocklists = Finding::Unknown("no answer".into());
        };
        assert_eq!(after(id, seen(bad)).await, Some(Problem));
        assert_eq!(after(id, seen(unknown)).await, Some(NotChecked));
        assert_eq!(
            after(id, seen(|it| it.at -= 2 * DAY)).await,
            Some(NotChecked)
        );
        assert_eq!(
            after(id, |local, _| local.outbound = None).await,
            Some(NotChecked)
        );
        assert_eq!(
            after(id, |local, _| {
                local.outbound = None;
                local.smarthost = Result::Ok(Some("relay.example.net".into()));
            })
            .await,
            Some(Ok)
        );
    }
}

#[tokio::test]
async fn a_domains_records_have_to_be_there_and_be_right() {
    use Outcome::*;
    for (id, name, missing) in [
        ("mx", DOMAIN, Problem),
        ("spf", DOMAIN, Warning),
        ("dkim", "default._domainkey.example.com", Problem),
        ("dmarc", "_dmarc.example.com", Warning),
        ("mta_sts", "_mta-sts.example.com", Warning),
        ("tls_rpt", "_smtp._tls.example.com", Advice),
        ("autoconfig", "autoconfig.example.com", Advice),
    ] {
        let id = format!("{id}:{DOMAIN}");
        assert_eq!(with_zone(&id, |zone| zone).await, Some(Ok), "{id}");
        let without = with_zone(&id, |zone| zone.without(name)).await;
        assert_eq!(without, Some(missing), "{id}");
        assert_eq!(with_zone(&id, failing).await, Some(NotChecked), "{id}");
        // Left out, or added since the last lookup.
        assert_eq!(result(&evaluate(&healthy(), None), &id), Some(NotChecked));
        let id = id.as_str();
        assert_eq!(
            after(id, |_, probes| probes.domains.clear()).await,
            Some(NotChecked),
            "{id}"
        );
    }
    let elsewhere = |zone: Zone| {
        zone.mx(DOMAIN, &[(10, "mx.elsewhere.example")])
            .ips("mx.elsewhere.example", &["198.51.100.7"])
    };
    assert_eq!(with_zone("mx:example.com", elsewhere).await, Some(Advice));
    for (id, name, value, expected) in [
        ("spf", DOMAIN, "v=spf1 +all", Problem),
        ("spf", DOMAIN, "v=spf1 ip4:192.0.2.1 -all", Problem),
        (
            "dkim",
            "default._domainkey.example.com",
            "v=DKIM1; k=ed25519; p=AAAA",
            Problem,
        ),
        ("dmarc", "_dmarc.example.com", "v=DMARC1; p=bogus", Problem),
        ("dmarc", "_dmarc.example.com", "v=DMARC1; p=none", Advice),
        ("mta_sts", "_mta-sts.example.com", "v=STSv1; id=1", Warning),
        ("tls_rpt", "_smtp._tls.example.com", "v=TLSRPTv1;", Advice),
    ] {
        let id = format!("{id}:{DOMAIN}");
        assert_eq!(
            with_zone(&id, |zone| zone.txt(name, &[value])).await,
            Some(expected),
            "{id} {value}"
        );
    }
    assert_eq!(
        after("dkim:example.com", |local, _| {
            local.domains.as_mut().unwrap()[0].dkim_keys = 0;
        })
        .await,
        Some(Warning)
    );
    assert_eq!(
        after("domains", |local, _| local.domains = Result::Ok(Vec::new())).await,
        Some(Advice)
    );
    assert_eq!(
        after("domains", |local, _| local.domains = Err("locked".into())).await,
        Some(NotChecked)
    );
}

/// Many domains are only there to send from, or are read elsewhere.
/// Receivers stop after ten lookups. A record with more is not right because
/// this server is found in it, nor is one that would have more once it is
/// merged from several.
#[tokio::test]
async fn an_spf_record_that_takes_too_many_lookups_is_not_right() {
    let includes = |from: usize, count: usize| {
        (from..from + count)
            .map(|number| format!(" include:s{number}.example.net"))
            .collect::<String>()
    };
    let services = |mut zone: Zone| {
        for number in 0..30 {
            let record = format!("v=spf1 ip4:192.0.2.{number} -all");
            zone = zone.txt(&format!("s{number}.example.net"), &[&record]);
        }
        let five = format!("v=spf1{} -all", includes(0, 5));
        zone.txt("five.example.net", &[&five])
            .txt(
                "circle.example.net",
                &["v=spf1 include:circle.example.net -all"],
            )
            .txt("empty.example.net", &["nothing"])
    };
    let asked = async |records: &[String]| {
        let local = healthy();
        let records = records.iter().map(String::as_str).collect::<Vec<_>>();
        let zone = services(zone(&local)).txt(DOMAIN, &records);
        let verdict = zone.evaluate_spf(DOMAIN, IP.parse().unwrap(), &mut 0);
        // One of the services that is named last.
        let last = zone.evaluate_spf(DOMAIN, "192.0.2.9".parse().unwrap(), &mut 0);
        let report = evaluate(&local, Some(&probed(&local, &zone).await));
        let id = format!("spf:{DOMAIN}");
        let check = report.checks.into_iter().find(|it| it.id == id).unwrap();
        (check, verdict, last)
    };
    let promise = "Everyone who may send now still may";
    let own = format!("ip4:{IP}");

    let ten = format!("v=spf1{} -all", includes(0, 10));
    let (check, ..) = asked(std::slice::from_ref(&ten)).await;
    assert_eq!(check.result, Outcome::Problem);
    let text = check.fix.unwrap().text;
    assert!(text.contains(promise), "{text}");
    let after = text.rsplit(" to: ").next().unwrap().to_string();
    let (check, verdict, last) = asked(&[after]).await;
    assert_eq!((check.result, verdict, last), (Outcome::Ok, "pass", "pass"));

    for terms in [
        includes(0, 11),
        format!("{} a", includes(0, 10)),
        // Ten or fewer in the record itself.
        format!(" include:five.example.net{}", includes(5, 5)),
        " mx a include:five.example.net a:x.example.net a:y.example.net redirect=s9.example.net"
            .to_string(),
        " include:circle.example.net".to_string(),
    ] {
        for end in ["", " -all"] {
            if terms.contains("redirect") && !end.is_empty() {
                // Then nobody follows it.
                continue;
            }
            // The mx of the sample is this server, and found at once.
            let covers = terms.contains(" mx");
            let record = format!("v=spf1{terms}{end}");
            let (check, verdict, _) = asked(std::slice::from_ref(&record)).await;
            assert_eq!(verdict == "pass", covers, "{record}: {verdict}");
            let text = check.fix.unwrap().text;
            assert!(check.detail.contains("more than 10 lookups"), "{record}");
            assert_eq!(check.result == Outcome::Problem, !covers, "{record}");
            assert!(!text.contains(promise) && !text.contains(&terms), "{text}");
            assert_eq!(text.contains(&own), !covers, "{text}");
            // Half of what it says is not enough.
            let half = record.replacen("v=spf1", &format!("v=spf1 {own}"), 1);
            let (check, verdict, _) = asked(&[half]).await;
            assert_eq!(verdict, "pass");
            assert_eq!(check.result, Outcome::Warning, "{record}");
            assert!(check.detail.contains("more than 10 lookups"));
        }
    }

    // Two that are fine by themselves.
    let halves = [0, 6].map(|from| format!("v=spf1{} -all", includes(from, 6)));
    let (check, ..) = asked(&halves).await;
    let text = check.fix.unwrap().text;
    assert!(text.contains("more than 10 lookups"), "{text}");
    assert!(!text.contains("include:s"), "{text}");
    // The same services in both count once.
    let same = [0, 2].map(|from| format!("v=spf1{} -all", includes(from, 6)));
    let (check, ..) = asked(&same).await;
    let text = check.fix.unwrap().text;
    let merged = text.rsplit("The record: ").next().unwrap().to_string();
    let (check, verdict, _) = asked(&[merged]).await;
    assert_eq!((check.result, verdict), (Outcome::Ok, "pass"));

    // A name without a record spoils all of it, and is spoken of.
    let (check, ..) = asked(&["v=spf1 include:empty.example.net -all".to_string()]).await;
    let text = check.fix.unwrap().text;
    assert!(
        !text.contains(promise) && text.contains("empty.example.net"),
        "{text}"
    );

    // One long record is nothing to merge.
    let long = (0..200)
        .map(|it| format!(" ip4:198.51.100.{it}"))
        .collect::<String>();
    let (check, ..) = asked(&[format!("v=spf1{long} -all")]).await;
    let text = check.fix.unwrap().text;
    assert!(!text.contains("Merge") && text.contains(&own), "{text}");
}

#[tokio::test]
async fn a_domain_that_only_sends_needs_nothing_to_receive() {
    let mut local = healthy();
    local.accounts.as_mut().unwrap().addresses.clear();
    let receiving = ["mx", "mta_sts", "tls_rpt", "autoconfig", "postmaster"];
    let elsewhere = |zone: Zone| {
        zone.mx(DOMAIN, &[(10, "mx.elsewhere.example")])
            .ips("mx.elsewhere.example", &["198.51.100.7"])
    };
    let nothing = |zone: Zone| {
        zone.without(DOMAIN)
            .without("_mta-sts.example.com")
            .without("_smtp._tls.example.com")
            .without("autoconfig.example.com")
            .txt(DOMAIN, &["v=spf1 ip4:93.184.215.14 -all"])
    };
    for zone in [nothing(zone(&local)), elsewhere(nothing(zone(&local)))] {
        let report = evaluate(&local, Some(&probed(&local, &zone).await));
        for id in receiving {
            let id = format!("{id}:{DOMAIN}");
            assert_eq!(result(&report, &id), Some(Outcome::Ok), "{id}");
        }
        // It is sent from, though.
        let without = zone.without(DOMAIN);
        let report = evaluate(&local, Some(&probed(&local, &without).await));
        assert_eq!(result(&report, "spf:example.com"), Some(Outcome::Warning));
    }

    // With addresses here, mail that goes elsewhere may be meant: it can be
    // dismissed, until it goes somewhere else again.
    let server = Server::set_up();
    let mut local = healthy();
    let null = |zone: Zone| zone.mx(DOMAIN, &[(0, "")]);
    for zone in [null(zone(&local)), elsewhere(zone(&local))] {
        let probes = probed(&local, &zone).await;
        let report = evaluate(&local, Some(&probes));
        assert_eq!(result(&report, "mta_sts:example.com"), Some(Outcome::Ok));
        let advice = report.dismissible("mx:example.com").unwrap();
        assert!(!advice.dismissed, "{advice:?}");
        dismiss(&server.db(), advice).unwrap();
        local.dismissed = server.gather().dismissed;
        let report = evaluate(&local, Some(&probes));
        assert_eq!(report.summary.dismissed, 1);
    }
}

/// One good signature is enough for a message.
#[tokio::test]
async fn one_of_two_keys_that_is_not_published_is_no_problem_yet() {
    let id = "dkim:example.com";
    let server = Server::set_up();
    let algorithm = crate::dkim::Algorithm::Ed25519;
    crate::dkim::add_key(&server.db(), DOMAIN, "second", algorithm, None).unwrap();
    let mut local = healthy();
    let keys = &server.gather().domains.unwrap()[0].records;
    let domain = &mut local.domains.as_mut().unwrap()[0];
    domain.records.retain(|it| !it.name.contains("_domainkey"));
    let keys = keys.iter().filter(|it| it.name.contains("_domainkey"));
    domain.records.extend(keys.cloned());
    domain.dkim_keys = 2;
    let judged = async |zone: Zone| evaluate(&local, Some(&probed(&local, &zone).await));
    assert_eq!(result(&judged(zone(&local)).await, id), Some(Outcome::Ok));
    let second = "second._domainkey.example.com";
    let report = judged(zone(&local).without(second)).await;
    assert_eq!(result(&report, id), Some(Outcome::Warning));
    assert!(
        detail(&report, id).contains(second),
        "{}",
        detail(&report, id)
    );
    assert!(!detail(&report, id).contains("nobody"));
    let neither = zone(&local)
        .without(second)
        .without("default._domainkey.example.com");
    assert_eq!(result(&judged(neither).await, id), Some(Outcome::Problem));
}

/// Debian puts the server's name next to 127.0.1.1 in `/etc/hosts`, and DNS
/// may answer differently inside. What others see is not known then.
#[tokio::test]
async fn a_private_address_for_the_own_name_is_no_reason_to_complain() {
    let ids = ["spf:example.com", "reverse_dns"];
    for ip in ["127.0.1.1", "192.168.1.2", "fd00::5"] {
        let mut local = healthy();
        let zone = zone(&local)
            .txt(DOMAIN, &["v=spf1 ip4:93.184.215.14 -all"])
            .ips(HOST, &[ip]);
        // The console has seen which address mail leaves from.
        let probes = probed(&local, &zone).await;
        let report = evaluate(&local, Some(&probes));
        assert_eq!(result(&report, "spf:example.com"), Some(Outcome::Ok));
        assert_eq!(result(&report, "reverse_dns"), Some(Outcome::NotChecked));
        local.outbound = None;
        let probes = probed(&local, &zone).await;
        let report = evaluate(&local, Some(&probes));
        for id in ids {
            assert_eq!(result(&report, id), Some(Outcome::NotChecked), "{id} {ip}");
        }
        assert_eq!(report.summary.problems, 0, "{report:?}");
    }
}

/// With a relay the record has to name the relay's addresses, which only its
/// operator knows, and not this server's.
#[tokio::test]
async fn spf_is_not_held_against_a_server_that_sends_through_a_relay() {
    let id = "spf:example.com";
    let mut local = healthy();
    local.smarthost = Ok(Some("relay.example.net".into()));
    for (record, expected) in [
        ("v=spf1 include:relay.example.net -all", Outcome::NotChecked),
        ("v=spf1 +all", Outcome::Problem),
    ] {
        let zone = zone(&local).txt(DOMAIN, &[record]);
        let report = evaluate(&local, Some(&probed(&local, &zone).await));
        assert_eq!(result(&report, id), Some(expected), "{record}");
    }
}

#[tokio::test]
async fn the_policy_has_to_be_served_as_others_expect_it() {
    use Outcome::*;
    let id = "mta_sts:example.com";
    let served = |policy: Option<Policy>| {
        move |_: &mut Local, probes: &mut Probes| {
            probes.domains.get_mut(DOMAIN).unwrap().policy = policy;
        }
    };
    let text = |text: &str| Some(Policy::Served(text.to_string()));
    for (policy, expected) in [
        (text(POLICY), Ok),
        (text(&POLICY.replace("mail.", "*.")), Ok),
        (text(&POLICY.replace("enforce", "testing")), Advice),
        (text(&POLICY.replace("enforce", "none")), Warning),
        (text(&POLICY.replace("mail.", "other.")), Warning),
        (text("<html>Welcome to nginx!</html>"), Warning),
        (text(""), Warning),
        (text(&"mx: a\n".repeat(20_000)), Warning),
        (
            Some(Policy::Refused("it answered with status 404".into())),
            Warning,
        ),
        (
            Some(Policy::Unreachable("connection refused".into())),
            NotChecked,
        ),
        (None, NotChecked),
    ] {
        assert_eq!(
            after(id, served(policy.clone())).await,
            Some(expected),
            "{policy:?}"
        );
    }
    assert_eq!(
        after("mta_sts", |local, _| {
            local.config.security.mta_sts_mode = MtaStsMode::None;
        })
        .await,
        Some(Advice)
    );
}

fn reported(messages: u64, passed: u64, reporters: &[&str]) -> DomainSummary {
    DomainSummary {
        domain: DOMAIN.to_string(),
        reports: 9,
        reporters: reporters.iter().map(|name| name.to_string()).collect(),
        messages,
        passed,
        begin: NOW - 10 * DAY,
        end: NOW - DAY,
        failing: vec![FailingSource {
            source_ip: "203.0.113.9".to_string(),
            messages: messages - passed,
            dkim: "fail".to_string(),
            spf: "fail".to_string(),
        }],
    }
}

#[tokio::test]
async fn received_reports_say_when_to_tighten_the_policy_and_when_mail_fails() {
    let local = healthy();
    let lenient = zone(&local).txt(
        "_dmarc.example.com",
        &["v=DMARC1; p=none; rua=mailto:postmaster@example.com"],
    );
    let probes = probed(&local, &lenient).await;
    let judge = |summary: DomainSummary| {
        let mut local = local.clone();
        local.dmarc_reports = Ok(vec![summary]);
        evaluate(&local, Some(&probes))
    };
    let two = ["big.example", "other.example"];
    let policy = "dmarc:example.com";
    let failing = "dmarc_reports:example.com";

    let report = judge(reported(200, 200, &two));
    assert!(detail(&report, policy).contains("can now be stopped"));
    assert_eq!(result(&report, failing), None);
    // One reporter could be anyone; too few messages say nothing.
    for summary in [
        reported(200, 200, &["big.example"]),
        reported(10, 10, &two),
        reported(200, 185, &two),
    ] {
        let report = judge(summary);
        assert!(!detail(&report, policy).contains("can now be stopped"));
        assert_eq!(result(&report, failing), None);
    }
    let report = judge(reported(200, 100, &two));
    assert_eq!(result(&report, failing), Some(Outcome::Advice));
    assert!(detail(&report, failing).contains("203.0.113.9"));
}

#[tokio::test]
async fn accounts_are_looked_at_for_weak_spots() {
    use Outcome::*;
    let with = |change: fn(&mut Accounts)| {
        move |local: &mut Local, _: &mut Probes| change(local.accounts.as_mut().unwrap())
    };
    assert_eq!(
        after(
            "password_storage",
            with(|it| it.weak = vec!["a@b.example".into()])
        )
        .await,
        Some(Warning)
    );
    assert_eq!(
        after(
            "password_storage",
            with(|it| it.unusable = vec!["a@b.example".into()])
        )
        .await,
        Some(Warning)
    );
    assert_eq!(
        after(
            "unused_app_passwords",
            with(|it| it.unused_app_passwords = vec![("a@b.example".into(), "Phone".into())])
        )
        .await,
        Some(Advice)
    );
    assert_eq!(
        after(
            "catchalls",
            with(|it| it.catchalls = vec![("b.example".into(), "a@b.example".into())])
        )
        .await,
        Some(Advice)
    );
    assert_eq!(
        after(
            "mailbox_quota",
            with(|it| it.near_quota = vec![("a@b.example".into(), 97)])
        )
        .await,
        Some(Warning)
    );
    assert_eq!(after("mailbox_quota", |_, _| ()).await, None);

    let id = "postmaster:example.com";
    assert_eq!(
        after(id, with(|it| it.addresses.clear())).await,
        Some(Advice)
    );
    assert_eq!(
        after(
            id,
            with(|it| {
                it.addresses.clear();
                it.catchalls = vec![("example.com".into(), "a@b.example".into())];
            })
        )
        .await,
        Some(Ok)
    );
    for id in ["password_storage", "unused_app_passwords", "catchalls", id] {
        assert_eq!(
            after(id, |local, _| local.accounts = Err("locked".into())).await,
            Some(NotChecked)
        );
    }

    let id = "admin_two_factor";
    let open = |local: &mut Local| {
        local.config.global.listeners.admin = Some(vec!["0.0.0.0:8080".into()]);
    };
    assert_eq!(
        after(id, |local, _| local.admin_two_factor = Result::Ok(false)).await,
        Some(Advice)
    );
    assert_eq!(
        after(id, |local, _| {
            local.admin_two_factor = Result::Ok(false);
            open(local);
        })
        .await,
        Some(Warning)
    );
    assert_eq!(
        after(id, |local, _| local.config.global.web_admin_user = None).await,
        Some(Advice)
    );
    assert_eq!(
        after(id, |local, _| local.admin_two_factor = Err("locked".into())).await,
        Some(NotChecked)
    );
}

#[tokio::test]
async fn somebody_is_told_and_it_arrives() {
    let id = "alerts";
    let after = async |change: fn(&mut Local)| {
        let mut local = healthy();
        change(&mut local);
        evaluate(&local, None)
    };
    let report = after(|_| ()).await;
    assert_eq!(result(&report, id), Some(Outcome::Ok));
    assert!(detail(&report, id).contains("admin@example.net"));
    let report = after(|local| local.config.alerts.enabled = false).await;
    assert_eq!(result(&report, id), Some(Outcome::Advice));
    // Nobody reads mail on a server that is down, but the webhook is elsewhere.
    fn here(local: &mut Local) {
        local.config.alerts.email = vec![format!("admin@{DOMAIN}")];
    }
    assert_eq!(result(&after(here).await, id), Some(Outcome::Advice));
    let report = after(|local| {
        here(local);
        let url = "https://chat.example.net/SECRET".to_string();
        local.config.alerts.webhook_url = Some(crate::config::SecretString(url));
    })
    .await;
    assert_eq!(result(&report, id), Some(Outcome::Ok));
    assert!(!detail(&report, id).contains("SECRET"));
    let failed = |to: &str| Ok(vec![(to.to_string(), "the mailbox is full".to_string())]);
    let mut local = healthy();
    local.undelivered_alerts = failed("admin@example.net");
    let report = evaluate(&local, None);
    assert_eq!(result(&report, id), Some(Outcome::Warning));
    assert!(detail(&report, id).contains("the mailbox is full"));
    // Of somebody who is not told any more.
    local.undelivered_alerts = failed("earlier@example.net");
    assert_eq!(result(&evaluate(&local, None), id), Some(Outcome::Ok));
}

#[tokio::test]
async fn backups_have_to_be_recent_and_elsewhere() {
    use Outcome::*;
    let outcome = |last_success: Option<i64>, last_failure: Option<i64>| {
        Some(backup_state::Outcome {
            place: "/var/backups/rmail".into(),
            last_success,
            last_failure,
            ..Default::default()
        })
    };
    for (made, expected) in [
        (outcome(Some(NOW - DAY), None), Ok),
        (outcome(Some(NOW - 5 * DAY), None), Warning),
        (outcome(Some(NOW - DAY), Some(NOW - 60)), Warning),
        (outcome(None, Some(NOW - 60)), Warning),
    ] {
        for id in ["backup", "backup_offsite"] {
            let made = made.clone();
            assert_eq!(
                after(id, |local, _| {
                    local.backups = Result::Ok(local::Backups {
                        local: made.clone(),
                        offsite: made,
                        nightly: true,
                    });
                })
                .await,
                Some(expected),
                "{id}"
            );
        }
    }
    // Somebody who backs up in another way has dismissed this, and made one
    // by hand some day. That is no promise of more.
    let server = Server::set_up();
    let mut local = healthy();
    local.backups = Result::Ok(local::Backups::default());
    let report = evaluate(&local, None);
    dismiss(&server.db(), report.dismissible("backup").unwrap()).unwrap();
    local.dismissed = server.gather().dismissed;
    for (made, expected) in [
        (outcome(Some(NOW - DAY), None), Ok),
        (outcome(Some(NOW - 5 * DAY), None), Advice),
        (outcome(Some(NOW - DAY), Some(NOW - 60)), Advice),
    ] {
        let mut local = local.clone();
        local.backups = Result::Ok(local::Backups {
            local: made.clone(),
            offsite: made,
            nightly: false,
        });
        let report = evaluate(&local, None);
        let check = report.checks.iter().find(|it| it.id == "backup").unwrap();
        assert_eq!((check.result, check.dismissed), (Advice, true));
        assert_eq!(result(&report, "backup_offsite"), Some(expected));
    }
    let none = |local: &mut Local, _: &mut Probes| {
        local.backups = Result::Ok(local::Backups::default());
    };
    assert_eq!(after("backup", none).await, Some(Advice));
    assert_eq!(after("backup_offsite", none).await, Some(NotChecked));
    assert_eq!(
        after("backup_offsite", |local, _| {
            local.config.backup_upload = Default::default();
        })
        .await,
        Some(Advice)
    );
    for id in ["backup", "backup_offsite"] {
        assert_eq!(
            after(id, |local, _| local.backups = Err("locked".into())).await,
            Some(NotChecked)
        );
    }
}

#[tokio::test]
async fn disks_files_and_the_queue_are_looked_at() {
    use Outcome::*;
    let disk = |free: u64, free_inodes: Option<u64>| {
        move |local: &mut Local, _: &mut Probes| {
            let disk = local.disks[0].as_mut().unwrap();
            (disk.free, disk.free_inodes) = (free, free_inodes);
        }
    };
    let id = "disk_space";
    // No limit on the number of files.
    assert_eq!(after(id, disk(100 << 30, None)).await, Some(Ok));
    assert_eq!(after(id, disk(10 << 30, Some(50))).await, Some(Warning));
    assert_eq!(after(id, disk(100 << 30, Some(1))).await, Some(Warning));
    assert_eq!(after(id, disk(100 << 20, Some(50))).await, Some(Problem));
    assert_eq!(
        after(id, |local, _| local.disks =
            vec![Err("no such device".into())])
        .await,
        Some(NotChecked)
    );

    let id = "data_permissions";
    let files = |change: fn(&mut Files)| {
        move |local: &mut Local, _: &mut Probes| change(local.files.as_mut().unwrap())
    };
    assert_eq!(
        after(id, files(|it| it.exposed = vec!["/srv/mail".into()])).await,
        Some(Problem)
    );
    assert_eq!(
        after(id, files(|it| it.foreign = vec!["/srv/mail".into()])).await,
        Some(Warning)
    );
    // Not to have looked at all of it is not to have found nothing.
    assert_eq!(
        after(id, files(|it| it.partly = Some(Cut::Time))).await,
        Some(NotChecked)
    );
    let both =
        |it: &mut Files| (it.partly, it.foreign) = (Some(Cut::Time), vec!["/srv/mail".into()]);
    assert_eq!(after(id, files(both)).await, Some(Warning));
    let closed = |local: &mut Local, _: &mut Probes| {
        local.config.global.mail_root = "/srv/mail".into();
        local.config.global.db_path = "/srv/db/rmail.db".into();
        local.files.as_mut().unwrap().closed = vec!["/srv/mail".into()];
    };
    assert_eq!(after(id, closed).await, Some(Warning));
    let closed = |local: &mut Local, probes: &mut Probes| {
        closed(local, probes);
        local.files.as_mut().unwrap().closed = vec!["/srv/db".into()];
    };
    assert_eq!(after(id, closed).await, Some(Problem));
    assert_eq!(
        after(id, |local, _| local.files = Err("denied".into())).await,
        Some(NotChecked)
    );

    let id = "queue";
    let queue = |change: fn(&mut Queue)| {
        move |local: &mut Local, _: &mut Probes| change(local.queue.as_mut().unwrap())
    };
    let waiting = |it: &mut Queue| {
        (it.waiting, it.retrying, it.oldest) = (4, 1, Some(NOW - 2 * DAY));
        it.last_error = Some("451 try later".into());
    };
    assert_eq!(after(id, queue(waiting)).await, Some(Warning));
    assert_eq!(
        after(
            id,
            queue(|it| (it.waiting, it.retrying, it.oldest) = (4, 1, Some(NOW - 60)))
        )
        .await,
        Some(Ok)
    );
    // Nobody even tries: the service is there and does nothing.
    let stuck = |it: &mut Queue| (it.waiting, it.oldest) = (300, Some(NOW - 5 * DAY));
    let report = |change: fn(&mut Queue)| {
        let mut local = healthy();
        change(local.queue.as_mut().unwrap());
        evaluate(&local, None)
    };
    assert_eq!(after(id, queue(stuck)).await, Some(Warning));
    let said = report(stuck);
    assert!(detail(&said, id).contains("300 messages are waiting"));
    assert!(detail(&said, id).contains("none was even tried"));
    let one = report(|it| (it.waiting, it.oldest) = (1, Some(NOW - 2 * DAY)));
    assert!(detail(&one, id).contains("1 message is waiting"));
    // Many at once, however new.
    let many = |it: &mut Queue| (it.waiting, it.oldest) = (26, Some(NOW - 60));
    assert_eq!(after(id, queue(many)).await, Some(Warning));
    let some = |it: &mut Queue| (it.waiting, it.oldest) = (25, Some(NOW - 60));
    assert_eq!(after(id, queue(some)).await, Some(Ok));
    assert_eq!(after(id, queue(|it| it.failed = 2)).await, Some(Advice));
    assert_eq!(
        after(id, |local, _| local.queue = Err("denied".into())).await,
        Some(NotChecked)
    );

    let id = "relay_sign_in";
    let refusal = || Refusal {
        domain: "*".into(),
        host: "relay.example.net".into(),
        since: NOW - DAY,
    };
    assert_eq!(after(id, |_, _| ()).await, None);
    assert_eq!(
        after(id, |local, _| local.refusals = Result::Ok(vec![refusal()])).await,
        Some(Problem)
    );
    assert_eq!(
        after(id, |local, _| local.refusals = Err("locked".into())).await,
        Some(NotChecked)
    );
}

#[tokio::test]
async fn protection_that_is_off_is_pointed_out() {
    use Outcome::*;
    let with = |change: fn(&mut crate::config::SecurityConfig)| {
        move |local: &mut Local, _: &mut Probes| change(&mut local.config.security)
    };
    assert_eq!(
        after("dmarc_enforcement", |local, _| {
            local.config.global.enforce_dmarc = None;
        })
        .await,
        Some(Advice)
    );
    assert_eq!(
        after(
            "sender_alignment",
            with(|it| it.submission_require_from_alignment = false)
        )
        .await,
        Some(Advice)
    );
    assert_eq!(
        after(
            "sending_limits",
            with(|it| it.submission_max_messages_per_user_per_day = 0)
        )
        .await,
        Some(Advice)
    );

    let id = "spam_filter";
    assert_eq!(
        after(id, with(|it| it.rspamd_enabled = false)).await,
        Some(Advice)
    );
    let gone = |action: ScannerFailureAction| {
        move |local: &mut Local, probes: &mut Probes| {
            local.config.security.scanner_failure_action = action;
            probes.ports.scanners = vec![("rspamd", Err("refused".into()))];
        }
    };
    assert_eq!(
        after(id, gone(ScannerFailureAction::Tempfail)).await,
        Some(Problem)
    );
    assert_eq!(
        after(id, gone(ScannerFailureAction::Accept)).await,
        Some(Warning)
    );
    assert_eq!(result(&evaluate(&healthy(), None), id), Some(NotChecked));

    let id = "message_size";
    for (change, expected) in [
        (
            (|it| it.max_message_bytes = 1 << 20) as fn(&mut crate::config::SecurityConfig),
            Advice,
        ),
        (|it| it.max_message_bytes = 1 << 30, Advice),
        (|it| it.scanner_max_message_bytes = 1 << 20, Advice),
    ] {
        assert_eq!(after(id, with(change)).await, Some(expected));
    }

    let id = "trusted_proxies";
    for (network, expected) in [
        ("0.0.0.0/0", Problem),
        ("::/0", Problem),
        ("203.0.112.0/20", Warning),
        ("10.0.0.0/8", Ok),
        ("198.51.100.7", Ok),
    ] {
        for http in [true, false] {
            assert_eq!(
                after(id, |local, _| {
                    let security = &mut local.config.security;
                    let list = if http {
                        &mut security.http_trusted_proxies
                    } else {
                        &mut security.proxy_protocol_trusted_networks
                    };
                    list.push(network.to_string());
                })
                .await,
                Some(expected),
                "{network}"
            );
        }
    }

    let id = "lmtp_exposed";
    let lmtp = |address: &'static str| {
        move |local: &mut Local, _: &mut Probes| {
            local.config.global.listeners.lmtp = Some(vec![address.to_string()]);
        }
    };
    assert_eq!(after(id, lmtp("0.0.0.0:24")).await, Some(Warning));
    assert_eq!(after(id, lmtp("127.0.0.1:24")).await, None);

    let id = "feedback_loop";
    let complaints = |local: &mut Local, _: &mut Probes| {
        local.unrecorded_feedback = Result::Ok(vec![crate::feedback::Unrecorded {
            recipient: "abuse@example.com".into(),
            reports: 3,
            last_received_at: NOW,
        }]);
    };
    assert_eq!(after(id, complaints).await, Some(Advice));
    assert_eq!(after(id, |_, _| ()).await, None);
}

#[tokio::test]
async fn the_worst_comes_first_and_decides_the_exit_status() {
    let mut local = healthy();
    let probes = probed(&local, &zone(&local)).await;
    let status = |local: &Local| evaluate(local, Some(&probes)).exit_code();
    local.config.global.enforce_dmarc = None;
    assert_eq!(status(&local), 0);
    local.renewal = Ok(Renewal {
        failures: 1,
        ..Renewal::default()
    });
    assert_eq!(status(&local), 1);
    local.disks[0].as_mut().unwrap().free = 0;
    assert_eq!(status(&local), 2);
    local.inbound = Ok(None);
    let report = evaluate(&local, Some(&probes));
    let results = report
        .checks
        .iter()
        .map(|check| check.result)
        .collect::<Vec<_>>();
    assert!(results.is_sorted());
    assert_eq!(
        report.summary,
        Summary {
            problems: 1,
            warnings: 1,
            advice: 1,
            not_checked: 1,
            ok: report.checks.len() - 4,
            dismissed: 0,
        }
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["checks"][0]["id"], "disk_space");
    assert_eq!(json["checks"][0]["result"], "problem");
}

#[tokio::test]
async fn only_advice_is_dismissed_and_comes_back_when_it_grows() {
    let server = Server::set_up();
    let id = "admin_two_factor";
    let mut local = healthy();
    local.admin_two_factor = Ok(false);
    let report = evaluate(&local, None);
    report.dismissible("queue").unwrap_err();
    report.dismissible("nonsense").unwrap_err();
    let advice = report.dismissible(id).unwrap();
    dismiss(&server.db(), advice).unwrap();
    dismiss(&server.db(), advice).unwrap();
    local.dismissed = server.gather().dismissed;
    let report = evaluate(&local, None);
    let check = report.checks.last().unwrap();
    assert_eq!((check.id.as_str(), check.dismissed), (id, true));
    assert_eq!((report.summary.dismissed, report.summary.advice), (1, 0));

    local.config.global.listeners.admin = Some(vec!["0.0.0.0:8080".into()]);
    let report = evaluate(&local, None);
    assert_eq!(report.checks[0].id, id);
    assert!(!report.checks[0].dismissed);
    report.dismissible(id).unwrap_err();

    assert!(restore(&server.db(), id).unwrap());
    assert!(!restore(&server.db(), id).unwrap());
    assert!(server.gather().dismissed.unwrap().is_empty());
}

/// Whoever sets something aside has seen it as it is then. Each pair is what
/// was dismissed, and the same check later: whether it is still hidden.
#[tokio::test]
async fn dismissed_advice_returns_when_it_is_about_something_else_or_more() {
    type Change = fn(&mut Local);
    fn failed(local: &mut Local, count: usize) {
        local.queue.as_mut().unwrap().failed = count;
    }
    fn size(local: &mut Local, bytes: usize) {
        local.config.security.max_message_bytes = bytes;
    }
    fn catchall(local: &mut Local, domains: &[&str]) {
        local.accounts.as_mut().unwrap().catchalls = domains
            .iter()
            .map(|domain| (domain.to_string(), "alice@example.com".to_string()))
            .collect();
    }
    let cases: [(&str, Change, Change, bool); 9] = [
        ("queue", |it| failed(it, 1), |it| failed(it, 4), true),
        ("queue", |it| failed(it, 1), |it| failed(it, 5001), false),
        ("queue", |it| failed(it, 900), |it| failed(it, 1500), true),
        ("queue", |it| failed(it, 900), |it| failed(it, 2), true),
        (
            "message_size",
            |it| size(it, 5 << 20),
            |it| size(it, 6 << 20),
            true,
        ),
        (
            "message_size",
            |it| size(it, 5 << 20),
            |it| size(it, 1 << 20),
            false,
        ),
        (
            "message_size",
            |it| size(it, 5 << 20),
            |it| size(it, 1 << 30),
            false,
        ),
        (
            "catchalls",
            |it| catchall(it, &["a.example", "b.example"]),
            |it| catchall(it, &["b.example"]),
            true,
        ),
        (
            "catchalls",
            |it| catchall(it, &["a.example"]),
            |it| catchall(it, &["a.example", "b.example"]),
            false,
        ),
    ];
    for (id, then, now, hidden) in cases {
        let server = Server::set_up();
        let mut local = healthy();
        then(&mut local);
        let report = evaluate(&local, None);
        dismiss(&server.db(), report.dismissible(id).unwrap()).unwrap();
        let mut local = healthy();
        now(&mut local);
        local.dismissed = server.gather().dismissed;
        let report = evaluate(&local, None);
        let check = report.checks.iter().find(|check| check.id == id).unwrap();
        assert_eq!(
            (check.result, check.dismissed),
            (Outcome::Advice, hidden),
            "{id}"
        );
        // Set aside again, it stays away as it is now.
        dismiss(&server.db(), check).unwrap();
        local.dismissed = server.gather().dismissed;
        assert_eq!(evaluate(&local, None).summary.dismissed, 1, "{id}");
    }
}

/// The table as the first version of the check made it.
#[test]
fn a_list_of_dismissed_advice_without_extents_is_brought_up_to_date() {
    let server = Server::set_up();
    server.sql(
        "CREATE TABLE dismissed_checks (id TEXT PRIMARY KEY, dismissed_at INTEGER NOT NULL)
         WITHOUT ROWID;
         INSERT INTO dismissed_checks VALUES ('backup_offsite', 1), ('gone', 2);",
    );
    // What it was about is not known, so it is shown once more.
    assert_eq!(server.gather().dismissed, Ok(Default::default()));
    let report = evaluate(&server.gather(), None);
    let advice = report.dismissible("backup_offsite").unwrap();
    for _ in 0..2 {
        dismiss(&server.db(), advice).unwrap();
        assert!(
            evaluate(&server.gather(), None)
                .checks
                .last()
                .unwrap()
                .dismissed
        );
    }
    assert!(restore(&server.db(), "gone").unwrap());
    // Text that is no extent hides nothing either.
    server.sql("UPDATE dismissed_checks SET extent = '{'");
    assert_eq!(server.gather().dismissed, Ok(Default::default()));
    assert!(Extent::default().includes(&Extent::default()));
}

/// What cannot be read is no reason to say that all is well.
#[tokio::test]
async fn data_that_cannot_be_read_is_a_problem() {
    let id = "data_readable";
    // The tables that every service makes when it starts.
    for table in [
        "mailboxes",
        "aliases",
        "catchalls",
        "dkim_keys",
        "transport_routes",
        "settings",
        "dmarc_received_reports",
        "feedback_unrecorded",
    ] {
        let server = Server::set_up();
        assert_eq!(
            result(&evaluate(&server.gather(), None), id),
            Some(Outcome::Ok)
        );
        server.sql(&format!("PRAGMA foreign_keys = OFF; DROP TABLE {table}"));
        let report = evaluate(&server.gather(), None);
        assert_eq!(result(&report, id), Some(Outcome::Problem), "{table}");
        assert_eq!(report.exit_code(), 2);
        assert!(
            detail(&report, id).contains(table),
            "{}",
            detail(&report, id)
        );
        // Also when only one domain is asked about.
        assert_eq!(report.for_domain(DOMAIN).exit_code(), 2);
    }
    // There, but not what it was.
    for (table, damage) in [
        (
            "mailboxes",
            "ALTER TABLE mailboxes RENAME COLUMN password_hash TO x",
        ),
        (
            "aliases",
            "INSERT INTO aliases (address, targets) VALUES (x'ff00', '[]')",
        ),
        ("dkim_keys", "UPDATE dkim_keys SET selector = x'ff'"),
    ] {
        let server = Server::set_up();
        server.sql(&format!("PRAGMA ignore_check_constraints = ON; {damage}"));
        let report = evaluate(&server.gather(), None);
        assert_eq!(result(&report, id), Some(Outcome::Problem), "{table}");
    }
    let mut changes: Vec<fn(&mut Local)> = vec![
        |it| it.queue = Err("input/output error".into()),
        |it| it.database = Err("input/output error".into()),
        |it| it.files = Err("input/output error".into()),
        |it| it.disks = vec![Err("input/output error".into())],
        |it| it.inbound = Err("input/output error".into()),
        |it| it.dismissed = Err("input/output error".into()),
        |it| it.services = Err("input/output error".into()),
        |it| it.backups = Err("input/output error".into()),
        |it| it.renewal = Err("input/output error".into()),
        |it| it.admin_two_factor = Err("input/output error".into()),
    ];
    changes.push(|it| {
        it.accounts.as_mut().unwrap().unreadable =
            vec![("alice@example.com".into(), "input/output error".into())];
    });
    for change in changes {
        let mut local = healthy();
        change(&mut local);
        let report = evaluate(&local, None);
        assert_eq!(result(&report, id), Some(Outcome::Problem));
        assert!(detail(&report, id).contains("input/output error"));
    }
}

/// The pages of the database that the trees of `kind` (tables or indexes)
/// begin on, by name.
fn roots(server: &Server, kind: &str) -> (u32, Vec<(String, u32)>) {
    let conn = Connection::open(server.db()).unwrap();
    conn.pragma_update(None, "wal_checkpoint", "TRUNCATE")
        .unwrap();
    let size = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    let roots = conn
        .prepare("SELECT name, rootpage FROM sqlite_master WHERE type = ?1 AND rootpage > 1")
        .unwrap()
        .query_map([kind], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    (size, roots)
}

fn overwrite(db: &Path, page: u32, size: u32) {
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::options().write(true).open(db).unwrap();
    file.write_all_at(&vec![0xff; size as usize], u64::from((page - 1) * size))
        .unwrap();
}

/// Damage to any table is found, also to one that no check reads.
#[test]
fn damage_anywhere_in_the_database_is_a_problem() {
    let id = "data_readable";
    let server = Server::set_up();
    let trees = ["table", "index"].map(|kind| (kind, roots(&server, kind)));
    let whole = std::fs::read(server.db()).unwrap();
    let mut seen = BTreeSet::new();
    for (kind, (size, roots)) in trees {
        for (name, page) in roots {
            // Another file each time, as after a backup was restored.
            std::fs::remove_file(server.db()).unwrap();
            std::fs::write(server.db(), &whole).unwrap();
            overwrite(&server.db(), page, size);
            match Local::gather(&server.config()) {
                Ok(local) => {
                    let report = evaluate(&local, None);
                    assert_eq!(result(&report, id), Some(Outcome::Problem), "{name}");
                    let text = detail(&report, id);
                    assert!(kind == "index" || text.contains(&name), "{name}: {text}");
                }
                // Without its settings there is nothing to check.
                Err(_) => assert!(name.contains("settings"), "{name}"),
            }
            seen.insert(name);
        }
    }
    for table in ["sieve_scripts", "dav_shares", "greylist"] {
        assert!(seen.contains(table), "{table}: {seen:?}");
    }
}

/// A large database is not read to its end each time somebody looks at the
/// console, and the report does not say that it was.
#[test]
fn looking_for_damage_has_a_time_limit() {
    use std::time::Instant;
    let server = Server::set_up();
    server.sql(
        "CREATE TABLE large (number INTEGER PRIMARY KEY, text TEXT);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000)
         INSERT INTO large SELECT i, hex(zeroblob(50)) FROM n;",
    );
    let mut conn = Connection::open(server.db()).unwrap();
    let tables = local::tables(&conn).unwrap();
    assert!(tables.len() > 10);
    let long = Duration::from_secs(600);
    let mut look =
        |each, all| local::look_through(&mut conn, &tables, each, &Deadline::of(all)).unwrap();
    let all = Looked {
        through: tables.len(),
        ..Looked::default()
    };
    assert_eq!(look(long, long), all);
    let started = Instant::now();
    let some = look(Duration::from_micros(1), long);
    assert!(some.begun.contains(&"large".to_string()));
    assert_eq!(
        (some.through + some.begun.len(), some.left),
        (tables.len(), 0)
    );
    let none = look(long, Duration::ZERO);
    assert_eq!((none.through, none.left), (0, tables.len()));
    assert!(all.is_enough() && !none.is_enough());
    assert!(started.elapsed() < long);
    // It works as before afterwards, for whatever else is asked.
    let count = |conn: &Connection| -> i64 {
        conn.query_row("SELECT SUM(number) FROM large", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(count(&conn), 20_000_100_000);

    let mut local = healthy();
    let large = Looked {
        begun: vec!["large".into()],
        ..all
    };
    local.database = Ok(large);
    let report = evaluate(&local, None);
    assert_eq!(result(&report, "data_readable"), Some(Outcome::Ok));
    assert!(detail(&report, "data_readable").contains("only begun (large)"));

    // A value that a later version of a table no longer allows is no damage.
    server.sql(
        "CREATE TABLE strict_one (a INTEGER CHECK (a > 0));
         PRAGMA ignore_check_constraints = ON;
         INSERT INTO strict_one VALUES (-1);",
    );
    let one = ["strict_one".to_string()];
    let looked = local::look_through(&mut conn, &one, long, &Deadline::far()).unwrap();
    assert_eq!(looked.through, 1);
}

fn quota(address: &str, bytes: i64) -> Quota {
    Quota {
        address: address.to_string(),
        bytes,
        created: Some(NOW - DAY),
    }
}

/// The count of an account's own database, which its quota is held against.
#[test]
fn a_mailbox_whose_database_is_damaged_is_named() {
    let server = Server::set_up();
    crate::db::set_mailbox_quota(server.db(), "alice@example.com", Some(1 << 30)).unwrap();
    // One that was never opened has none, which is fine.
    assert!(server.gather().accounts.unwrap().unreadable.is_empty());
    let path = crate::imap_state::state_db_path(&server.mail_root(), DOMAIN, "alice");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "x".repeat(5000)).unwrap();
    let report = evaluate(&server.gather(), None);
    assert_eq!(result(&report, "data_readable"), Some(Outcome::Problem));
    assert!(detail(&report, "data_readable").contains("alice@example.com"));
}

/// After an update, the services bring each account up to date and add its
/// indexes while it is in use.
#[test]
fn an_account_that_is_being_updated_is_not_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let mail = dir.path();
    crate::maildir::deliver(mail, DOMAIN, "alice", b"Subject: hi\r\n\r\n").unwrap();
    crate::imap_state::list_folder_summaries(mail, DOMAIN, "alice").unwrap();
    let open = |account: &str| {
        let path = crate::imap_state::state_db_path(mail, DOMAIN, account);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        Connection::open(path).unwrap()
    };
    let indexes = open("alice");
    indexes
        .execute_batch(
            "UPDATE account_settings SET used_bytes = 95;
             UPDATE schema_version SET version = 5;
             BEGIN IMMEDIATE;
             CREATE INDEX another ON messages(size);",
        )
        .unwrap();
    // One that nobody can read for the moment, and one from long ago.
    let locked = open("bob");
    locked
        .execute_batch(
            "CREATE TABLE account_settings (singleton INTEGER, used_bytes INTEGER);
             INSERT INTO account_settings VALUES (1, 95);
             BEGIN EXCLUSIVE;",
        )
        .unwrap();
    open("carol")
        .execute_batch("CREATE TABLE account_settings (singleton INTEGER, quota_bytes INTEGER)")
        .unwrap();
    let quota = |account: &str| quota(&format!("{account}@{DOMAIN}"), 100);
    let mut accounts = Accounts {
        quotas: ["bob", "carol", "alice"].map(quota).into(),
        ..Accounts::default()
    };
    let mut sizes = Sizes::default();
    accounts.measure(mail, &mut sizes, NOW, &Deadline::far());
    assert_eq!(accounts.unreadable, []);
    assert_eq!(accounts.near_quota, [("alice@example.com".to_string(), 95)]);
    assert_eq!(accounts.not_measured, 1);

    // What was found before still counts when there is no time.
    let mut again = Accounts {
        quotas: accounts.quotas,
        ..Accounts::default()
    };
    again.measure(mail, &mut sizes, NOW, &Deadline::of(Duration::ZERO));
    assert_eq!(again.near_quota, accounts.near_quota);
    assert_eq!(again.not_measured, 1);
}

/// Where there is never time for all mailboxes, it is not always the same
/// ones that are left out, and what is known does not come and go.
#[test]
fn every_mailbox_has_its_turn() {
    let dir = tempfile::tempdir().unwrap();
    let mail = dir.path();
    let account = |number: usize| format!("user{number:02}@{DOMAIN}");
    let many = 40;
    for number in 0..many {
        let user = format!("user{number:02}");
        let path = crate::imap_state::state_db_path(mail, DOMAIN, &user);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        if number == 33 {
            std::fs::write(&path, "x".repeat(5000)).unwrap();
            continue;
        }
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE account_settings (singleton INTEGER, used_bytes INTEGER);
             INSERT INTO account_settings VALUES (1, 95);",
        )
        .unwrap();
    }
    let look = |sizes: &mut Sizes, time| {
        let mut accounts = Accounts {
            quotas: (0..many)
                .map(|number| quota(&account(number), 100))
                .collect(),
            ..Accounts::default()
        };
        accounts.measure(mail, sizes, NOW, &time);
        accounts
    };
    let mut sizes = Sizes::default();
    let mut left = many;
    let mut looks = 0;
    let mut time = Duration::from_micros(100);
    let mut damaged = false;
    while left > 0 {
        let accounts = look(&mut sizes, Deadline::of(time));
        assert!(accounts.not_measured <= left);
        let known = accounts.near_quota.len() + accounts.unreadable.len();
        assert_eq!(known + accounts.not_measured, many);
        assert!(!damaged || accounts.unreadable.len() == 1);
        damaged = !accounts.unreadable.is_empty();
        left = accounts.not_measured;
        looks += 1;
        time = time * 11 / 10;
    }
    assert!(damaged && looks > 1);
    // One that was repaired, and one that is gone or has no quota any more.
    let path = crate::imap_state::state_db_path(mail, DOMAIN, "user33");
    std::fs::remove_file(path).unwrap();
    assert!(look(&mut sizes, Deadline::far()).unreadable.is_empty());
    let mut none = Accounts::default();
    none.measure(mail, &mut sizes, NOW, &Deadline::far());
    assert_eq!(
        look(&mut sizes, Deadline::of(Duration::ZERO)).not_measured,
        many
    );

    // `rmail_ctl doctor` keeps nothing, and begins anywhere.
    let begin = || {
        let mut sizes = Sizes::default();
        look(&mut sizes, Deadline::of(Duration::ZERO));
        sizes.next
    };
    let first = begin();
    assert!((0..10_000).any(|_| begin() != first));
}

/// What was put right is seen at the next check and not a round later, and
/// what there was no time to look at again says how old it is.
#[test]
fn what_is_wrong_with_a_mailbox_is_looked_at_again_first() {
    let dir = tempfile::tempdir().unwrap();
    let mail = dir.path();
    let state = |number: usize| {
        let path = crate::imap_state::state_db_path(mail, DOMAIN, &format!("user{number:03}"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    };
    let holds = |number: usize, bytes: i64| {
        std::fs::remove_file(state(number)).unwrap_or_default();
        let conn = Connection::open(state(number)).unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE account_settings (singleton INTEGER, used_bytes INTEGER);
             INSERT INTO account_settings VALUES (1, {bytes});"
        ))
        .unwrap();
    };
    let address = |number: usize| format!("user{number:03}@{DOMAIN}");
    for number in 0..3 {
        std::fs::write(state(number), "x".repeat(5000)).unwrap();
    }
    let look = |sizes: &mut Sizes, now: i64, some: &[usize], time: &Deadline| {
        let mut accounts = Accounts {
            quotas: some.iter().map(|it| quota(&address(*it), 100)).collect(),
            ..Accounts::default()
        };
        accounts.measure(mail, sizes, now, time);
        accounts
    };
    let none = Deadline::of(Duration::ZERO);

    // Three of which two are put right, with next to no time each time.
    let mut sizes = Sizes::default();
    let three = [0, 1, 2];
    let found = look(&mut sizes, NOW, &three, &Deadline::far());
    assert_eq!((found.unreadable.len(), found.earlier.len()), (3, 0));
    let found = look(&mut sizes, NOW + 7200, &three, &none);
    assert_eq!((found.unreadable.len(), found.earlier.len()), (3, 3));
    let mut local = healthy();
    local.now = NOW + 7200;
    local.accounts = Ok(found);
    let report = evaluate(&local, None);
    let text = detail(&report, "data_readable");
    assert!(
        text.contains("user001@example.com, as seen 2 hours ago"),
        "{text}"
    );
    holds(0, 5);
    holds(1, 95);
    let found = look(&mut sizes, NOW + 7300, &three, &Deadline::far());
    assert_eq!(found.unreadable.len(), 1);
    assert_eq!(found.near_quota, [(address(1), 95)]);
    assert!(found.earlier.is_empty());
    let found = look(&mut sizes, NOW + 7300 + 7200, &three, &none);
    local.now = NOW + 7300 + 7200;
    local.accounts = Ok(found);
    let report = evaluate(&local, None);
    let text = detail(&report, "mailbox_quota");
    assert!(
        text.contains("user001@example.com (95% 2 hours ago)"),
        "{text}"
    );

    // The address is somebody else's by now, and nothing is known of theirs.
    let mut accounts = Accounts {
        quotas: vec![Quota {
            created: Some(NOW + 1),
            ..quota(&address(2), 100)
        }],
        ..Accounts::default()
    };
    accounts.measure(mail, &mut sizes, NOW + 20_000, &none);
    assert_eq!((accounts.unreadable.len(), accounts.not_measured), (0, 1));

    // It comes before all others, wherever those go on. With hardly more time
    // each time, one that is enough for it is not enough for many.
    let all = (0..40).collect::<Vec<_>>();
    for number in 0..39 {
        holds(number, 5);
    }
    std::fs::write(state(39), "x".repeat(5000)).unwrap();
    let mut sizes = Sizes::default();
    look(&mut sizes, NOW, &all, &Deadline::far());
    let mut time = Duration::from_micros(20);
    loop {
        sizes.next = Some(address(0));
        let found = look(&mut sizes, NOW + 1, &all, &Deadline::of(time));
        assert_eq!((found.unreadable.len(), found.not_measured), (1, 0));
        if found.earlier.is_empty() {
            break;
        }
        time = time * 11 / 10;
    }
    assert!(sizes.next < Some(address(39)), "{:?}", sizes.next);

    // However many are wrong, the others have their turn as well.
    let mut sizes = Sizes::default();
    let many = local::MAX_AGAIN + 20;
    let all = (0..many).collect::<Vec<_>>();
    for number in all.iter().skip(1) {
        std::fs::write(state(*number), "x".repeat(5000)).unwrap();
    }
    look(&mut sizes, NOW, &all, &Deadline::far());
    let mut time = Duration::from_micros(20);
    let mut turns = BTreeSet::new();
    while turns.len() < 5 {
        look(&mut sizes, NOW + 1, &all, &Deadline::of(time));
        turns.insert(sizes.next.clone());
        time = time * 11 / 10;
    }
}

/// A service that keeps the database locked is not a slow disk.
#[test]
fn a_locked_database_is_called_locked() {
    let server = Server::new();
    let conn = Connection::open(server.db()).unwrap();
    conn.execute_batch("CREATE TABLE settings (key TEXT, value TEXT); BEGIN EXCLUSIVE;")
        .unwrap();
    let time = Deadline::of(Duration::from_millis(300));
    let error = Local::gather_by(&server.config(), &time, &Memory::default()).err();
    let error = format!("{:#}", error.unwrap());
    assert!(error.contains("locked"), "{error}");
    assert!(!error.contains(super::deadline::TOO_LONG), "{error}");
}

#[tokio::test]
async fn one_domain_alone() {
    let local = healthy();
    let report = evaluate(&local, None).for_domain(DOMAIN);
    assert!(!report.checks.is_empty());
    assert!(
        report
            .checks
            .iter()
            .all(|check| check.subject() == Some(DOMAIN))
    );
    assert_eq!(
        report.summary.not_checked + report.summary.ok,
        report.checks.len()
    );
    let nothing = evaluate(&local, None).for_domain("com");
    assert!(nothing.checks.is_empty());
}

// ---------------------------------------------------------------------------
// Reading a server

/// Every file below `dir` with its contents, and the time it was changed.
fn contents(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>, std::time::SystemTime)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let (path, meta) = (entry.path(), entry.metadata().unwrap());
        let data = meta.is_file().then(|| std::fs::read(&path).unwrap());
        // SQLite's shared memory is not data, and changes with each reader.
        if !path.to_string_lossy().ends_with("-shm") {
            found.push((path.clone(), data, meta.modified().unwrap()));
        }
        if meta.is_dir() {
            found.extend(contents(&path));
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn a_check_writes_nothing() {
    let server = Server::set_up();
    server.set(&[
        ("global.listeners.imap", serde_json::json!(["127.0.0.1:1"])),
        ("global.listeners.smtp", serde_json::json!(["127.0.0.1:1"])),
        (
            "global.listeners.webmail",
            serde_json::json!(["127.0.0.1:1"]),
        ),
        ("global.listeners.admin", serde_json::json!(["127.0.0.1:1"])),
    ]);
    let queue = server.mail_root().join("outbound/maildrop/queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::write(queue.join("1.eml"), "Subject: hi\r\n\r\n").unwrap();
    // As while the services run: a connection keeps the log open.
    let open = Connection::open(server.db()).unwrap();
    open.execute_batch("CREATE TABLE held (a); INSERT INTO held VALUES (1);")
        .unwrap();
    let _: i64 = open
        .query_row("SELECT COUNT(*) FROM held", [], |row| row.get(0))
        .unwrap();
    let before = contents(server.dir.path());
    let local = server.gather();
    let zone = Zone::of(HOST, IP);
    let probes = probe(&zone, &local, &Options::default()).await;
    let report = evaluate(&local, Some(&probes));
    assert!(report.checks.len() > 30);
    assert_eq!(contents(server.dir.path()), before);
}

#[test]
fn a_server_that_is_not_there_is_not_made() {
    let server = Server::new();
    Local::gather(&server.config()).err().unwrap();
    assert!(!server.db().exists());
    Local::gather("/nonexistent/config.toml").err().unwrap();
    // Not a database.
    std::fs::write(server.db(), "x".repeat(5000)).unwrap();
    Local::gather(&server.config()).err().unwrap();
}

/// A database from before most of the tables existed.
#[test]
fn an_old_database_is_read_as_it_is() {
    let server = Server::new();
    server.sql(
        "CREATE TABLE mailboxes(address TEXT PRIMARY KEY, password_hash TEXT, created_at INTEGER,
                                quota_bytes INTEGER);
         CREATE TABLE aliases(address TEXT PRIMARY KEY, targets TEXT NOT NULL);
         CREATE TABLE catchalls(domain TEXT PRIMARY KEY, target TEXT);
         INSERT INTO mailboxes VALUES ('alice@example.com', NULL, NULL, NULL);",
    );
    let local = server.gather();
    assert_eq!(local.accounts.as_ref().unwrap().addresses.len(), 1);
    assert!(local.dismissed.as_ref().is_ok_and(|it| it.is_empty()));
    assert!(local.backups.as_ref().is_ok_and(|it| it.offsite.is_none()));
    // Starting the services adds what is missing; until then it is said.
    let report = evaluate(&local, None);
    assert_eq!(result(&report, "data_readable"), Some(Outcome::Problem));
    crate::db::init_db(server.db()).unwrap();
    crate::settings::open(server.db()).unwrap();
    let report = evaluate(&server.gather(), None);
    assert_eq!(result(&report, "data_readable"), Some(Outcome::Ok));
}

/// Run the test `name` again as root of a namespace of its own, where it can
/// give files away and mount something. Whether this is already there. Not
/// every machine lets its users do that, and then the test is left out.
pub(super) fn in_a_namespace(name: &str) -> bool {
    const INSIDE: &str = "RMAIL_TEST_IN_A_NAMESPACE";
    if std::env::var_os(INSIDE).is_some() {
        return true;
    }
    let inside = || {
        let mut command = std::process::Command::new("unshare");
        command.args(["--user", "--map-root-user", "--map-auto", "--mount", "--"]);
        command
    };
    let works = inside()
        .args(["sh", "-c", "mount -t tmpfs none /mnt && chown 1 /mnt"])
        .output();
    if !works.is_ok_and(|output| output.status.success()) {
        // Past the test runner, which only shows what failing tests print.
        let _ = writeln!(
            std::io::stderr(),
            "test {name} LEFT OUT: users cannot make namespaces here"
        );
        return false;
    }
    let output = inside()
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

#[test]
fn what_is_in_a_mailbox_is_looked_at() {
    if !in_a_namespace("checkup::tests::what_is_in_a_mailbox_is_looked_at") {
        return;
    }
    let give = |path: &Path, uid| std::os::unix::fs::lchown(path, Some(uid), None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mail, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
    std::fs::write(&db, "").unwrap();
    for account in ["alice", "bob"] {
        crate::maildir::deliver(&mail, DOMAIN, account, b"Subject: hi\r\n\r\n").unwrap();
        crate::imap_state::list_folder_summaries(&mail, DOMAIN, account).unwrap();
    }
    let account = mail.join("example.com/alice");
    let maildir = account.join("Maildir");
    crate::maildir::ensure_maildir(&maildir.join(".Work")).unwrap();
    std::fs::create_dir(account.join("more")).unwrap();
    for end in ["-wal", "-shm"] {
        let name = format!("{}{end}", crate::imap_state::STATE_DB_FILENAME);
        std::fs::write(maildir.join(name), "").unwrap();
    }
    fn all(path: &Path, into: &mut Vec<PathBuf>) {
        into.push(path.to_path_buf());
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                all(&entry.unwrap().path(), into);
            }
        }
    }
    let mut paths = Vec::new();
    all(dir.path(), &mut paths);
    paths.iter().for_each(|path| give(path, 1));
    // These are root's by nature, and the services do without them.
    for name in ["lost+found", ".snapshots", "Maildir/.snapshots"] {
        std::fs::create_dir(account.join(name)).unwrap();
    }
    let user = super::access::ServiceUser::made(1, "rmail", &[(1, "rmail")]);
    let look = || local::files(&mail, &db, Some(&user), &Deadline::far()).unwrap();
    let files = look();
    assert!(files.foreign.is_empty(), "{:?}", files.foreign);
    assert!(files.closed.is_empty() && files.partly.is_none());

    let mut tried = 0;
    for path in paths.iter().filter(|path| path.starts_with(&account)) {
        give(path, 0);
        assert_eq!(look().foreign, std::slice::from_ref(path));
        give(path, 1);
        tried += 1;
    }
    assert!(tried > 15, "{tried}");

    // With so many there is no need to find all of them.
    for number in 0..2_100 {
        std::fs::write(account.join(number.to_string()), "").unwrap();
    }
    let files = look();
    let enough = Some(Cut::Enough(2_000));
    assert_eq!((files.foreign.len(), files.partly), (2_000, enough));
}

#[test]
fn time_that_is_up_is_not_everything_looked_at() {
    let dir = tempfile::tempdir().unwrap();
    for number in 0..10 {
        crate::maildir::deliver(dir.path(), DOMAIN, &number.to_string(), b"hi").unwrap();
    }
    let mailboxes = (0..10).map(|it| (dir.path().join(DOMAIN).join(it.to_string()), None));
    let mailboxes = mailboxes.collect::<Vec<_>>();
    let look = |deadline: &Deadline| {
        let mut seen = Vec::new();
        let all = local::look_into(mailboxes.clone(), deadline, |path, _| {
            seen.push(path.to_path_buf());
            Some(None)
        });
        (all, seen)
    };
    assert_eq!(
        look(&Deadline::of(std::time::Duration::ZERO)),
        (false, Vec::new())
    );
    let (all, seen) = look(&Deadline::far());
    assert!(all);
    // What is needed most comes first, in every mailbox.
    let first = seen.iter().take(70);
    assert_eq!(first.filter(|it| it.ends_with("Maildir")).count(), 10);
    assert_eq!(seen.len(), 80);
    // One that is not to be gone into.
    let mut seen = 0;
    assert!(local::look_into(mailboxes, &Deadline::far(), |_, _| {
        seen += 1;
        None
    }));
    assert_eq!(seen, 10);
}

#[test]
fn what_is_wrong_on_disk_is_found() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::set_up();
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let account = server.mail_root().join("example.com/alice");
    std::fs::create_dir_all(&account).unwrap();
    mode(&account, 0o755);
    mode(&server.db(), 0o644);
    // Closed further up, neither can be reached.
    mode(server.dir.path(), 0o700);
    assert!(!local::others_can_read(&account));
    // Whether everything above lets others in depends on the machine.
    mode(server.dir.path(), 0o755);
    mode(&server.mail_root(), 0o755);
    mode(&server.mail_root().join("example.com"), 0o755);
    // A disk of its own has this, which belongs to root and is closed.
    for name in ["lost+found", ".snapshots"] {
        std::fs::create_dir(server.mail_root().join(name)).unwrap();
        assert!(local::is_foreign_by_nature(name.as_ref()));
    }
    assert!(!local::is_foreign_by_nature("example.com".as_ref()));
    let files = server.gather().files.unwrap();
    assert!(files.foreign.is_empty());
    assert_eq!(
        files.exposed.contains(&account),
        local::others_can_read(server.dir.path())
    );
    mode(&account, 0o700);
    mode(&server.db(), 0o600);
    assert!(!server.gather().files.unwrap().exposed.contains(&account));

    // Somebody put a link to something of root's in the place of a folder.
    if !crate::privileges::is_root() {
        let domain = server.mail_root().join("example.net");
        let inside = server.mail_root().join("example.com/bob");
        for link in [&domain, &inside] {
            std::os::unix::fs::symlink("/usr", link).unwrap();
        }
        let files = server.gather().files.unwrap();
        for link in [&domain, &inside] {
            assert!(files.foreign.contains(link));
            assert_eq!(files.links[link], (link.clone(), Some("/usr".into())));
            std::fs::remove_file(link).unwrap();
        }
        // What is in there is none of rMail's.
        assert_eq!(files.foreign.len(), 2, "{:?}", files.foreign);
        // Nor what is behind one in a mailbox.
        for place in ["Maildir", "Maildir/new"] {
            let link = account.join(place);
            std::os::unix::fs::symlink("/usr", &link).unwrap();
            let files = server.gather().files.unwrap();
            assert_eq!(files.foreign, std::slice::from_ref(&link));
            assert_eq!(files.links[&link], (link.clone(), Some("/usr".into())));
            std::fs::remove_file(&link).unwrap();
            std::fs::create_dir(link).unwrap();
        }
        std::fs::remove_dir_all(account.join("Maildir")).unwrap();
    }

    server.sql(&format!(
        "INSERT INTO mailboxes (address, password_hash) VALUES
         ('weak@example.com', '$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA'),
         ('old@example.com', '$6$salt$hash');
         INSERT INTO catchalls (domain, target) VALUES ('example.com', 'alice@example.com');
         {}
         INSERT INTO app_passwords (account, name, digest, created_at, last_used_at) VALUES
         ('alice@example.com', 'Old phone', 'a', 1, 2),
         ('alice@example.com', 'New phone', 'b', 1, strftime('%s','now'));",
        crate::two_factor::SCHEMA
    ));
    let accounts = server.gather().accounts.unwrap();
    assert_eq!(accounts.weak, ["weak@example.com"]);
    assert_eq!(accounts.unusable, ["old@example.com"]);
    assert_eq!(accounts.catchalls.len(), 1);
    assert_eq!(
        accounts.unused_app_passwords,
        [("alice@example.com".to_string(), "Old phone".to_string())]
    );
}

#[test]
fn a_full_mailbox_and_a_relay_that_refuses_are_found() {
    use crate::transport::{self, RouteAction};
    let server = Server::set_up();
    crate::maildir::deliver(&server.mail_root(), DOMAIN, "alice", b"Subject: hi\r\n\r\n").unwrap();
    // Indexes the message, as whoever opens the account does.
    crate::imap_state::list_folder_summaries(&server.mail_root(), DOMAIN, "alice").unwrap();
    crate::db::set_mailbox_quota(server.db(), "alice@example.com", Some(8)).unwrap();
    let action = RouteAction::Relay {
        host: "relay.example.net".into(),
        port: 587,
        implicit_tls: false,
        username: Some("rmail".into()),
        password: Some("stale-secret".into()),
    };
    transport::set_route(&server.db(), "*", action).unwrap();
    let route = transport::lookup(&server.db(), "example.org")
        .unwrap()
        .unwrap();
    transport::record_auth_failure(&server.db(), &route, "535 5.7.8 rejected").unwrap();
    let local = server.gather();
    let full = &local.accounts.as_ref().unwrap().near_quota;
    assert_eq!(full.len(), 1);
    assert!(full[0].1 >= 100);
    assert_eq!(local.smarthost, Ok(Some("relay.example.net".to_string())));
    let report = evaluate(&local, None);
    assert_eq!(result(&report, "relay_sign_in"), Some(Outcome::Problem));
    assert_eq!(result(&report, "mailbox_quota"), Some(Outcome::Warning));
    let text = serde_json::to_string(&report).unwrap();
    assert!(text.contains("relay.example.net") && !text.contains("stale-secret"));
}

#[test]
fn passwords_as_every_version_stored_them_are_strong_enough() {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let made = argon2::Argon2::default()
        .hash_password(b"a password", &salt)
        .unwrap()
        .to_string();
    assert_eq!(local::judge_hash(&made), local::Hash::Good);
    for text in ["", "plain:secret", "$1$a$b", "$argon2id$", "\0\u{ff}"] {
        assert_eq!(local::judge_hash(text), local::Hash::Unusable, "{text:?}");
    }
}

#[test]
fn the_queue_is_read_whatever_is_in_it() {
    let server = Server::set_up();
    let queue = server.mail_root().join("outbound/maildrop/queue");
    std::fs::create_dir_all(&queue).unwrap();
    let mut old = crate::outbound::QueueControl::default_with_timestamp(1_000);
    old.attempts = 3;
    old.last_error = Some("451 4.7.1 try later \u{1b}[2J".to_string());
    for (name, control) in [
        ("old", serde_json::to_vec(&old).unwrap()),
        ("broken", b"{".to_vec()),
        ("huge", vec![b' '; 1 << 20]),
    ] {
        std::fs::write(queue.join(format!("{name}.eml")), "\r\n").unwrap();
        std::fs::write(queue.join(format!("{name}.eml.json")), control).unwrap();
    }
    std::fs::write(queue.join("alone.eml"), "\r\n").unwrap();
    let failed = server.mail_root().join("outbound/failed");
    std::fs::create_dir_all(&failed).unwrap();
    std::fs::write(failed.join("1.eml"), "\r\n").unwrap();
    let local = server.gather();
    let found = local.queue.as_ref().unwrap();
    assert_eq!((found.waiting, found.retrying, found.failed), (4, 1, 1));
    assert_eq!(found.oldest, Some(1_000));
    let report = evaluate(&local, None);
    let text = detail(&report, "queue");
    assert!(text.contains("451 4.7.1 try later"), "{text}");
    assert!(!text.contains('\u{1b}'));
}

/// A long history on a slow disk is read as far as there is time, and in
/// pieces from its end.
#[test]
fn a_long_history_is_read_as_far_as_there_is_time() {
    let server = Server::set_up();
    server.set(&[
        ("global.listeners.smtp", serde_json::json!(["[::]:25"])),
        ("global.listeners.smtps", serde_json::json!(["[::]:465"])),
    ]);
    let config = server.gather().config;
    let path = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = Connection::open(&path).unwrap();
    // One message a second, and long ago a connection from outside.
    let now = local::unix_now();
    let seconds = 200_000;
    conn.execute_batch(&format!(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
         direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT, facts TEXT);
         CREATE INDEX events_timestamp ON events(timestamp_ms, id);
         WITH RECURSIVE n(i) AS (SELECT {seconds} UNION ALL SELECT i - 1 FROM n WHERE i > 0)
         INSERT INTO events (timestamp_ms, service, direction, kind, phase, peer_addr, local_addr)
         SELECT ({now} - i) * 1000, 'smtpd', 'inbound', 'message', 'accepted',
                iif(i = {seconds}, '8.8.8.8:4000', '192.168.1.5:4000'),
                iif(i = {seconds}, '192.168.1.2:25', '192.168.1.2:465')
         FROM n;"
    ))
    .unwrap();
    let look = |config: &_, deadline: &Deadline| {
        local::history(
            &server.mail_root(),
            config,
            now,
            &Passed::default(),
            deadline,
        )
    };
    let two_days = 2 * DAY as u64;
    let all = look(&config, &Deadline::far()).unwrap();
    assert_eq!(all.inbound, Some(now - seconds));
    assert_eq!((all.busiest_day, all.from), (two_days, None));

    let none = Err(super::deadline::TOO_LONG.to_string());
    assert_eq!(look(&config, &Deadline::of(Duration::ZERO)), none);
    // However fast this machine is, there is a time that is enough for some.
    let mut time = Duration::from_micros(200);
    let mut some = 0;
    loop {
        match look(&config, &Deadline::of(time)) {
            Err(error) => assert_eq!(error, super::deadline::TOO_LONG),
            Ok(part) => {
                let Some(from) = part.from else {
                    assert_eq!(part, all);
                    break;
                };
                some += 1;
                assert_eq!(part.inbound, None);
                let counted = (now - from + 1) as u64;
                assert_eq!(part.busiest_day, counted.min(two_days));
            }
        }
        time = time * 5 / 4;
    }
    assert!(some > 0);

    // With a limit there is nothing to count, and one connection is enough.
    let mut limited = config.clone();
    limited.security.submission_max_messages_per_user_per_day = 500;
    conn.execute(
        "UPDATE events SET peer_addr = '8.8.8.8:1', local_addr = '192.168.1.2:25'
         WHERE timestamp_ms = ?1",
        [(now - 700) * 1000],
    )
    .unwrap();
    let found = look(&limited, &Deadline::far()).unwrap();
    assert_eq!(found.inbound, Some(now - 700));
    assert_eq!((found.busiest_day, found.from), (0, None));
}

/// Whether mail passed is looked for in the same record, and never said to be
/// "no" where there was no time to look.
#[test]
fn mail_that_passed_is_found_as_far_as_there_is_time() {
    let server = Server::set_up();
    server.set(&[
        ("global.listeners.smtp", serde_json::json!(["[::]:25"])),
        (
            "security.submission_max_messages_per_user_per_day",
            serde_json::json!(500),
        ),
    ]);
    let config = server.gather().config;
    let path = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = Connection::open(&path).unwrap();
    // Somebody tries the port all the time. The last message came three days
    // ago, and the last one left twenty days ago.
    let now = local::unix_now();
    let (came, left) = (now - 3 * DAY, now - 20 * DAY);
    conn.execute_batch(&format!(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
         direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT);
         CREATE INDEX events_timestamp ON events(timestamp_ms, id);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
         INSERT INTO events (timestamp_ms, service, direction, kind, phase, peer_addr, local_addr)
         SELECT ({now} - i * 40) * 1000, 'smtpd', 'inbound', 'connection', 'opened',
                '8.8.8.8:4000', '192.168.1.2:25' FROM n;
         INSERT INTO events (timestamp_ms, service, direction, kind, phase, peer_addr, local_addr)
         VALUES ({came}000, 'smtpd', 'inbound', 'message', 'accepted',
                 '8.8.8.8:4000', '192.168.1.2:25'),
                ({left}000, 'outbound', 'outbound', 'delivery', 'delivered', NULL, NULL),
                ({now}000 - 35 * 86400000, 'smtpd', NULL, 'connection', 'opened', NULL, NULL);"
    ))
    .unwrap();
    let look = |passed: &Passed, deadline: &Deadline| {
        local::history(&server.mail_root(), &config, now, passed, deadline)
    };
    let nothing = Passed::default();
    let all = look(&nothing, &Deadline::far()).unwrap();
    assert_eq!((all.received, all.delivered), (seen(came), seen(left)));
    assert_eq!((all.inbound, all.from), (Some(now - 40), None));

    let mut time = Duration::from_micros(200);
    let mut some = 0;
    loop {
        if let Ok(part) = look(&nothing, &Deadline::of(time)) {
            // That was answered at once, whatever became of the others.
            assert_eq!((part.inbound, part.from), (Some(now - 40), None));
            for (last, at) in [(&part.received, came), (&part.delivered, left)] {
                match last.at {
                    Some(found) => assert_eq!((found, last.from), (at, None)),
                    None => assert!(last.from.unwrap() >= at, "{last:?}"),
                }
            }
            if part.delivered.at.is_some() {
                break;
            }
            some += 1;
        }
        time = time * 5 / 4;
    }
    assert!(some > 0);
}

/// Once seen, it is known after the record was cleaned up as well.
#[test]
fn mail_that_passed_is_remembered() {
    let server = Server::set_up();
    server.set(&[("global.listeners.smtp", serde_json::json!(["[::]:25"]))]);
    let path = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
         direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT)",
    )
    .unwrap();
    let kept = server.mail_root().join("run/mail.json");
    server.gather().keep().unwrap();
    assert!(!kept.exists(), "nothing has passed yet");
    let now = local::unix_now();
    let came = |at: i64| {
        conn.execute(
            "INSERT INTO events (timestamp_ms, service, direction, kind, phase, peer_addr, local_addr)
             VALUES (?1, 'smtpd', 'inbound', 'message', 'accepted', '8.8.8.8:4000', '192.168.1.2:25')",
            [at * 1000],
        )
        .unwrap();
    };
    came(now - 2 * DAY);
    let look = || server.gather().received;
    server.gather().keep().unwrap();
    conn.execute("DELETE FROM events", []).unwrap();
    assert_eq!(look().unwrap().at, Some(now - 2 * DAY));
    assert_eq!(server.gather().delivered.unwrap().at, None);
    // No less so when there is no time at all to read it.
    let global = server.gather().config.global;
    let load = |now: i64| Passed::load(&server.mail_root(), &global, now);
    let passed = load(now);
    let none = Err(super::deadline::TOO_LONG.to_string());
    let late = local::or_earlier(none.clone(), Some(now - 2 * DAY));
    assert_eq!(late, Ok(seen(now - 2 * DAY)));
    assert_eq!(local::or_earlier(none.clone(), None), none);
    // An older one does not take its place.
    came(now - 5 * DAY);
    assert_eq!(look().unwrap().at, Some(now - 2 * DAY));

    // It is not written for each message, and what is newer is believed.
    came(now - 2 * DAY + 60);
    server.gather().keep().unwrap();
    assert_eq!(load(now), passed);
    assert_eq!(look().unwrap().at, Some(now - 2 * DAY + 60));
    came(now - DAY);
    server.gather().keep().unwrap();
    assert_ne!(load(now), passed);
    // Nor is a clock that was wrong.
    assert_eq!(
        serde_json::to_value(load(now - 3 * DAY)).unwrap(),
        serde_json::json!({ "host": "mail.example.com", "received": null, "delivered": null })
    );
    // Damage is told of, whatever is known.
    drop(conn);
    std::fs::write(&path, "x".repeat(5000)).unwrap();
    assert!(look().is_err());
}

/// What is in the file is not believed when it cannot be, and whether mail
/// passes has to be seen again under a new name.
#[test]
fn only_what_can_be_true_is_remembered() {
    let server = Server::set_up();
    let file = server.mail_root().join("run/mail.json");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let now = local::unix_now();
    let look = |host: &str, at: i64| {
        let kept = serde_json::json!({ "host": host, "received": at, "delivered": at });
        std::fs::write(&file, kept.to_string()).unwrap();
        let local = server.gather();
        local.keep().unwrap();
        // Nor does anything overflow on the way to the console.
        evaluate(&local, None);
        assert_eq!(
            local.received.unwrap().at,
            local.delivered.as_ref().unwrap().at
        );
        local.delivered.unwrap().at
    };
    let host = "mail.example.com";
    for at in [i64::MIN, i64::MIN / 1000, -1, 0, now + DAY, i64::MAX] {
        assert_eq!(look(host, at), None, "{at}");
    }
    for at in [1, now - DAY] {
        assert_eq!(look(host, at), Some(at));
    }
    assert_eq!(look("mx.example.com", now - DAY), None);
    server.set(&[("global.hostname", serde_json::json!("mx.example.com"))]);
    assert_eq!(look(host, now - DAY), None);
    assert_eq!(look("mx.example.com", now - DAY), Some(now - DAY));
}

/// A named pipe has nobody at its other end, who would be waited for.
#[test]
fn only_files_are_read_and_written_in_run() {
    let server = Server::set_up();
    let run = server.mail_root().join("run");
    std::fs::create_dir_all(&run).unwrap();
    let pipe = |name: &str| {
        let path = run.join(name);
        let _ = std::fs::remove_file(&path);
        let text = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: the path is a string that ends with a zero byte.
        assert_eq!(unsafe { libc::mkfifo(text.as_ptr(), 0o600) }, 0);
    };
    for name in ["mail", "names", "deliverability", "outbound_tls"] {
        pipe(&format!("{name}.json"));
        pipe(&format!("{name}.tmp"));
    }
    let local = server.gather();
    assert_eq!(local.outbound, None);
    assert_eq!(local.sending, None);
    assert_eq!(local.received.unwrap().at, None);
    assert!(super::Probes::load_names(&server.gather()).is_none());
    let seen = healthy().outbound.unwrap();
    seen.save(&server.mail_root()).unwrap();
    assert_eq!(Observed::load(&server.mail_root()), Some(seen));
    std::fs::remove_file(run.join("names.json")).unwrap();
    std::fs::create_dir(run.join("names.json")).unwrap();
    assert!(super::Probes::load_names(&server.gather()).is_none());
}

/// SQLite keeps what it is given, and that is no damage.
#[test]
fn an_account_with_an_odd_date_is_one_without() {
    let server = Server::set_up();
    server.sql(
        "INSERT INTO mailboxes (address, quota_bytes, created_at) VALUES
         ('a@example.com', 1000, 'last summer'), ('b@example.com', 1000, 1.5),
         ('c@example.com', 1000, NULL), ('d@example.com', 1000, 1700000000);",
    );
    let local = server.gather();
    let quotas = &local.accounts.as_ref().unwrap().quotas;
    let created = |address: &str| {
        let quota = quotas.iter().find(|it| it.address == address);
        quota.unwrap().created
    };
    for address in ["a@example.com", "b@example.com", "c@example.com"] {
        assert_eq!(created(address), None, "{address}");
    }
    assert_eq!(created("d@example.com"), Some(1_700_000_000));
    assert_ne!(
        result(&evaluate(&local, None), "data_readable"),
        Some(Outcome::Problem)
    );
}

/// What there was no time for is neither damaged nor in order: no check that
/// goes by it says that all is well.
#[tokio::test]
async fn no_part_that_was_cut_short_is_in_order() {
    // A part that is new has to be thought of here.
    let Local {
        now: _,
        config: _,
        settings: _,
        dismissed: _,
        database: _,
        user: _,
        ipv6: _,
        others_listening: _,
        still_listening: _,
        busiest_day: _,
        history_from: _,
        history_begins: _,
        domains: _,
        services: _,
        certificate: _,
        renewal: _,
        accounts: _,
        admin_two_factor: _,
        smarthost: _,
        refusals: _,
        dmarc_reports: _,
        unrecorded_feedback: _,
        backups: _,
        undelivered_alerts: _,
        disks: _,
        files: _,
        queue: _,
        inbound: _,
        received: _,
        delivered: _,
        guide: _,
        outbound: _,
        sending: _,
    } = healthy();
    type Part = (
        &'static str,
        fn(&mut Local, String),
        &'static [&'static str],
    );
    let unread: &[Part] = &[
        ("settings", |it, why| it.settings = Err(why), &[]),
        ("dismissed", |it, why| it.dismissed = Err(why), &[]),
        ("database", |it, why| it.database = Err(why), &[]),
        ("domains", |it, why| it.domains = Err(why), &["domains"]),
        (
            "services",
            |it, why| it.services = Err(why),
            &["services", "service_write_access"],
        ),
        (
            "renewal",
            |it, why| it.renewal = Err(why),
            &["certificate_renewal"],
        ),
        (
            "accounts",
            |it, why| it.accounts = Err(why),
            &["catchalls", "password_storage", "unused_app_passwords"],
        ),
        (
            "admin",
            |it, why| it.admin_two_factor = Err(why),
            &["admin_two_factor"],
        ),
        (
            "routes",
            |it, why| it.smarthost = Err(why),
            &["reverse_dns", "spf:example.com"],
        ),
        (
            "refusals",
            |it, why| it.refusals = Err(why),
            &["relay_sign_in"],
        ),
        ("reports", |it, why| it.dmarc_reports = Err(why), &[]),
        (
            "complaints",
            |it, why| it.unrecorded_feedback = Err(why),
            &[],
        ),
        (
            "backups",
            |it, why| it.backups = Err(why),
            &["backup", "backup_offsite"],
        ),
        (
            "alerts",
            |it, why| it.undelivered_alerts = Err(why),
            &["alerts"],
        ),
        (
            "disks",
            |it, why| it.disks = vec![Err(why)],
            &["disk_space"],
        ),
        (
            "files",
            |it, why| it.files = Err(why),
            &["data_permissions"],
        ),
        ("queue", |it, why| it.queue = Err(why), &["queue"]),
        (
            "history",
            |it, why| it.inbound = Err(why),
            &["inbound_reachable"],
        ),
        (
            "received",
            |it, why| it.received = Err(why),
            &["inbound_received"],
        ),
        (
            "deliveries",
            |it, why| it.delivered = Err(why),
            &["outbound_delivered"],
        ),
        ("guide", |it, why| it.guide = Err(why), &[]),
    ];
    let probes = probed(&healthy(), &zone(&healthy())).await;
    let known = evaluate(&healthy(), Some(&probes));
    let known = known
        .checks
        .iter()
        .filter(|it| it.result == Outcome::Ok)
        .map(|it| it.id.as_str());
    let known = known.collect::<BTreeSet<_>>();
    let mut looked_for = BTreeSet::new();
    // Whatever no other check answers for is told of with the server's data.
    let mut check = |part: &str, local: &Local, ids: &[&'static str], data, named: &str| {
        let report = evaluate(local, Some(&probes));
        for id in ids {
            assert_ne!(result(&report, id), Some(Outcome::Ok), "{part}: {id}");
            assert_ne!(result(&report, id), Some(Outcome::Problem), "{part}: {id}");
            looked_for.insert(*id);
        }
        assert_eq!(result(&report, "data_readable"), Some(data), "{part}");
        let text = detail(&report, "data_readable");
        assert!(text.contains(named), "{part}: {text}");
    };
    let not_checked = Outcome::NotChecked;
    for (part, cut, ids) in unread {
        for (why, named) in [
            (super::deadline::TOO_LONG, "not enough time to look at "),
            (
                super::deadline::LOCKED,
                "Another program kept the database locked",
            ),
        ] {
            let mut local = healthy();
            cut(&mut local, why.to_string());
            check(part, &local, ids, not_checked, named);
        }
    }

    // And as far as there was time, with none at all.
    let server = Server::set_up();
    let (mail, db, now) = (server.mail_root(), server.db(), local::unix_now());
    std::fs::create_dir_all(mail.join("outbound/maildrop/queue")).unwrap();
    std::fs::write(mail.join("outbound/maildrop/queue/1.eml"), "").unwrap();
    std::fs::create_dir_all(mail.join(DOMAIN)).unwrap();
    let none = Deadline::of(Duration::ZERO);
    let mut local = healthy();
    local.files = Ok(local::files(&mail, &db, None, &none).unwrap());
    check(
        "files",
        &local,
        &["data_permissions"],
        Outcome::Ok,
        "Only part of the mail folders was looked at",
    );
    let mut local = healthy();
    local.queue = Ok(local::queue(&mail, now, &none).unwrap());
    check(
        "queue",
        &local,
        &["queue"],
        Outcome::Ok,
        "Only part of the queue was looked at",
    );
    let mut local = healthy();
    let accounts = local.accounts.as_mut().unwrap();
    accounts.quotas = (0..300)
        .map(|it| quota(&format!("{it}@{DOMAIN}"), 1))
        .collect();
    accounts.measure(&mail, &mut Sizes::default(), now, &none);
    check(
        "sizes",
        &local,
        &["mailbox_quota"],
        not_checked,
        "the databases of 300 mailboxes",
    );
    let mut local = healthy();
    local.history_from = Some(local.now - 7200);
    local.inbound = Ok(None);
    check(
        "history",
        &local,
        &["inbound_reachable"],
        Outcome::Ok,
        "Of the record of connections, only the last 2 hours could be read in time.",
    );
    let mut local = healthy();
    for service in local.services.as_mut().unwrap() {
        service.read_only = None;
    }
    let report = evaluate(&local, None);
    assert_eq!(
        result(&report, "service_write_access"),
        Some(Outcome::NotChecked)
    );
    for looked in [
        Looked {
            through: 0,
            begun: vec!["a".into(), "b".into()],
            left: 0,
        },
        Looked {
            through: 0,
            begun: Vec::new(),
            left: 2,
        },
        Looked {
            through: 7,
            begun: vec!["a".into()],
            left: 2,
        },
    ] {
        let mut local = healthy();
        let named = if looked.through == 0 {
            "the tables of"
        } else {
            "2 tables of"
        };
        local.database = Ok(looked);
        check("tables", &local, &[], not_checked, named);
    }
    // Whatever is not in order anyway shows nothing. These are only there when
    // there is something to say.
    let others = ["domains", "mailbox_quota", "relay_sign_in"];
    for id in looked_for {
        assert!(known.contains(id) || others.contains(&id), "{id}");
    }
}

/// Checking again helps where there was no time, and not where there is more
/// than is ever looked at.
#[test]
fn the_reason_is_the_true_one() {
    for (cut, files, queue) in [
        (
            Cut::Time,
            "in the time there is",
            Some("not enough time to look at each"),
        ),
        (
            Cut::Many(1234),
            "no more than 1234 files and folders",
            Some("holds more than 1234 files"),
        ),
        (Cut::Enough(1234), "After the first 1234 that belong", None),
    ] {
        let mut local = healthy();
        local.files.as_mut().unwrap().partly = Some(cut);
        local.queue.as_mut().unwrap().partly = Some(cut);
        let report = evaluate(&local, None);
        for (id, named) in [("data_permissions", Some(files)), ("queue", queue)] {
            let text = detail(&report, id);
            assert_eq!(result(&report, id), Some(Outcome::NotChecked), "{id}");
            assert!(text.contains(named.unwrap_or_default()), "{text}");
            assert_eq!(text.contains("time"), cut == Cut::Time, "{text}");
        }
        let text = detail(&report, "data_readable");
        assert!(
            text.contains("Only part of the mail folders and the queue"),
            "{text}"
        );
        assert!(!text.contains("slow or busy"), "{text}");
    }
    let mut local = healthy();
    let queue = local.queue.as_mut().unwrap();
    (queue.failed, queue.partly) = (20, Some(Cut::Many(20)));
    let report = evaluate(&local, None);
    assert!(detail(&report, "queue").starts_with("At least 20 messages could not"));
    assert_eq!(local::cut(&Deadline::far(), 7), Cut::Many(7));
    assert_eq!(local::cut(&Deadline::of(Duration::ZERO), 7), Cut::Time);
}

/// However little time there was, a person reads why and not what SQLite
/// calls it.
#[test]
fn time_that_is_up_is_said_in_words() {
    let server = Server::set_up();
    server.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
         INSERT INTO mailboxes (address, quota_bytes) SELECT i || '@example.com', 1 FROM n;",
    );
    let config = server.config();
    let mut time = Duration::ZERO;
    let mut failed = 0;
    loop {
        let found = Local::gather_by(&config, &Deadline::of(time), &Memory::default());
        let said = match &found {
            Ok(local) => {
                let checks = evaluate(local, None).checks;
                checks.into_iter().map(|it| it.detail).collect::<String>()
            }
            Err(error) => {
                failed += 1;
                format!("{error:#}")
            }
        };
        assert!(!said.contains("interrupted"), "{said}");
        if found.is_err() {
            assert!(said.contains(super::deadline::TOO_LONG), "{said}");
        } else if time > Duration::from_secs(1) {
            break;
        }
        time = (time * 3 / 2).max(Duration::from_micros(50));
    }
    assert!(failed > 0);
}

/// One damaged mailbox is a problem however many there was no time for.
#[test]
fn damage_is_named_with_what_there_was_no_time_for() {
    let mut local = healthy();
    let accounts = local.accounts.as_mut().unwrap();
    accounts.not_measured = 286;
    accounts.unreadable = vec![("alice@example.com".into(), "damaged".into())];
    let report = evaluate(&local, None);
    assert_eq!(result(&report, "data_readable"), Some(Outcome::Problem));
    let text = detail(&report, "data_readable");
    for part in [
        "the mailbox of alice@example.com (damaged)",
        "the databases of 286 mailboxes",
        "The services need it as well",
    ] {
        assert!(text.contains(part), "{text}");
    }
}

#[test]
fn what_there_was_time_for_is_said() {
    let mut local = healthy();
    local.inbound = Ok(None);
    local.history_from = Some(local.now - 3 * 3600);
    local.accounts.as_mut().unwrap().quotas = vec![quota("alice@example.com", 1); 3];
    local.accounts.as_mut().unwrap().not_measured = 2;
    local.queue.as_mut().unwrap().partly = Some(Cut::Time);
    local.queue.as_mut().unwrap().waiting = 7;
    let part = |age: i64| Last {
        from: Some(NOW - age),
        ..Last::default()
    };
    local.received = Ok(part(3 * 3600));
    local.delivered = Ok(part(10));
    let report = evaluate(&local, None);
    for (id, part) in [
        ("inbound_reachable", "in the last 3 hours. There was not"),
        (
            "mailbox_quota",
            "how full 2 of 3 mailboxes with a quota are",
        ),
        ("queue", "At least 7 messages are waiting"),
        (
            "inbound_received",
            "arrived in the last 3 hours. There was not",
        ),
        ("outbound_delivered", "only enough time to read the end"),
    ] {
        assert_eq!(result(&report, id), Some(Outcome::NotChecked), "{id}");
        let text = detail(&report, id);
        assert!(text.contains(part), "{text}");
    }
    local.accounts.as_mut().unwrap().near_quota = vec![("bob@example.com".into(), 95)];
    local.history_from = Some(local.now);
    let report = evaluate(&local, None);
    assert_eq!(result(&report, "mailbox_quota"), Some(Outcome::Warning));
    assert!(detail(&report, "mailbox_quota").contains("2 of 3"));
    let text = detail(&report, "inbound_reachable");
    assert!(text.contains("only enough time to read the end"), "{text}");
}

/// A limit that is too low stops mail, and some hours say nothing of a day.
#[test]
fn a_limit_is_only_suggested_by_what_can_carry_it() {
    let hour = 3600;
    let mut local = healthy();
    local.busiest_day = 4000;
    let security = &mut local.config.security;
    security.submission_max_messages_per_user_per_day = 0;
    security.submission_max_messages_per_domain_per_hour = 0;
    let fix = |local: &Local| {
        let checks = evaluate(local, None).checks;
        let check = checks.into_iter().find(|it| it.id == "sending_limits");
        let fix = check.unwrap().fix.unwrap();
        (fix.text, fix.commands)
    };
    for (seconds, why) in [
        (0, "less than a minute"),
        (600, "the last 10 minutes"),
        (23 * hour, "the last 23 hours"),
    ] {
        local.history_from = Some(local.now - seconds);
        let (text, commands) = fix(&local);
        assert!(commands.is_empty(), "{commands:?}");
        assert!(
            text.contains(&format!("only enough time to look at {why} of")),
            "{text}"
        );
        assert!(!text.contains("000"), "{text}");
    }
    local.history_from = Some(local.now - 3 * DAY);
    let (text, commands) = fix(&local);
    assert!(text.contains("8000 is at least twice"), "{text}");
    assert!(text.contains("busiest day of the last 3 days"), "{text}");
    assert_eq!(commands.len(), 2);
    local.history_from = None;
    assert!(fix(&local).0.contains("busiest day of the last week"));
    local.inbound = Err("damaged".into());
    local.busiest_day = 0;
    let (text, commands) = fix(&local);
    assert!(
        commands.is_empty() && text.contains("could not be read"),
        "{text}"
    );
}

/// Nobody can have come in, or sent anything, before the record begins.
#[test]
fn a_short_record_says_how_long_it_is() {
    let said = |begins: Option<i64>| {
        let mut local = healthy();
        local.inbound = Ok(None);
        local.busiest_day = 100;
        local.history_begins = begins.map(|age| local.now - age);
        local
            .config
            .security
            .submission_max_messages_per_user_per_day = 0;
        let report = evaluate(&local, None);
        assert_eq!(result(&report, "data_readable"), Some(Outcome::Ok));
        let id = "inbound_reachable";
        assert_eq!(result(&report, id), Some(Outcome::NotChecked));
        let inbound = detail(&report, id).to_string();
        let mut checks = report.checks.into_iter();
        let fix = checks.find(|it| it.id == "sending_limits");
        let fix = fix.unwrap().fix.unwrap();
        (inbound, fix.text, fix.commands.len())
    };
    let (inbound, limit, commands) = said(Some(0));
    assert!(inbound.contains("has only just begun"), "{inbound}");
    assert!(limit.contains("covers less than a minute"), "{limit}");
    assert_eq!(commands, 0);
    let (inbound, limit, commands) = said(Some(5 * 3600));
    assert!(
        inbound.contains("the last 5 hours, and the record"),
        "{inbound}"
    );
    assert!(limit.contains("covers the last 5 hours"), "{limit}");
    assert_eq!(commands, 0);
    let (inbound, limit, commands) = said(Some(3 * DAY));
    assert!(
        inbound.contains("in the last 3 days, and the record"),
        "{inbound}"
    );
    assert!(
        limit.contains("the busiest day of the last 3 days"),
        "{limit}"
    );
    assert_eq!(commands, 2);
    let (inbound, limit, commands) = said(None);
    assert!(inbound.contains("in the last 7 days."), "{inbound}");
    assert!(
        limit.contains("the busiest day of the last week"),
        "{limit}"
    );
    assert_eq!(commands, 2);
}

/// The history as the services write it, and what becomes of it.
#[test]
fn the_history_of_this_version_is_read() {
    use crate::tracking::{TrackingEvent, TrackingHub, record, tracking_db_path};
    let server = Server::set_up();
    server.set(&[
        ("global.listeners.smtp", serde_json::json!(["[::]:25"])),
        ("global.listeners.smtps", serde_json::json!(["[::]:465"])),
    ]);
    let mail = server.mail_root();
    TrackingHub::start(&mail, "smtpd")
        .unwrap()
        .finish(Duration::from_secs(60));
    let path = tracking_db_path(&mail);
    let now = local::unix_now();
    let event = |at: i64, kind: &str, phase: &str, peer: &str, local: &str| {
        let mut event = TrackingEvent::new("smtpd", "c", "inbound", kind, phase);
        event.timestamp_ms = at * 1000;
        event.peer_addr = Some(peer.to_string());
        event.local_addr = Some(local.to_string());
        event
    };
    // The clock was wrong once. That is no reason to stop there, nor a sign
    // that somebody was here just now.
    let mut events = (0..500)
        .map(|it| {
            event(
                now + 5 * DAY + it,
                "connection",
                "opened",
                "8.8.8.8:1",
                "1.1.1.1:25",
            )
        })
        .collect::<Vec<_>>();
    record(&mail, events.clone()).unwrap();
    let local = server.gather();
    assert_eq!((&local.inbound, local.history_from), (&Ok(None), None));
    assert_eq!(local.history_begins, Some(local.now));
    events.clear();
    events.push(event(
        now - 100,
        "connection",
        "opened",
        "8.8.8.8:1",
        "1.1.1.1:25",
    ));
    events.extend((0..700).map(|it| {
        event(
            now - 200 - it,
            "message",
            "accepted",
            "192.168.1.5:9",
            "192.168.1.2:465",
        )
    }));
    record(&mail, events).unwrap();
    let local = server.gather();
    assert_eq!(local.inbound, Ok(Some(now - 100)));
    assert_eq!((local.busiest_day, local.history_from), (700, None));
    assert_eq!(local.history_begins, Some(now - 899));
    let old = event(
        now - 8 * DAY,
        "connection",
        "opened",
        "10.0.0.1:1",
        "10.0.0.2:25",
    );
    record(&mail, vec![old]).unwrap();
    assert_eq!(server.gather().history_begins, None);

    // Damage to it stops no mail, and a backup is not what it needs.
    for end in ["-wal", "-shm"] {
        let mut name = path.clone().into_os_string();
        name.push(end);
        let _ = std::fs::remove_file(name);
    }
    std::fs::write(&path, "x".repeat(5000)).unwrap();
    let report = evaluate(&server.gather(), None);
    let check = report
        .checks
        .iter()
        .find(|it| it.id == "data_readable")
        .unwrap();
    assert_eq!(check.result, Outcome::Problem);
    assert!(
        check.detail.contains("Mail does not wait for it"),
        "{}",
        check.detail
    );
    let text = &check.fix.as_ref().unwrap().text;
    assert!(text.contains("move the folder _tracking"), "{text}");
    assert!(
        text.contains("no longer be looked up in the console"),
        "{text}"
    );
    assert!(text.contains("You can keep the folder"), "{text}");
    assert!(!text.contains("newest backup"), "{text}");
}

/// Links are slow to follow and come last, so they do not keep a folder that
/// is somebody else's from being found.
#[test]
fn links_are_looked_at_after_what_is_really_there() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let (mail, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
    std::fs::write(&db, "").unwrap();
    crate::maildir::deliver(&mail, DOMAIN, "alice", b"Subject: hi\r\n\r\n").unwrap();
    crate::maildir::deliver(&mail, DOMAIN, "bob", b"Subject: hi\r\n\r\n").unwrap();
    std::fs::remove_dir_all(mail.join(DOMAIN).join("bob/Maildir/cur")).unwrap();
    symlink("new", mail.join(DOMAIN).join("bob/Maildir/cur")).unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    for number in 0..100 {
        symlink(&target, mail.join(format!("{number}.example"))).unwrap();
        symlink(&target, mail.join(DOMAIN).join(number.to_string())).unwrap();
    }
    // All of it is somebody else's for this one.
    let user = ServiceUser {
        uid: std::fs::metadata(&db).unwrap().uid() + 1,
        ..healthy().user.unwrap()
    };
    let real = [
        "alice",
        "alice/Maildir",
        "alice/Maildir/new",
        "bob/Maildir/tmp",
    ]
    .map(|path| mail.join(DOMAIN).join(path));
    let mut time = Duration::from_micros(200);
    loop {
        let files = local::files(&mail, &db, Some(&user), &Deadline::of(time)).unwrap();
        if !files.links.is_empty() {
            for path in &real {
                assert!(files.foreign.contains(path), "{}", path.display());
            }
        }
        if files.partly.is_none() {
            // Those in a mailbox are looked at in the end as well.
            assert!(
                files
                    .links
                    .contains_key(&mail.join(DOMAIN).join("bob/Maildir/cur"))
            );
            assert_eq!(files.links.len(), 201);
            let once = files.foreign.iter().collect::<BTreeSet<_>>();
            assert_eq!(once.len(), files.foreign.len());
            break;
        }
        time = time * 5 / 4;
    }
}

/// Whoever stops the console does not wait for the check.
#[test]
fn a_check_that_is_stopped_ends() {
    let server = Server::set_up();
    let stopped = std::sync::Arc::new(true.into());
    let error = Local::gather_until(&server.config(), &stopped, &Memory::default()).err();
    assert_eq!(error.unwrap().to_string(), "the check was stopped");
}

#[test]
fn every_part_ends_when_time_is_up() {
    let server = Server::set_up();
    let (mail, db) = (server.mail_root(), server.db());
    crate::maildir::deliver(&mail, DOMAIN, "alice", b"Subject: hi\r\n\r\n").unwrap();
    let queue = mail.join("outbound/maildrop/queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::write(queue.join("1.eml"), "").unwrap();
    std::os::unix::fs::symlink("/usr", mail.join("example.net")).unwrap();
    let backups = tempfile::tempdir().unwrap();
    std::fs::write(backups.path().join("other"), "").unwrap();

    let now = local::unix_now();
    for (deadline, all) in [
        (Deadline::of(Duration::ZERO), false),
        (Deadline::far(), true),
    ] {
        let files = local::files(&mail, &db, None, &deadline).unwrap();
        assert_eq!(files.partly, (!all).then_some(Cut::Time));
        let written = local::written_directories(&mail, &db, &deadline);
        assert_eq!(written.all, all);
        assert_eq!(written.directories.contains(&"/usr".into()), all);
        let queue = local::queue(&mail, now, &deadline).unwrap();
        assert_eq!(queue.partly, (!all).then_some(Cut::Time));
        let newest = local::newest_backup(backups.path(), &deadline);
        assert_eq!(newest.is_ok(), all);
        let mut accounts = local::Accounts {
            quotas: vec![quota("alice@example.com", 1)],
            ..Default::default()
        };
        accounts.measure(&mail, &mut Sizes::default(), now, &deadline);
        assert_eq!(accounts.not_measured, usize::from(!all));
    }
}

/// Each of these takes the kernel long to follow, and anybody who can write
/// in the mail folder can make thousands.
#[test]
fn links_that_lead_through_many_others_are_not_all_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let (mail, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
    std::fs::create_dir(&mail).unwrap();
    std::fs::write(&db, "").unwrap();
    let ways = dir.path().join("ways");
    std::fs::create_dir_all(ways.join("d")).unwrap();
    let long = "d/../".repeat(800);
    symlink("/usr", ways.join("0")).unwrap();
    for number in 1..35 {
        symlink(
            format!("{long}{}", number - 1),
            ways.join(number.to_string()),
        )
        .unwrap();
    }
    for number in 0..2000 {
        symlink(ways.join("34"), mail.join(format!("{number}.example"))).unwrap();
    }
    let short = Deadline::of(Duration::from_millis(20));
    let written = local::written_directories(&mail, &db, &short);
    assert!(!written.all);
    let short = Deadline::of(Duration::from_millis(20));
    let files = local::files(&mail, &db, None, &short).unwrap();
    assert_eq!(files.partly, Some(Cut::Time));

    // With all the time there is, only those that are named are followed.
    for number in 0..1980 {
        std::fs::remove_file(mail.join(format!("{number}.example"))).unwrap();
    }
    if !crate::privileges::is_root() {
        let files = local::files(&mail, &db, None, &Deadline::far()).unwrap();
        assert_eq!((files.links.len(), files.partly), (20, None));
        let known = files
            .links
            .values()
            .filter_map(|(_, target)| target.as_ref());
        let known = known.collect::<Vec<_>>();
        assert_eq!(known, vec![Path::new("/usr"); super::SHOWN]);
    }
}

/// The settings may name both relative to where the services start.
#[test]
fn the_disk_of_a_database_without_a_directory_is_found() {
    let disks = local::disks(Path::new("."), Path::new("rmail.db"));
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].as_ref().unwrap().holds.len(), 2);
    let gone = local::disks(
        Path::new("/nonexistent"),
        Path::new("/nonexistent/rmail.db"),
    );
    assert!(gone.iter().all(Result::is_err));
}

/// Connections from this machine and from private networks prove nothing.
#[test]
fn only_a_public_address_shows_that_mail_can_come_in() {
    let server = Server::set_up();
    let listener = serde_json::json!(["[::]:25"]);
    server.set(&[("global.listeners.smtp", listener)]);
    let local = server.gather();
    assert_eq!(
        (&local.inbound, local.history_begins),
        (&Ok(None), Some(local.now))
    );
    let path = crate::tracking::tracking_db_path(&server.mail_root());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp_ms INTEGER, service TEXT,
         direction TEXT, kind TEXT, phase TEXT, peer_addr TEXT, local_addr TEXT)",
    )
    .unwrap();
    let now = local::unix_now();
    let connect = |at: i64, peer: &str, local: &str| {
        conn.execute(
            "INSERT INTO events (timestamp_ms, service, direction, peer_addr, local_addr)
             VALUES (?1, 'smtpd', 'inbound', ?2, ?3)",
            rusqlite::params![at * 1000, peer, local],
        )
        .unwrap();
    };
    connect(now, "127.0.0.1:4000", "127.0.0.1:25");
    connect(now, "192.168.1.5:4000", "192.168.1.2:25");
    connect(now, "8.8.8.8:4000", "192.168.1.2:587");
    connect(now - 30 * DAY, "8.8.8.8:4000", "192.168.1.2:25");
    connect(now, "nonsense", "");
    // This check, where port 25 is open on the public address only.
    connect(now, "8.8.4.4:4000", "8.8.4.4:25");
    Observed {
        at: now,
        port25: Finding::Good(None),
        blocklists: Finding::Good(None),
        addresses: vec!["1.1.1.1".parse().unwrap()],
    }
    .save(&server.mail_root())
    .unwrap();
    connect(now, "1.1.1.1:4000", "192.168.1.2:25");
    assert_eq!(server.gather().inbound, Ok(None));
    connect(now - 60, "[::ffff:8.8.8.8]:4000", "[::ffff:192.168.1.2]:25");
    assert_eq!(server.gather().inbound, Ok(Some(now - 60)));
}

#[test]
fn the_mount_a_folder_is_on_decides_whether_it_can_be_written() {
    let mounts = "\
22 1 8:1 / / ro,relatime shared:1 - ext4 /dev/sda1 rw\n\
23 22 8:1 /opt/rmail /opt/rmail rw,relatime - ext4 /dev/sda1 rw\n\
24 22 8:2 / /srv/my\\040mail ro - ext4 /dev/sdb1 rw\n\
25 22 8:2 / /srv/twice ro - ext4 /dev/sdb1 rw\n\
26 22 8:2 / /srv/twice rw - ext4 /dev/sdb1 rw\n\
nonsense\n";
    let read_only = |path: &str| local::mounted_read_only(mounts, Path::new(path));
    assert!(read_only("/var/lib/other"));
    assert!(!read_only("/opt/rmail/mail"));
    assert!(read_only("/opt/rmailbox"));
    assert!(read_only("/srv/my mail/example.com"));
    assert!(!read_only("/srv/twice/a"));
    assert!(!local::mounted_read_only("", Path::new("/opt")));
}

#[test]
fn what_the_console_last_saw_is_kept_between_programs() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Observed::load(dir.path()), None);
    let seen = healthy().outbound.unwrap();
    seen.save(dir.path()).unwrap();
    assert_eq!(Observed::load(dir.path()), Some(seen));
    std::fs::write(dir.path().join("run/deliverability.json"), "{").unwrap();
    assert_eq!(Observed::load(dir.path()), None);

    let library = healthy().sending.unwrap();
    library.save(dir.path()).unwrap();
    assert_eq!(sending::Library::load(dir.path()), Some(library));
}

// ---------------------------------------------------------------------------
// Asking the network

/// A server that says `says` to whoever connects.
async fn talker(says: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(says).await;
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
            });
        }
    });
    address
}

/// A port nothing listens on.
async fn closed() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().to_string()
}

#[tokio::test]
async fn ports_are_really_tried() {
    let mut local = healthy();
    local.domains = Ok(Vec::new());
    local.config.security.rspamd_enabled = false;
    let listeners = &mut local.config.global.listeners;
    *listeners = Default::default();
    let none = Some(Vec::new());
    (listeners.admin, listeners.webmail) = (none.clone(), none);
    listeners.smtp = Some(vec![
        talker(b"220 mail.example.com ESMTP\r\n250 mail.example.com\r\n221 bye\r\n").await,
        talker(b"\x00\xff\xfe\r\n").await,
        closed().await,
    ]);
    listeners.imap = Some(vec![talker(b"* OK ready\r\n").await]);
    listeners.imaps = Some(vec![talker(b"* OK this is not TLS\r\n").await]);
    listeners.pop3 = Some(vec![talker(b"").await, talker(&[b'x'; 10_000]).await]);
    let zone = Zone::of(HOST, IP);
    let probes = probe(&zone, &local, &Options::default()).await;
    let answers = probes
        .ports
        .listeners
        .iter()
        .map(|(listener, answer)| (listener.kind, answer))
        .collect::<Vec<_>>();
    assert!(
        matches!(
            answers.as_slice(),
            [
                ("smtp", Answer::Unencrypted),
                ("smtp", Answer::Wrong(_)),
                ("smtp", Answer::Refused(_)),
                ("imap", Answer::Fine(None)),
                ("imaps", Answer::Wrong(_)),
                ("pop3", Answer::Wrong(_)),
                ("pop3", Answer::Wrong(_)),
            ]
        ),
        "{answers:?}"
    );
    assert!(probes.names_apply(&local) && probes.ports.apply(&local));

    // A proxy has to say who the client is before anything is answered.
    local.config.security.proxy_protocol_trusted_networks = vec!["127.0.0.0/8".into()];
    local.config.global.listeners.pop3 = None;
    local.config.global.listeners.imaps = None;
    let probes = probe(&zone, &local, &Options::default()).await;
    assert_eq!(probes.ports.listeners[1].1, Answer::Fine(None));
}

/// A name's certificate and key, for a server and for who trusts it.
fn certified(name: &str) -> (tokio_rustls::TlsAcceptor, reqwest::Certificate, Vec<u8>) {
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::rustls;
    let made = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let der = made.cert.der().to_vec();
    let provider = Arc::new(crate::tls::provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![made.cert.der().clone()],
            PrivatePkcs8KeyDer::from(made.key_pair.serialize_der()).into(),
        )
        .unwrap();
    let trusted = reqwest::Certificate::from_der(&der).unwrap();
    (Arc::new(config).into(), trusted, der)
}

/// An HTTPS server for `name` that gives every request `response`.
async fn https(name: &str, response: Vec<u8>) -> (Web, Vec<u8>) {
    let (acceptor, trusted, der) = certified(name);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, response) = (acceptor.clone(), response.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let web = Web {
        port,
        trusted: Some(trusted),
    };
    (web, der)
}

fn http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The policy as fetched from `web` by a server at a loopback address.
async fn fetched(web: &Web) -> Policy {
    let local = healthy();
    let zone = zone(&local).ips(HOST, &["127.0.0.1"]);
    let options = Options {
        domain: Some(DOMAIN.to_string()),
    };
    let probes = look_up_with(&zone, &local, &options, web).await;
    assert!(probes.ports.listeners.is_empty() && probes.reverse.is_empty());
    probes.domains[DOMAIN].policy.clone().unwrap()
}

#[tokio::test]
async fn the_policy_is_fetched_over_verified_https() {
    let name = "mta-sts.example.com";
    let (web, _) = https(name, http("200 OK", POLICY)).await;
    assert_eq!(fetched(&web).await, Policy::Served(POLICY.to_string()));

    // Others do not follow redirects, nor read without end.
    let moved =
        b"HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n";
    let endless = http("200 OK", &"x".repeat(200_000));
    for response in [moved.to_vec(), http("404 Not Found", ""), endless] {
        let (web, _) = https(name, response).await;
        let policy = fetched(&web).await;
        assert!(matches!(policy, Policy::Refused(_)), "{policy:?}");
    }
    let (web, _) = https("other.example.com", http("200 OK", POLICY)).await;
    let policy = fetched(&web).await;
    assert!(
        matches!(&policy, Policy::Refused(why) if why.contains("certificate")),
        "{policy:?}"
    );
    let untrusted = Web {
        trusted: None,
        ..https(name, http("200 OK", POLICY)).await.0
    };
    let policy = fetched(&untrusted).await;
    assert!(matches!(policy, Policy::Refused(_)), "{policy:?}");
    let nobody = Web {
        port: closed().await.rsplit_once(':').unwrap().1.parse().unwrap(),
        trusted: None,
    };
    let policy = fetched(&nobody).await;
    assert!(matches!(policy, Policy::Unreachable(_)), "{policy:?}");
}

/// The name may lead to somebody else, who is not to be asked.
#[tokio::test]
async fn a_policy_is_not_fetched_from_elsewhere() {
    let local = healthy();
    let zone = zone(&local)
        .without("mta-sts.example.com")
        .ips("mta-sts.example.com", &["127.0.0.1"]);
    let (web, _) = https("mta-sts.example.com", http("200 OK", POLICY)).await;
    let options = Options {
        domain: Some(DOMAIN.to_string()),
    };
    let probes = look_up_with(&zone, &local, &options, &web).await;
    assert_eq!(probes.domains[DOMAIN].policy, None);

    // Next to ours, an address inside that whoever runs the DNS chose.
    let inside = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
    inside.set_nonblocking(true).unwrap();
    let web = Web {
        port: inside.local_addr().unwrap().port(),
        trusted: None,
    };
    let zone = zone
        .ips(HOST, &["127.0.0.1"])
        .ips("mta-sts.example.com", &["127.0.0.2", "127.0.0.1"]);
    let probes = look_up_with(&zone, &local, &options, &web).await;
    let policy = &probes.domains[DOMAIN].policy;
    assert!(matches!(policy, Some(Policy::Unreachable(_))), "{policy:?}");
    let nobody = inside.accept().unwrap_err();
    assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
}

/// Two services on every interface, one over IPv6 to itself, and a
/// connection, as Linux lists them on a machine of this byte order.
#[test]
fn the_ports_of_others_are_read_from_the_system() {
    if cfg!(target_endian = "big") {
        return;
    }
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid
   0: 00000000:0019 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   2: 0100007F:C001 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 1 1
   3: nonsense
   4: 0100:19 0:0 0A
";
    let v6 = "head
   0: 00000000000000000000000001000000:0019 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 76 1
   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0:0 0:0 0 990 0 77 1
";
    let read = |table| {
        local::listening(table)
            .iter()
            .map(|it| format!("{} {} {}", it.address, it.uid, it.inode))
            .collect::<Vec<_>>()
    };
    assert_eq!(read(table), ["0.0.0.0:25 0 1", "127.0.0.1:80 0 1"]);
    assert_eq!(read(v6), ["[::1]:25 0 76", "[::]:443 990 77"]);
    assert!(read("").is_empty());
}

#[tokio::test]
async fn the_certificate_a_port_shows_is_compared() {
    let (web, der) = https(HOST, Vec::new()).await;
    let mut local = healthy();
    local.domains = Ok(Vec::new());
    local.config.security.rspamd_enabled = false;
    let none = Some(Vec::new());
    local.config.global.listeners = crate::config::ListenerEndpoints {
        smtp: none.clone(),
        imap: none.clone(),
        admin: none.clone(),
        webmail: none,
        imaps: Some(vec![format!("127.0.0.1:{}", web.port)]),
        ..Default::default()
    };
    let probes = probe(&Zone::of(HOST, IP), &local, &Options::default()).await;
    let id = "certificate_in_use";
    assert_eq!(
        result(&evaluate(&local, Some(&probes)), id),
        Some(Outcome::Warning)
    );
    local.certificate.der = der;
    assert_eq!(
        result(&evaluate(&local, Some(&probes)), id),
        Some(Outcome::Ok)
    );
    let Answer::Fine(Some(encryption)) = &probes.ports.listeners[0].1 else {
        panic!("{probes:?}");
    };
    assert!(encryption.hybrid);
}

/// Time is paused, so this takes none.
#[tokio::test(start_paused = true)]
async fn dns_that_never_answers_ends_the_wait() {
    let mut local = healthy();
    local.config.global.listeners = crate::config::ListenerEndpoints {
        smtp: Some(Vec::new()),
        imap: Some(Vec::new()),
        admin: Some(Vec::new()),
        webmail: Some(Vec::new()),
        ..Default::default()
    };
    local.config.security.rspamd_enabled = false;
    let mut zone = Zone::of(HOST, IP);
    zone.silent = true;
    let started = tokio::time::Instant::now();
    let probes = probe(&zone, &local, &Options::default()).await;
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
    assert!(matches!(probes.host.addresses, Lookup::Failed(_)));
    let report = evaluate(&local, Some(&probes));
    assert_eq!(result(&report, "mx:example.com"), Some(Outcome::NotChecked));
    assert_eq!(result(&report, "dns_resolver"), Some(Outcome::Warning));
}

/// Whoever controls a zone or a certificate chooses the text in it.
#[tokio::test]
async fn hostile_text_is_cleaned_and_cut_short() {
    let mut local = healthy();
    let nasty = format!("\u{1b}[2J\u{202e}evil\r\n{}", "🦀;=\"".repeat(30_000));
    if let local::CertificateFile::Installed(info) = &mut local.certificate.file {
        info.names = vec![nasty.clone(); 2_000];
        info.issuer = nasty.clone();
    }
    local.accounts.as_mut().unwrap().unused_app_passwords =
        vec![("alice@example.com".into(), nasty.clone())];
    let zone = zone(&local)
        .txt(DOMAIN, &[&format!("v=spf1 {nasty}"), &nasty])
        .txt("_dmarc.example.com", &[&format!("v=DMARC1; p={nasty}")])
        .txt("default._domainkey.example.com", &[&nasty])
        .mx(DOMAIN, &[(0, &nasty), (0, "")]);
    let mut probes = probed(&local, &zone).await;
    probes.domains.get_mut(DOMAIN).unwrap().policy = Some(Policy::Served(nasty));
    let report = evaluate(&local, Some(&probes));
    for check in &report.checks {
        for text in [&check.title, &check.detail] {
            assert!(text.chars().count() <= MAX_DETAIL_CHARS + 1, "{}", check.id);
            assert!(!text.contains(['\u{1b}', '\u{202e}', '\n']), "{}", check.id);
        }
    }
    assert!(report.exit_code() > 0);
}

/// Nothing secret may end up in a report.
#[tokio::test]
async fn secrets_stay_out() {
    let mut local = healthy();
    let secret = "correct-horse-battery";
    local.config.global.web_admin_password_hash = Some(secret.into());
    local.config.global.webmail_session_secret = Some(secret.into());
    local.config.security.rspamd_url = format!("http://user:{secret}@127.0.0.1:1/");
    let reached = probe::reach_rspamd(&local.config.security.rspamd_url).await;
    let mut probes = probed(&local, &zone(&local)).await;
    probes.ports.scanners = vec![("rspamd", reached.map_err(|error| format!("{error:#}")))];
    local.accounts.as_mut().unwrap().unusable = vec!["alice@example.com".into()];
    let report = evaluate(&local, Some(&probes));
    assert_eq!(result(&report, "spam_filter"), Some(Outcome::Problem));
    assert!(!serde_json::to_string(&report).unwrap().contains(secret));
}

/// What a fix names has to exist: the console links to it.
#[tokio::test]
async fn fixes_lead_to_settings_and_pages_that_exist() {
    let pages = [
        "accounts",
        "alerts",
        "backups",
        "routing",
        "domains",
        "delivery",
        "settings",
        "certificates",
        "system",
        "setup",
    ];
    let source = [include_str!("server.rs"), include_str!("domains.rs")].concat();
    let quoted = |call: &str| {
        source
            .split(call)
            .skip(1)
            .filter_map(|rest| rest.trim_start().strip_prefix('"')?.split('"').next())
            .collect::<Vec<_>>()
    };
    let settings = quoted(".setting(");
    assert!(settings.len() > 10);
    for key in settings {
        assert!(crate::settings::spec_for(key).is_some(), "{key}");
    }
    for page in quoted(".page(") {
        assert!(pages.contains(&page), "{page}");
    }
}
