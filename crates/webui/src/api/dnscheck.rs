//! Live DNS and deliverability checks for the pages about domains and
//! delivery, and the task that keeps them current.
//!
//! The records are those the setup check looks up ([`super::checkup`]), so
//! the pages never disagree with it. What is added here takes asking others:
//! mail servers of large providers whether port 25 is open, and blocklists.
//! The outcome is left for the setup check too, which does not ask them.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmail_common::checkup::outbound::Observed;
use rmail_common::checkup::{Local, Probes};
use rmail_common::deliverability::{self, Deliverability, Listed, Reach};
use rmail_common::dmarc_reports::DomainSummary;
use rmail_common::dnscheck::{self, Dns, Lookup, Need, Provider, RecordCheck, Status, SystemDns};
use serde::Serialize;

use super::checkup::{self, AGAIN_AFTER, NAMES_FRESH as CHECK_INTERVAL};
use super::{ApiError, Shared, require_db};

/// Give the listeners and the resolver time to settle before the first pass.
const FIRST_CHECK: Duration = Duration::from_secs(90);
const SMTP_PORT: u16 = 25;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/dns-checks", get(cached).post(recheck))
        .route("/api/dns-checks/test", axum::routing::post(test_message))
}

/// What others said last. Holding the lock while asking makes concurrent
/// requests wait for one pass instead of each starting their own.
#[derive(Default)]
pub(crate) struct Cache(tokio::sync::Mutex<Option<(Instant, Arc<Outside>)>>);

/// How the server and its domains look to others, besides their records.
struct Outside {
    checked_at: i64,
    hostname: String,
    /// `None` when a smarthost sends the server's mail, so its own address
    /// is not what receivers see.
    outbound: Option<Deliverability>,
    /// Who hosts each domain's DNS, when it is a provider there are hints
    /// for.
    providers: BTreeMap<String, Option<Provider>>,
}

struct Snapshot {
    names: Arc<Probes>,
    /// `None` when others were left alone, see [`Ask::others`].
    outside: Option<Arc<Outside>>,
}

/// Whom to ask for a snapshot.
#[derive(Clone, Copy)]
struct Ask {
    /// Also when the last answers are not old.
    again: bool,
    /// Others as well, and not only DNS about our own names. Without it, what
    /// they said is shown if it is known.
    others: bool,
}

/// Whether others may be asked without being told to. Without a domain there
/// is no mail to look after yet, and the setup guide promises to ask others
/// only when it is told to; the same goes when there is no telling.
fn may_ask_others(local: &Local) -> bool {
    matches!(&local.domains, Ok(domains) if !domains.is_empty())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn relayed(local: &Local) -> bool {
    // Not knowing, the server's own address may well matter.
    matches!(&local.smarthost, Ok(Some(_)))
}

async fn ask_others(dns: &impl Dns, local: &Local, names: &Probes) -> Outside {
    let outbound = if relayed(local) {
        None
    } else {
        let port25 = deliverability::probe_port25(dns, &names.host.name, SMTP_PORT).await;
        Some(deliverability::check(dns, &names.host, port25).await)
    };
    // Side by side: slow name servers must not add a wait per domain.
    let providers =
        futures_util::future::join_all(names.domains.keys().map(|domain| async move {
            (domain.clone(), dnscheck::dns_provider(dns, domain).await)
        }))
        .await
        .into_iter()
        .collect();
    Outside {
        checked_at: now(),
        hostname: names.host.name.clone(),
        outbound,
        providers,
    }
}

impl Outside {
    fn applies(&self, local: &Local, names: &Probes) -> bool {
        self.hostname == names.host.name
            && self.outbound.is_none() == relayed(local)
            && self.providers.keys().eq(names.domains.keys())
    }
}

impl Snapshot {
    fn outbound(&self) -> Option<&Deliverability> {
        self.outside.as_ref()?.outbound.as_ref()
    }

    /// Required checks that got no answer, as the prefix their entry in
    /// `failures` would have.
    fn unchecked(&self) -> Vec<String> {
        self.names
            .domains
            .iter()
            .flat_map(|(domain, probe)| {
                probe
                    .records
                    .iter()
                    .filter(|check| check.need == Need::Required && check.status == Status::Unknown)
                    .map(move |check| format!("{domain}: {} {} ", check.name, check.kind))
            })
            .chain(self.outbound().into_iter().flat_map(|outbound| {
                let port25 = [&outbound.port25.v4, &outbound.port25.v6]
                    .into_iter()
                    .any(|reach| matches!(reach, Reach::Unknown { .. }))
                    .then(|| "server: port 25 ".to_string());
                let lists = outbound.addresses.iter().flat_map(|address| {
                    address
                        .blocklists
                        .iter()
                        .filter(|list| list.status == Listed::Unknown)
                        .map(move |list| format!("server: {} {} ", address.address, list.zone))
                });
                port25.into_iter().chain(lists).collect::<Vec<_>>()
            }))
            .collect()
    }

    /// Required records that are published wrongly or not at all, as
    /// `domain: name TYPE status`.
    fn failures(&self) -> Vec<String> {
        let records = self
            .names
            .domains
            .iter()
            .flat_map(|(domain, probe)| {
                probe
                    .records
                    .iter()
                    .filter(|check| {
                        check.need == Need::Required
                            && !check.status.works()
                            && check.status != Status::Unknown
                    })
                    .map(move |check| {
                        format!(
                            "{domain}: {} {} {}",
                            check.name,
                            check.kind,
                            serde_json::to_value(check.status)
                                .ok()
                                .and_then(|status| status.as_str().map(str::to_string))
                                .unwrap_or_default()
                        )
                    })
            })
            .collect::<Vec<_>>();
        records
            .into_iter()
            .chain(self.outbound_failures())
            .collect()
    }

    /// What stops mail leaving or being accepted, as `server: what state`.
    fn outbound_failures(&self) -> Vec<String> {
        let Some(outbound) = self.outbound() else {
            return Vec::new();
        };
        let mut failures = Vec::new();
        let blocked = |reach: &Reach| matches!(reach, Reach::Blocked { .. });
        if !outbound.port25.open() && (blocked(&outbound.port25.v4) || blocked(&outbound.port25.v6))
        {
            failures.push("server: port 25 blocked".to_string());
        }
        for address in &outbound.addresses {
            for list in &address.blocklists {
                if list.status == Listed::Listed {
                    failures.push(format!("server: {} {} listed", address.address, list.zone));
                }
            }
        }
        failures
    }
}

#[derive(Serialize)]
struct DomainReport<'a> {
    domain: &'a str,
    records: &'a [RecordCheck],
    /// Totals of the DMARC reports received about the domain, when any came.
    dmarc_reports: Option<&'a DomainSummary>,
    /// The domain's DNS host, when the console has hints for it.
    provider: Option<Provider>,
}

#[derive(Serialize)]
struct Report<'a> {
    checked_at: i64,
    hostname: &'a str,
    addresses: Vec<String>,
    domains: Vec<DomainReport<'a>>,
    outbound: Option<&'a Deliverability>,
    /// Whether that is empty because nobody was asked, and not because of a
    /// smarthost.
    outbound_not_asked: bool,
}

fn report<'a>(local: &'a Local, snapshot: &'a Snapshot) -> Report<'a> {
    let (names, outside) = (&snapshot.names, snapshot.outside.as_deref());
    let reports = local.dmarc_reports.iter().flatten().collect::<Vec<_>>();
    Report {
        checked_at: outside.map_or(names.at, |outside| outside.checked_at.min(names.at)),
        hostname: &names.host.name,
        addresses: match &names.host.addresses {
            Lookup::Found(addresses) => addresses.iter().map(ToString::to_string).collect(),
            _ => Vec::new(),
        },
        domains: names
            .domains
            .iter()
            .map(|(domain, probe)| DomainReport {
                domain,
                records: &probe.records,
                dmarc_reports: reports
                    .iter()
                    .copied()
                    .find(|summary| &summary.domain == domain),
                provider: outside.and_then(|outside| *outside.providers.get(domain)?),
            })
            .collect(),
        outbound: snapshot.outbound(),
        outbound_not_asked: outside.is_none() && !relayed(local),
    }
}

/// The checks for `local`, made again as `ask` says, or when the kept ones
/// are old or about something else.
async fn snapshot_for(state: &Shared, local: &Local, ask: Ask) -> Snapshot {
    let names = checkup::names(state, local, ask.again).await;
    let mut cache = state.dns_checks.0.lock().await;
    let fresh = if ask.again {
        AGAIN_AFTER
    } else {
        CHECK_INTERVAL
    };
    if let Some((at, outside)) = cache.as_ref()
        && at.elapsed() < fresh
        && outside.applies(local, &names)
    {
        let outside = Some(outside.clone());
        return Snapshot { names, outside };
    }
    if !ask.others {
        let outside = None;
        return Snapshot { names, outside };
    }
    let outside = Arc::new(ask_others(&SystemDns, local, &names).await);
    *cache = Some((Instant::now(), outside.clone()));
    if let Some(outbound) = &outside.outbound {
        let seen = Observed::new(outside.checked_at, outbound);
        let mail_root = state.mail_root.clone();
        let saved = super::blocking(move || seen.save(&mail_root)).await;
        if let Err(err) = saved {
            web_log!("warn", "deliverability_not_noted", { "error": format!("{err:#}") });
        }
    }
    Snapshot {
        names,
        outside: Some(outside),
    }
}

/// Ask the others now, as the administrator wants to know.
pub(super) async fn ask(state: &Shared, local: &Local) {
    let ask = Ask {
        again: true,
        others: true,
    };
    snapshot_for(state, local, ask).await;
}

async fn respond(state: Shared, again: bool, told: bool) -> Response {
    let local = match checkup::local(&state).await {
        Ok(local) => local,
        Err(err) => return err.into_response(),
    };
    let others = told || may_ask_others(&local);
    let snapshot = snapshot_for(&state, &local, Ask { again, others }).await;
    Json(report(&local, &snapshot)).into_response()
}

async fn cached(State(state): State<Shared>) -> Response {
    respond(state, false, false).await
}

#[derive(serde::Deserialize)]
struct Recheck {
    /// Set by a button that says whom it asks.
    #[serde(default)]
    others: bool,
}

async fn recheck(State(state): State<Shared>, Query(input): Query<Recheck>) -> Response {
    respond(state, true, input.others).await
}

/// What is known to be broken after a pass: what it found, plus what was
/// reported before for records it could not look up. A resolver outage hides
/// broken records, it does not fix them.
fn known_failures(
    reported: &[String],
    mut found: Vec<String>,
    unchecked: &[String],
) -> Vec<String> {
    for earlier in reported {
        if unchecked.iter().any(|record| earlier.starts_with(record)) {
            found.push(earlier.clone());
        }
    }
    found.sort();
    found
}

#[derive(serde::Deserialize)]
struct TestRequest {
    domain: String,
}

/// One line of an authentication test's outcome.
#[derive(Debug, Serialize)]
struct TestCheck {
    name: &'static str,
    result: String,
    ok: bool,
    detail: String,
}

/// The result shown when a check could not be made; the console renders it
/// as neither passed nor failed.
const NOT_CHECKED: &str = "not checked";

/// Explain an authentication test to someone who does not read
/// Authentication-Results headers. `address` is where the mail would come
/// from; without one SPF was not evaluated.
fn explain_test(
    results: &rmail_common::mail_auth::AuthenticationResults,
    signed: bool,
    address: Option<std::net::IpAddr>,
    smarthost: bool,
) -> Vec<TestCheck> {
    let dkim = results.dkim.as_deref().unwrap_or("none");
    let dkim_detail = match (signed, dkim) {
        (false, _) => "The message was not signed: the domain has no DKIM key. Create one on this page.".to_string(),
        (true, "pass") => "The signature verified against the key published in DNS.".to_string(),
        (true, _) => "The message was signed, but the signature did not verify. The key in DNS is missing or is not the signing key.".to_string(),
    };
    let (spf, spf_ok, spf_detail) = match (address, results.spf.as_deref().unwrap_or("none")) {
        (None, _) if smarthost => (
            NOT_CHECKED.to_string(),
            false,
            "Mail leaves through the smarthost, so SPF depends on the smarthost's addresses, which are its provider's to tell you.".to_string(),
        ),
        (None, _) => (
            NOT_CHECKED.to_string(),
            false,
            "The address this server sends from is not known, so SPF could not be evaluated.".to_string(),
        ),
        (Some(address), "pass") => (
            "pass".to_string(),
            true,
            format!("The domain's SPF record allows mail from {address}."),
        ),
        (Some(address), "none") => (
            "none".to_string(),
            false,
            format!("The domain publishes no SPF record, so nothing says {address} may send for it."),
        ),
        (Some(address), other) => (
            other.to_string(),
            false,
            format!("The domain's SPF record does not allow mail from {address}."),
        ),
    };
    let dmarc = results.dmarc.as_deref().unwrap_or("none");
    let dmarc_detail = match dmarc {
        "pass" => {
            "DKIM or SPF passed for the domain in the From address, which is what DMARC asks."
        }
        "reject" => {
            "Neither DKIM nor SPF passed for the From domain. Its policy tells receivers to reject such mail."
        }
        "quarantine" => {
            "Neither DKIM nor SPF passed for the From domain. Its policy tells receivers to put such mail in the junk folder."
        }
        "temperror" => "A DNS lookup failed while evaluating; try again.",
        "permerror" => {
            "DMARC could not be evaluated: the From domain's record cannot be read, or the message has more than one From field."
        }
        _ => {
            "Neither DKIM nor SPF passed for the From domain, or it has no DMARC record. Receivers decide for themselves what to do with such mail."
        }
    };
    let mut checks = vec![
        TestCheck {
            name: "DKIM",
            result: if signed {
                dkim.to_string()
            } else {
                "not signed".to_string()
            },
            ok: signed && dkim == "pass",
            detail: dkim_detail,
        },
        TestCheck {
            name: "SPF",
            result: spf,
            ok: spf_ok,
            detail: spf_detail,
        },
        TestCheck {
            name: "DMARC",
            result: dmarc.to_string(),
            ok: dmarc == "pass",
            detail: dmarc_detail.to_string(),
        },
    ];
    // A failed lookup is no verdict: neither a broken signature nor a
    // record that forbids the address.
    for check in &mut checks {
        if check.result == "temperror" {
            check.result = NOT_CHECKED.to_string();
            check.ok = false;
            check.detail =
                "A DNS lookup failed while checking, so there is no verdict either way. Try again."
                    .to_string();
        }
    }
    checks
}

/// The address a receiver would see mail from this server arrive from:
/// IPv4 for preference, since that is how most mail travels.
fn sending_address(snapshot: &Snapshot) -> Option<std::net::IpAddr> {
    let outbound = snapshot.outbound()?;
    let addresses = outbound.addresses.iter().map(|entry| entry.address);
    addresses
        .clone()
        .find(std::net::IpAddr::is_ipv4)
        .or_else(|| addresses.clone().next())
}

/// Sign a test message for a hosted domain and verify it the way a receiving
/// server would, against live DNS. Nothing is sent.
async fn test_message(State(state): State<Shared>, body: axum::body::Bytes) -> Response {
    let request: TestRequest = match super::parse(&body) {
        Ok(request) => request,
        Err(err) => return err.into_response(),
    };
    let local = match checkup::local(&state).await {
        Ok(local) => local,
        Err(err) => return err.into_response(),
    };
    // Canonical (ASCII) form, as hosted domains are stored.
    let wanted = rmail_common::domain::canonicalize_domain(request.domain.trim()).ok();
    let Some(domain) = local
        .domains
        .iter()
        .flatten()
        .map(|entry| entry.name.clone())
        .find(|domain| Some(domain) == wanted.as_ref())
    else {
        return ApiError(
            StatusCode::NOT_FOUND,
            "that domain is not hosted here".to_string(),
        )
        .into_response();
    };
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let ask = Ask {
        again: false,
        others: may_ask_others(&local),
    };
    let snapshot = snapshot_for(&state, &local, ask).await;
    let address = sending_address(&snapshot);
    let outcome = rmail_common::mail_auth::self_test(
        std::path::Path::new(&db),
        &domain,
        address,
        &snapshot.names.host.name,
    )
    .await;
    match outcome {
        Ok((results, signed)) => Json(serde_json::json!({
            "domain": domain,
            "address": address.map(|address| address.to_string()),
            "checks": explain_test(&results, signed, address, relayed(&local)),
        }))
        .into_response(),
        Err(err) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}")).into_response(),
    }
}

/// Keep the snapshot current, and say so in the log when a domain's required
/// records break or recover, so it is noticed without anyone opening the
/// console.
pub(crate) fn spawn_check_task(state: Shared) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        let mut reported = Vec::new();
        loop {
            match checkup::local(&state).await {
                Ok(local) if !may_ask_others(&local) => {}
                Ok(local) => {
                    let ask = Ask {
                        again: true,
                        others: true,
                    };
                    let snapshot = snapshot_for(&state, &local, ask).await;
                    let failures =
                        known_failures(&reported, snapshot.failures(), &snapshot.unchecked());
                    if failures != reported {
                        if failures.is_empty() {
                            web_log!("info", "dns_check_recovered", {});
                        } else {
                            web_log!("warn", "dns_check_failed", { "records": failures });
                        }
                        reported = failures;
                    }
                }
                Err(err) => {
                    web_log!("warn", "dns_check_skipped", { "error": err.1 })
                }
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmail_common::checkup::Options;
    use rmail_common::checkup::outbound::Finding;
    use rmail_common::test_support::Zone;

    const HOST: &str = "mail.example.com";

    /// A server with a mailbox at example.com.
    fn server() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "alice@example.com", None, None, None).unwrap();
        let mut conn = rmail_common::settings::open(&db).unwrap();
        let name = ("global.hostname".to_string(), serde_json::json!(HOST));
        rmail_common::settings::update(&mut conn, &[name].into()).unwrap();
        (dir, config.to_string_lossy().into_owned())
    }

    fn local() -> Local {
        let (_dir, config) = server();
        Local::gather(&config).unwrap()
    }

    fn zone(local: &Local) -> Zone {
        Zone::of(HOST, "203.0.113.5").publish(&local.domains.as_ref().unwrap()[0].records)
    }

    async fn snapshot(zone: &Zone, local: &Local) -> Snapshot {
        let names = rmail_common::checkup::look_up(zone, local, &Options::default()).await;
        let outside = ask_others(zone, local, &names).await;
        Snapshot {
            names: Arc::new(names),
            outside: Some(Arc::new(outside)),
        }
    }

    #[tokio::test]
    async fn the_report_has_every_record_and_what_was_received_about_it() {
        let mut local = local();
        let summary = |domain: &str| DomainSummary {
            domain: domain.to_string(),
            reports: 1,
            reporters: vec!["big.example".into()],
            messages: 12,
            passed: 12,
            begin: 0,
            end: 86_400,
            failing: Vec::new(),
        };
        // Reports about a domain that is not hosted here are left out.
        local.dmarc_reports = Ok(vec![summary("example.com"), summary("example.net")]);
        let snapshot = snapshot(&zone(&local), &local).await;
        let report = report(&local, &snapshot);
        assert_eq!(report.hostname, HOST);
        assert_eq!(report.addresses, ["203.0.113.5"]);
        assert_eq!(report.domains.len(), 1);
        assert_eq!(report.domains[0].dmarc_reports.unwrap().messages, 12);
        assert_eq!(
            report.domains[0].records.len(),
            local.domains.as_ref().unwrap()[0].records.len()
        );
        // The probe targets do not resolve in this zone, so port 25 is the
        // one thing left unchecked.
        assert!(snapshot.failures().is_empty());
        assert_eq!(snapshot.unchecked(), ["server: port 25 "]);
        assert!(
            snapshot
                .outside
                .as_ref()
                .unwrap()
                .applies(&local, &snapshot.names)
        );

        // With a smarthost nothing is probed, and the server's own address
        // is nobody's concern.
        local.smarthost = Ok(Some("relay.example.net".into()));
        assert!(
            !snapshot
                .outside
                .as_ref()
                .unwrap()
                .applies(&local, &snapshot.names)
        );
        let snapshot = self::snapshot(&zone(&local), &local).await;
        assert!(snapshot.outbound().is_none());
        assert!(
            snapshot
                .outside
                .as_ref()
                .unwrap()
                .applies(&local, &snapshot.names)
        );
    }

    #[test]
    fn others_are_left_alone_until_there_is_a_domain() {
        let mut local = local();
        assert!(may_ask_others(&local));
        local.domains = Ok(Vec::new());
        assert!(!may_ask_others(&local));
        local.domains = Err("locked".into());
        assert!(!may_ask_others(&local));
    }

    #[tokio::test]
    async fn broken_records_are_logged_as_failures() {
        let local = local();
        let zone = zone(&local)
            .mx("example.com", &[(10, "mx.elsewhere.net")])
            .txt("example.com", &[]);
        assert_eq!(
            snapshot(&zone, &local).await.failures(),
            [
                "example.com: example.com MX problem",
                "example.com: example.com TXT missing"
            ]
        );
    }

    fn outbound(v4: Reach, v6: Reach, listed: bool) -> Deliverability {
        use rmail_common::deliverability::{Address, Blocklist, Port25, Reverse, Source};
        Deliverability {
            port25: Port25 { v4, v6 },
            addresses: vec![Address {
                address: "203.0.113.5".parse().unwrap(),
                source: Source::Seen,
                reverse: Reverse {
                    status: Status::Improve,
                    names: vec!["static.provider.net".into()],
                    detail: Some("reverses to static.provider.net".into()),
                },
                blocklists: vec![
                    Blocklist {
                        zone: "zen.spamhaus.org",
                        name: "Spamhaus ZEN",
                        status: if listed {
                            Listed::Listed
                        } else {
                            Listed::Unknown
                        },
                        code: None,
                        detail: None,
                    },
                    Blocklist {
                        zone: "bl.spamcop.net",
                        name: "SpamCop",
                        status: Listed::Clean,
                        code: None,
                        detail: None,
                    },
                ],
            }],
        }
    }

    fn open() -> Reach {
        Reach::Open {
            target: "mx.example.net".into(),
            local: "203.0.113.5".parse().unwrap(),
            seen_as: None,
        }
    }

    fn blocked() -> Reach {
        Reach::Blocked {
            error: "mx.example.net: no answer".into(),
        }
    }

    #[tokio::test]
    async fn what_others_said_is_logged_and_noted_for_the_setup_check() {
        let local = local();
        let snapshot = snapshot(&zone(&local), &local).await;
        let with = |outcome: Deliverability| Snapshot {
            names: snapshot.names.clone(),
            outside: Some(Arc::new(Outside {
                checked_at: 7,
                hostname: HOST.to_string(),
                outbound: Some(outcome),
                providers: BTreeMap::new(),
            })),
        };
        let note = |snapshot: &Snapshot| Observed::new(7, snapshot.outbound().unwrap());
        let worst = with(outbound(blocked(), Reach::Unavailable, true));
        assert_eq!(
            worst.failures(),
            [
                "server: port 25 blocked",
                "server: 203.0.113.5 zen.spamhaus.org listed"
            ]
        );
        let seen = note(&worst);
        assert!(matches!(seen.port25, Finding::Bad(_)));
        assert!(matches!(&seen.blocklists, Finding::Bad(text)
                if text.starts_with("203.0.113.5 is on Spamhaus ZEN.")));
        assert_eq!(seen.addresses.len(), 1);

        // Open over IPv6 alone is not enough; a list that will not answer
        // does not hide the ones that did.
        let partly = with(outbound(blocked(), open(), false));
        assert!(partly.failures().is_empty());
        assert_eq!(
            partly.unchecked(),
            ["server: 203.0.113.5 zen.spamhaus.org "]
        );
        let seen = note(&partly);
        assert!(matches!(&seen.port25, Finding::Bad(text) if text.contains("IPv6 only")));
        assert!(matches!(&seen.blocklists, Finding::Good(Some(text)) if text.contains("1 of 2")));
        let good = note(&with(outbound(open(), blocked(), false)));
        assert_eq!(good.port25, Finding::Good(None));
    }

    #[test]
    fn authentication_tests_are_explained_in_plain_words() {
        use rmail_common::mail_auth::AuthenticationResults;
        let results = |dkim: &str, spf: &str, dmarc: &str| AuthenticationResults {
            dkim: Some(dkim.into()),
            spf: Some(spf.into()),
            dmarc: Some(dmarc.into()),
            ..AuthenticationResults::default()
        };
        let address = Some("203.0.113.5".parse().unwrap());
        let checks = explain_test(&results("pass", "pass", "pass"), true, address, false);
        assert_eq!(
            checks
                .iter()
                .map(|check| (check.name, check.ok))
                .collect::<Vec<_>>(),
            [("DKIM", true), ("SPF", true), ("DMARC", true)]
        );
        assert!(checks[1].detail.contains("203.0.113.5"));

        // No key: said plainly, whatever the verifier called it.
        let checks = explain_test(
            &results("none", "softfail", "quarantine"),
            false,
            address,
            false,
        );
        assert_eq!(checks[0].result, "not signed");
        assert!(!checks[0].ok && checks[0].detail.contains("no DKIM key"));
        assert_eq!(
            (checks[1].result.as_str(), checks[1].ok),
            ("softfail", false)
        );
        assert!(checks[2].detail.contains("junk folder"));

        // Signed, but DNS has another key.
        let checks = explain_test(&results("fail", "pass", "pass"), true, address, false);
        assert!(!checks[0].ok && checks[0].detail.contains("did not verify"));

        // Without a sending address SPF is not judged, and with a smarthost
        // the reason is the smarthost.
        let checks = explain_test(&results("pass", "none", "pass"), true, None, true);
        assert_eq!(checks[1].result, "not checked");
        assert!(checks[1].detail.contains("smarthost"));
        let checks = explain_test(&results("pass", "none", "pass"), true, None, false);
        assert!(checks[1].detail.contains("not known"));

        // A failed lookup is no verdict.
        let checks = explain_test(
            &results("temperror", "temperror", "temperror"),
            true,
            address,
            false,
        );
        for check in &checks {
            assert_eq!(
                (check.result.as_str(), check.ok),
                ("not checked", false),
                "{check:?}"
            );
            assert!(check.detail.contains("lookup failed"), "{check:?}");
        }
    }

    #[tokio::test]
    async fn failed_lookups_are_unknown_not_failures() {
        let local = local();
        let mut zone = zone(&local);
        zone.failing = true;
        let snapshot = snapshot(&zone, &local).await;
        // A resolver outage must not be reported as broken records, nor as
        // their recovery.
        assert!(snapshot.failures().is_empty());
        let unchecked = snapshot.unchecked();
        assert!(unchecked.contains(&"example.com: example.com MX ".to_string()));

        // What was broken before the outage stays reported, a record that
        // was looked up and is fine now drops out, and one newly found
        // broken is added even though other lookups failed.
        let reported = vec![
            "example.com: example.com MX problem".to_string(),
            "example.org: example.org MX missing".to_string(),
        ];
        assert_eq!(
            known_failures(&reported, Vec::new(), &unchecked),
            ["example.com: example.com MX problem"]
        );
        assert_eq!(
            known_failures(
                &reported,
                vec!["example.net: example.net TXT missing".to_string()],
                &unchecked
            ),
            [
                "example.com: example.com MX problem",
                "example.net: example.net TXT missing"
            ]
        );
        assert!(report(&local, &snapshot).addresses.is_empty());
    }
}
