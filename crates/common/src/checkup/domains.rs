//! The checks made for each domain the server handles mail for.

use crate::discovery::MtaStsMode;
use crate::dmarc_reports::DomainSummary;
use crate::dnscheck::{RecordCheck, Status};

use super::local::{DMARC_DAYS, Domain, Fact, Local};
use super::probe::{DomainProbe, Policy, Probes};
use super::{Check, Fix, Outcome, SKIPPED, listed, plural};

/// Fewer reported messages than this say too little to advise on.
const DMARC_MIN_MESSAGES: u64 = 20;
/// The reports must span about a week, so weekday-only senders are in them.
const DMARC_MIN_SPAN_SECS: i64 = 6 * 24 * 3600;
/// Independent reporters that must agree before advising a policy change.
const DMARC_MIN_REPORTERS: usize = 2;

pub(super) fn checks(local: &Local, probes: Option<&Probes>) -> Vec<Check> {
    let domains = match &local.domains {
        Ok(domains) if domains.is_empty() => {
            return vec![
                Check::new(
                    "domains",
                    "Mail domains",
                    Outcome::Advice,
                    "This server does not handle mail for any domain yet.",
                )
                .fix(
                    Fix::new("Create the first mailbox; its domain is set up with it.")
                        .page("accounts")
                        .command("sudo rmail_ctl add-mailbox you@example.com"),
                ),
            ];
        }
        Ok(domains) => domains,
        Err(error) => {
            return vec![Check::new(
                "domains",
                "Mail domains",
                Outcome::NotChecked,
                format!("The list of domains could not be read: {error}"),
            )];
        }
    };
    // Off for all of them, which is said once.
    let encryption = (local.config.security.mta_sts_mode == MtaStsMode::None).then(|| {
        Check::new(
            "mta_sts",
            "Insisting on encryption (MTA-STS)",
            Outcome::Advice,
            "Mail to you is encrypted when both sides can, but someone in between could switch that off unnoticed. A published policy (MTA-STS) makes other servers insist on it.",
        )
        .fix(
            Fix::new("Choose \"testing\", which only reports trouble, then add the records it needs at your DNS provider. After a few weeks without reports of failures, choose \"enforce\".")
                .setting("security.mta_sts_mode")
                .command("sudo rmail_ctl settings set security.mta_sts_mode testing"),
        )
    });
    domains
        .iter()
        .flat_map(|domain| {
            let probe = match probes {
                Some(probes) => probes.domains.get(&domain.name).filter(|probe| {
                    // Records that were added since have not been looked up.
                    probe.records.len() == domain.records.len()
                }),
                None => None,
            };
            let missing = if probes.is_some() {
                "The domain has not been looked up yet."
            } else {
                SKIPPED
            };
            one_domain(local, domain, probe.ok_or(missing))
        })
        .chain(encryption)
        .collect()
}

fn one_domain(local: &Local, domain: &Domain, probe: Result<&DomainProbe, &str>) -> Vec<Check> {
    let mut checks = Vec::new();
    let groups = probe.map(|probe| Groups::of(&domain.name, &probe.records));
    let of = |pick: for<'a> fn(&'a Groups<'a>) -> &'a [&'a RecordCheck]| {
        groups
            .as_ref()
            .map(|groups| pick(groups))
            .map_err(|reason| *reason)
    };
    let name = domain.name.as_str();

    checks.push(judge(
        &Record {
            id: "mx",
            title: format!("{name}: where its mail goes (MX)"),
            ok: "Other servers find this one when they have mail for the domain.",
            missing: "The domain has no MX record, which names the server that takes its mail. Mail to it is returned or lost.",
            when_missing: Outcome::Problem,
            when_wrong: Outcome::Warning,
        },
        of(|groups| &groups.mx),
    ));
    checks.push(spf(local, name, of(|groups| &groups.spf)));
    checks.push(if domain.dkim_keys == 0 {
        Check::new(
            "dkim",
            &format!("{name}: signature on outgoing mail (DKIM)"),
            Outcome::Warning,
            "Mail from the domain is not signed. The large mailbox providers expect a signature and put mail without one in the spam folder more often.",
        )
        .fix(
            Fix::new("Create a signing key for the domain, then add the record it shows at your DNS provider.")
                .page("domains")
                .command(format!("sudo rmail_ctl dkim add {name} default")),
        )
    } else {
        judge(
            &Record {
                id: "dkim",
                title: format!("{name}: signature on outgoing mail (DKIM)"),
                ok: "Mail is signed, and the key in DNS is the one this server signs with.",
                missing: "Mail from the domain is signed, but the public key is not in DNS, so nobody can verify the signature.",
                when_missing: Outcome::Problem,
                when_wrong: Outcome::Problem,
            },
            of(|groups| &groups.dkim),
        )
    });
    let dmarc_records = of(|groups| &groups.dmarc);
    let summary = local
        .dmarc_reports
        .as_ref()
        .ok()
        .and_then(|reports| reports.iter().find(|report| report.domain == name));
    checks.extend(dmarc(name, dmarc_records, summary));
    if local.config.security.mta_sts_mode != MtaStsMode::None {
        checks.push(mta_sts(
            local,
            name,
            of(|groups| &groups.mta_sts),
            probe.ok().and_then(|probe| probe.policy.as_ref()),
        ));
    }
    checks.push(judge(
        &Record {
            id: "tls_rpt",
            title: format!("{name}: reports about encryption (TLS-RPT)"),
            ok: "Other servers know where to report trouble with encrypted delivery to you.",
            missing: "Other servers have no address to report to when they cannot deliver mail to you encrypted, so you would not learn about it.",
            when_missing: Outcome::Advice,
            when_wrong: Outcome::Advice,
        },
        of(|groups| &groups.tls_rpt),
    ));
    checks.push(judge(
        &Record {
            id: "autoconfig",
            title: format!("{name}: automatic setup of mail apps"),
            ok: "Mail and calendar apps find this server from an email address alone.",
            missing: "Mail and calendar apps cannot find this server from an email address alone, so people have to type in host names and ports.",
            when_missing: Outcome::Advice,
            when_wrong: Outcome::Advice,
        },
        of(|groups| &groups.clients),
    ));
    checks.push(role_addresses(local, name));
    checks.into_iter().map(|check| check.about(name)).collect()
}

/// A domain's records by what they are for.
#[derive(Default)]
struct Groups<'a> {
    mx: Vec<&'a RecordCheck>,
    spf: Vec<&'a RecordCheck>,
    dkim: Vec<&'a RecordCheck>,
    dmarc: Vec<&'a RecordCheck>,
    mta_sts: Vec<&'a RecordCheck>,
    tls_rpt: Vec<&'a RecordCheck>,
    clients: Vec<&'a RecordCheck>,
}

impl<'a> Groups<'a> {
    fn of(domain: &str, records: &'a [RecordCheck]) -> Self {
        let mut groups = Self::default();
        for record in records {
            // By the part before the domain, which may itself begin with
            // one of these names.
            let label = record
                .name
                .strip_suffix(domain)
                .unwrap_or(&record.name)
                .trim_end_matches('.');
            let group = if record.kind == "MX" {
                &mut groups.mx
            } else if label.ends_with("._domainkey") {
                &mut groups.dkim
            } else if label == "_dmarc" {
                &mut groups.dmarc
            } else if record.value.starts_with("v=spf1") {
                &mut groups.spf
            } else if matches!(label, "_mta-sts" | "mta-sts") {
                &mut groups.mta_sts
            } else if label == "_smtp._tls" {
                &mut groups.tls_rpt
            } else {
                &mut groups.clients
            };
            group.push(record);
        }
        groups
    }
}

struct Record {
    id: &'static str,
    title: String,
    ok: &'static str,
    missing: &'static str,
    when_missing: Outcome,
    when_wrong: Outcome,
}

/// Judge records that serve one purpose together.
fn judge(record: &Record, found: Result<&[&RecordCheck], &str>) -> Check {
    let check = |outcome, detail: String| Check::new(record.id, &record.title, outcome, detail);
    let found = match found {
        Ok(found) => found,
        Err(reason) => return check(Outcome::NotChecked, reason.to_string()),
    };
    let wrong = found
        .iter()
        .filter(|check| !check.status.works() && check.status != Status::Unknown)
        .copied()
        .collect::<Vec<_>>();
    if !wrong.is_empty() {
        let missing = wrong.iter().all(|check| check.status == Status::Missing);
        let detail = match (wrong.as_slice(), missing) {
            (_, true) => record.missing.to_string(),
            ([one], _) => describe(one),
            (many, _) => format!(
                "{} of {} records are missing or wrong: {}.",
                many.len(),
                found.len(),
                listed(
                    &many
                        .iter()
                        .map(|check| check.name.clone())
                        .collect::<Vec<_>>()
                )
            ),
        };
        let outcome = if missing {
            record.when_missing
        } else {
            record.when_wrong
        };
        return check(outcome, detail).fix(publish(&wrong));
    }
    if let Some(unknown) = found.iter().find(|check| check.status == Status::Unknown) {
        return check(Outcome::NotChecked, describe(unknown));
    }
    match found.iter().find(|check| check.status == Status::Improve) {
        Some(improve) => check(Outcome::Advice, describe(improve))
            .fix(Fix::new("Change the record at your DNS provider.").page("domains")),
        None => check(Outcome::Ok, record.ok.to_string()),
    }
}

fn describe(check: &RecordCheck) -> String {
    check.detail.clone().unwrap_or_else(|| {
        format!(
            "The {} record {} is not what this server expects.",
            check.kind, check.name
        )
    })
}

/// What to enter at the DNS provider.
fn publish(records: &[&RecordCheck]) -> Fix {
    Fix::new(match records {
        [one] => format!(
            "At your DNS provider, set the {} record {} to: {}",
            one.kind, one.name, one.value
        ),
        _ => {
            "Add the records at your DNS provider. The console lists them, ready to copy or to download as a file."
                .to_string()
        }
    })
    .page("domains")
}

fn spf(local: &Local, name: &str, found: Result<&[&RecordCheck], &str>) -> Check {
    let title = format!("{name}: servers that may send its mail (SPF)");
    // Mail leaves from the relay's addresses, so it does not matter whether
    // the record covers this server's. Whether it covers the relay's only its
    // operator can tell.
    if let (Ok(Some(relay)), Ok([record])) = (&local.smarthost, found)
        && let [published] = record.published.as_slice()
        && record.status != Status::Unknown
        && !published
            .split_whitespace()
            .any(|term| matches!(term.to_ascii_lowercase().as_str(), "all" | "+all"))
    {
        return Check::new(
            "spf",
            &title,
            Outcome::NotChecked,
            format!(
                "The record is there. Your mail leaves through {relay}, and only its operator knows whether the record allows all of its addresses."
            ),
        )
        .fix(
            Fix::new("Compare the record with what the operator of the relay asks for, usually an \"include:\" of theirs.")
                .page("domains"),
        );
    }
    judge(
        &Record {
            id: "spf",
            title,
            ok: "The domain says that this server may send its mail.",
            missing: "Nothing in DNS says which servers may send mail for the domain, so receivers trust its mail less and forgeries are harder to spot.",
            when_missing: Outcome::Warning,
            when_wrong: Outcome::Problem,
        },
        found,
    )
}

/// The policy (`p=`) of the DMARC record a domain publishes, when there is a
/// working one of its own.
fn published_policy(records: &[&RecordCheck]) -> Option<String> {
    let check = records.iter().find(|check| check.status.works())?;
    check.published.first()?.split(';').find_map(|tag| {
        let (name, value) = tag.split_once('=')?;
        (name.trim().eq_ignore_ascii_case("p")).then(|| value.trim().to_ascii_lowercase())
    })
}

/// The DMARC record, and what other servers reported about the domain's mail.
fn dmarc(
    name: &str,
    found: Result<&[&RecordCheck], &str>,
    summary: Option<&DomainSummary>,
) -> Vec<Check> {
    let mut record = judge(
        &Record {
            id: "dmarc",
            title: format!("{name}: policy against forgeries (DMARC)"),
            ok: "Other servers are told to refuse or set aside mail that only pretends to be from the domain.",
            missing: "Nothing tells other servers what to do with mail that only pretends to be from the domain, or where to report it.",
            when_missing: Outcome::Warning,
            when_wrong: Outcome::Problem,
        },
        found,
    );
    let mut checks = Vec::new();
    if let Some(summary) = summary.filter(|summary| summary.messages >= DMARC_MIN_MESSAGES) {
        let policy = found.ok().and_then(published_policy);
        let failed = summary.messages - summary.passed.min(summary.messages);
        let seen = format!(
            "In the last {DMARC_DAYS} days, {} from {} covered {} claiming to be from {name}",
            plural(summary.reports, "report"),
            listed(&summary.reporters),
            plural(summary.messages, "message"),
        );
        let passed_at_least = |percent: u64| {
            summary.passed.saturating_mul(100) >= summary.messages.saturating_mul(percent)
        };
        // One sender's word is not enough to change a policy on: a report is
        // only authenticated as coming from its sender, and anyone with a
        // domain can send one. Forgeries always fail, so "all passing"
        // allows for a little noise.
        if passed_at_least(98)
            && policy.as_deref() == Some("none")
            && record.result == Outcome::Advice
            && summary.end - summary.begin >= DMARC_MIN_SPAN_SECS
            && summary.reporters.len() >= DMARC_MIN_REPORTERS
        {
            record.detail = format!(
                "{seen}, and {} passed. Your own mail is recognised, so forgeries can now be stopped instead of only reported.",
                if failed == 0 {
                    "all of them".to_string()
                } else {
                    format!("all but {failed}")
                }
            );
            record = record.fix(
                Fix::new(format!(
                    "At your DNS provider, change p=none to p=quarantine in the TXT record _dmarc.{name}."
                ))
                .page("domains"),
            );
        } else if !passed_at_least(90) {
            let sources = summary
                .failing
                .iter()
                .take(3)
                .map(|source| {
                    format!(
                        "{} ({})",
                        source.source_ip,
                        plural(source.messages, "message")
                    )
                })
                .collect::<Vec<_>>();
            checks.push(
                Check::new(
                    "dmarc_reports",
                    &format!("{name}: mail that failed at other servers (DMARC reports)"),
                    Outcome::Advice,
                    format!(
                        "{seen}, and {failed} failed, most of them from {}. They are either from servers of yours that are not set up to send for the domain, or forgeries.",
                        listed(&sources)
                    ),
                )
                .fix(
                    Fix::new("If you know those addresses, add them to the domain's SPF record or have them sign with DKIM. If not, a stricter DMARC policy stops them once your own mail passes.")
                        .page("domains"),
                ),
            );
        }
    }
    checks.insert(0, record);
    checks
}

/// The host names a policy lets mail be delivered to, and its mode.
fn parse_policy(text: &str) -> Option<(String, Vec<String>)> {
    let mut mode = None;
    let mut hosts = Vec::new();
    let mut version = false;
    for line in text.lines().take(256) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "version" => version = value == "STSv1",
            "mode" => mode = Some(value.to_string()),
            "mx" => hosts.push(value.trim_end_matches('.').to_ascii_lowercase()),
            _ => {}
        }
    }
    mode.filter(|_| version).map(|mode| (mode, hosts))
}

fn mta_sts(
    local: &Local,
    name: &str,
    found: Result<&[&RecordCheck], &str>,
    policy: Option<&Policy>,
) -> Check {
    let title = format!("{name}: insisting on encryption (MTA-STS)");
    let records = judge(
        &Record {
            id: "mta_sts",
            title: title.clone(),
            ok: "Other servers find your policy and deliver only over an encrypted, verified connection.",
            missing: "The policy is turned on, but the DNS records that point to it are missing, so nobody follows it.",
            when_missing: Outcome::Warning,
            when_wrong: Outcome::Warning,
        },
        found,
    );
    if records.result != Outcome::Ok {
        return records;
    }
    let host = local.config.global.server_hostname();
    let warning = |detail: String| {
        Check::new("mta_sts", &title, Outcome::Warning, detail).fix(
            Fix::new(format!(
                "Open https://mta-sts.{name}/.well-known/mta-sts.txt in a browser. The console serves it, so its port has to be reachable as 443, with a certificate that includes mta-sts.{name}."
            ))
            .page("certificates"),
        )
    };
    match policy {
        Some(Policy::Served(text)) => match parse_policy(text) {
            Some((served, hosts))
                if hosts.iter().any(|pattern| covers(pattern, &host))
                    && matches!(served.as_str(), "testing" | "enforce") =>
            {
                if served == "testing" {
                    Check::new(
                        "mta_sts",
                        &title,
                        Outcome::Advice,
                        "The policy works, but it is in testing: other servers report failures and still deliver without encryption.",
                    )
                    .fix(
                        Fix::new("When the reports have shown no failures for a few weeks, choose \"enforce\", then update the record's id at your DNS provider.")
                            .setting("security.mta_sts_mode")
                            .command("sudo rmail_ctl settings set security.mta_sts_mode enforce"),
                    )
                } else {
                    records
                }
            }
            Some((served, _)) if served == "none" => {
                warning("The policy being served says \"none\", which turns it off.".to_string())
            }
            Some(_) => warning(format!(
                "The policy being served does not name {host}, so servers that follow it do not deliver here."
            )),
            None => warning(
                "Something else than a policy is served at the policy's address, so nobody follows it."
                    .to_string(),
            ),
        },
        Some(Policy::Refused(reason)) => warning(format!(
            "The policy cannot be read: {reason}. Other servers then act as if there were none."
        )),
        Some(Policy::Unreachable(reason)) => Check::new(
            "mta_sts",
            &title,
            Outcome::NotChecked,
            format!(
                "The DNS records are right, but the policy could not be fetched from here ({reason}). Some networks do not let a server reach itself by its public address."
            ),
        )
        .fix(Fix::new(format!(
            "From another network, open https://mta-sts.{name}/.well-known/mta-sts.txt in a browser. It should show a few lines starting with \"version: STSv1\"."
        ))),
        None => Check::new(
            "mta_sts",
            &title,
            Outcome::NotChecked,
            "The policy was not fetched.",
        ),
    }
}

/// Whether a name on a certificate or in a policy stands for `host`.
/// A wildcard covers one label (RFC 6125, 6.4.3).
pub(super) fn covers(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    pattern.eq_ignore_ascii_case(host)
        || pattern
            .strip_prefix("*.")
            .zip(host.split_once('.'))
            .is_some_and(|(parent, (_, rest))| parent.eq_ignore_ascii_case(rest))
}

fn role_addresses(local: &Local, name: &str) -> Check {
    let title = format!("{name}: postmaster and abuse addresses");
    let accounts = match &local.accounts {
        Ok(accounts) => accounts,
        Err(error) => return unread("postmaster", &title, "accounts", error),
    };
    let exists = |role: &str| {
        accounts.addresses.contains(&format!("{role}@{name}"))
            || accounts
                .catchalls
                .iter()
                .any(|(domain, _)| domain.eq_ignore_ascii_case(name))
    };
    let missing = ["postmaster", "abuse"]
        .into_iter()
        .filter(|role| !exists(role))
        .map(|role| format!("{role}@{name}"))
        .collect::<Vec<_>>();
    if missing.is_empty() {
        return Check::new(
            "postmaster",
            &title,
            Outcome::Ok,
            "Others can reach the people who run this server at the addresses they expect.",
        );
    }
    Check::new(
        "postmaster",
        &title,
        Outcome::Advice,
        format!(
            "{} {} not exist. Other mail servers send reports about trouble and complaints about spam there; without {} you will not hear of them.",
            listed(&missing),
            if missing.len() == 1 { "does" } else { "do" },
            if missing.len() == 1 { "it" } else { "them" },
        ),
    )
    .fix(
        Fix::new(format!(
            "Add {} as {} to a mailbox that somebody reads.",
            listed(&missing),
            if missing.len() == 1 { "an alias" } else { "aliases" }
        ))
        .page("routing"),
    )
}

/// A check whose data could not be read.
pub(super) fn unread(id: &str, title: &str, what: &str, error: &str) -> Check {
    Check::new(
        id,
        title,
        Outcome::NotChecked,
        format!("The {what} could not be read: {error}"),
    )
}

/// The value, or a check that says why there is none.
pub(super) fn or_unread<'a, T>(
    fact: &'a Fact<T>,
    id: &str,
    title: &str,
    what: &str,
) -> Result<&'a T, Box<Check>> {
    fact.as_ref()
        .map_err(|error| Box::new(unread(id, title, what, error)))
}
