//! The checks made for each domain the server handles mail for.

use std::collections::BTreeMap;

use crate::discovery::MtaStsMode;
use crate::dmarc_reports::DomainSummary;
use crate::dnscheck::{Host, Lookup, RecordCheck, Status};

use super::local::{DMARC_DAYS, Domain, Fact, Local};
use super::probe::{DomainProbe, Policy, Probes};
use super::spf::{self as record, MAX_LOOKUPS};
use super::{Check, Fix, Outcome, SKIPPED, listed, plural, server};

const MTA_STS: &str = "insisting on encryption (MTA-STS)";
const TLS_RPT: &str = "reports about encryption (TLS-RPT)";
const AUTOCONFIG: &str = "automatic setup of mail apps";
/// The check that says which domains there are.
pub(super) const DOMAINS: &str = "domains";
const POSTMASTER: &str = "postmaster and abuse addresses";

/// Fewer reported messages than this say too little to advise on.
const DMARC_MIN_MESSAGES: u64 = 20;
/// The reports must span about a week, so weekday-only senders are in them.
const DMARC_MIN_SPAN_SECS: i64 = 6 * 24 * 3600;
/// Independent reporters that must agree before advising a policy change.
const DMARC_MIN_REPORTERS: usize = 2;

/// The command is only shown with a domain that is theirs, going by the name
/// of the server.
fn first_mailbox(local: &Local) -> Fix {
    let fix = Fix::new("Create the first mailbox; its domain is set up with it.").page("accounts");
    let host = local.config.global.server_hostname();
    match host.split_once('.') {
        Some((_, domain)) if domain.contains('.') => fix.command_with(
            "sudo rmail_ctl add-mailbox {}",
            &[&format!("postmaster@{domain}")],
        ),
        _ => fix,
    }
}

pub(super) fn checks(local: &Local, probes: Option<&Probes>) -> Vec<Check> {
    let domains = match &local.domains {
        Ok(domains) if domains.is_empty() => {
            return vec![
                Check::new(
                    DOMAINS,
                    "Mail domains",
                    Outcome::Advice,
                    "This server does not handle mail for any domain yet.",
                )
                .fix(first_mailbox(local)),
            ];
        }
        Ok(domains) => domains,
        Err(error) => {
            return vec![Check::new(
                DOMAINS,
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
    let with_others = probes.map(with_other_servers).unwrap_or_default();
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
            let host = probes.map(|probes| &probes.host);
            one_domain(local, domain, host, &with_others, probe.ok_or(missing))
        })
        .chain(encryption)
        .chain([Check::new(
            DOMAINS,
            "Mail domains",
            Outcome::Ok,
            format!(
                "This server handles mail for {}.",
                listed(
                    &domains
                        .iter()
                        .map(|it| it.name.as_str())
                        .collect::<Vec<_>>()
                )
            ),
        )])
        .collect()
}

/// The domains whose mail other servers take as well. The policy that this
/// one publishes for all domains names nobody but itself, so once it is
/// enforced, the others get no more mail while this one is down.
fn with_other_servers(probes: &Probes) -> Vec<String> {
    probes
        .domains
        .iter()
        .filter(|(name, probe)| {
            let mx = Groups::of(name, &probe.records).mx;
            mx.first()
                .is_some_and(|mx| mx.status.works() && mx.published.len() > 1)
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// Whether this server has any address of the domain `name`, going by its
/// mailboxes, aliases and catch-alls. A domain without is only there because
/// mail from it is signed.
fn has_addresses(local: &Local, name: &str) -> bool {
    let Ok(accounts) = &local.accounts else {
        return true;
    };
    accounts.addresses.iter().any(|address| {
        address
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain == name)
    }) || accounts
        .catchalls
        .iter()
        .any(|(domain, _)| domain.eq_ignore_ascii_case(name))
}

/// Whether mail for the domain is known not to come here first: DNS sends it
/// elsewhere or says that there is none, or no address of it exists here.
fn only_sends(local: &Local, name: &str, mx: Result<&[&RecordCheck], &str>) -> bool {
    let status = mx.ok().and_then(|found| found.first()).map(|it| it.status);
    match status {
        Some(Status::Different | Status::Problem) => true,
        Some(Status::Ok | Status::Improve) => false,
        Some(Status::Missing | Status::Unknown) | None => !has_addresses(local, name),
    }
}

/// Where the domain's mail goes. Whether that is right depends on what the
/// domain is for: many are only sent from, or are read elsewhere.
fn mx(local: &Local, name: &str, found: Result<&[&RecordCheck], &str>) -> Check {
    let title = format!("{name}: where its mail goes (MX)");
    let check = |outcome, detail: String| Check::new("mx", &title, outcome, detail);
    let record = match found {
        Ok([record, ..]) => record,
        Ok([]) => return check(Outcome::NotChecked, "No record is suggested.".to_string()),
        Err(reason) => return check(Outcome::NotChecked, reason.to_string()),
    };
    let here = has_addresses(local, name);
    let point_here = format!(
        "At your DNS provider, set the MX record {name} to: {}",
        record.value
    );
    let none = record
        .published
        .iter()
        .all(|text| text.split_whitespace().nth(1) == Some("."));
    match record.status {
        Status::Ok | Status::Improve => check(
            Outcome::Ok,
            "Other servers find this one when they have mail for the domain.".to_string(),
        ),
        Status::Unknown => check(Outcome::NotChecked, describe(record)),
        _ if !here => check(
            Outcome::Ok,
            "The domain has no address on this server, which only sends for it. So its mail does not have to come here.".to_string(),
        ),
        Status::Missing => check(
            Outcome::Problem,
            "The domain has no MX record, which names the server that takes its mail. Mail to it is returned or lost.".to_string(),
        )
        .fix(
            Fix::new(format!(
                "If the domain is only sent from, set the record to \"0 .\" instead, which says that it takes no mail. {point_here}"
            ))
            .page("domains"),
        ),
        Status::Different | Status::Problem if none => check(
            Outcome::Advice,
            "DNS says that the domain takes no mail. That is right for one that is only sent from; what is written to its addresses is returned.".to_string(),
        )
        .what("none")
        .fix(
            Fix::new(format!("If people are to write to it, change that. {point_here}"))
                .page("domains"),
        ),
        // It may be meant, so it is no warning, which could not be dismissed.
        Status::Different | Status::Problem => check(
            Outcome::Advice,
            format!(
                "{} That is right if the mail is read there and this server only sends for the domain.",
                describe(record)
            ),
        )
        .what("elsewhere")
        .names(record.published.iter().cloned())
        .fix(
            Fix::new(format!(
                "If the mail is to arrive here, first see that every address of the domain exists on this server; from then on none of it goes where it goes now. {point_here}"
            ))
            .page("domains"),
        ),
    }
}

/// The checks that only matter where a domain's mail arrives.
fn not_needed(id: &str, title: &str) -> Check {
    Check::new(
        id,
        title,
        Outcome::Ok,
        "The domain's mail does not come to this server, so there is nothing to set up for that here.",
    )
}

fn one_domain(
    local: &Local,
    domain: &Domain,
    host: Option<&Host>,
    with_others: &[String],
    probe: Result<&DomainProbe, &str>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    let groups = probe.map(|probe| Groups::of(&domain.name, &probe.records));
    let of = |pick: for<'a> fn(&'a Groups<'a>) -> &'a [&'a RecordCheck]| {
        groups
            .as_ref()
            .map(|groups| pick(groups))
            .map_err(|reason| *reason)
    };
    let name = domain.name.as_str();

    checks.push(mx(local, name, of(|groups| &groups.mx)));
    let only_sends = only_sends(local, name, of(|groups| &groups.mx));
    checks.push(spf(
        local,
        name,
        host,
        of(|groups| &groups.mx),
        of(|groups| &groups.spf),
        probe
            .map(|probe| &probe.included)
            .unwrap_or(&BTreeMap::new()),
    ));
    checks.push(if domain.dkim_keys == 0 {
        Check::new(
            "dkim",
            &format!("{name}: signature on outgoing mail (DKIM)"),
            Outcome::Warning,
            "Mail from the domain is not signed. The large mailbox providers expect a signature and put mail without one in the spam folder more often.",
        )
        .what(super::NO_KEY)
        .fix(
            Fix::new("Create a signing key for the domain, then add the record it shows at your DNS provider. If DNS already has a key by that name, choose another name than \"rmail\": it belongs to a server that signs with it.")
                .page("domains")
                .command_with("sudo rmail_ctl dkim add {} rmail", &[name]),
        )
    } else {
        dkim(name, of(|groups| &groups.dkim))
    });
    let dmarc_records = of(|groups| &groups.dmarc);
    let summary = local
        .dmarc_reports
        .as_ref()
        .ok()
        .and_then(|reports| reports.iter().find(|report| report.domain == name));
    checks.extend(dmarc(name, dmarc_records, summary));
    let title = |what: &str| format!("{name}: {what}");
    if only_sends {
        // Following any of these would send people, or other servers, to one
        // that does not have the mail.
        if local.config.security.mta_sts_mode != MtaStsMode::None {
            checks.push(not_needed("mta_sts", &title(MTA_STS)));
        }
        checks.push(not_needed("tls_rpt", &title(TLS_RPT)));
        checks.push(not_needed("autoconfig", &title(AUTOCONFIG)));
        checks.push(not_needed("postmaster", &title(POSTMASTER)));
        return checks.into_iter().map(|check| check.about(name)).collect();
    }
    if local.config.security.mta_sts_mode != MtaStsMode::None {
        checks.push(mta_sts(
            local,
            name,
            with_others,
            of(|groups| &groups.mta_sts),
            probe.ok().and_then(|probe| probe.policy.as_ref()),
        ));
    }
    checks.push(judge(
        &Record {
            id: "tls_rpt",
            title: title(TLS_RPT),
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
            title: title(AUTOCONFIG),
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
        return check(outcome, detail)
            .names(
                wrong
                    .iter()
                    .map(|check| format!("{} {} {:?}", check.kind, check.name, check.status)),
            )
            .fix(publish(&wrong));
    }
    if let Some(unknown) = found.iter().find(|check| check.status == Status::Unknown) {
        return check(Outcome::NotChecked, describe(unknown));
    }
    match found.iter().find(|check| check.status == Status::Improve) {
        Some(improve) => check(Outcome::Advice, describe(improve))
            .what(describe(improve))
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
            "At your DNS provider, {}set the {} record {} to: {}",
            // Two of a kind make receivers ignore both.
            if one.published.len() > 1 && one.kind == "TXT" {
                "delete all but one of these records and "
            } else {
                ""
            },
            one.kind,
            one.name,
            one.value
        ),
        _ => {
            "Add the records at your DNS provider. The console lists them, ready to copy or to download as a file."
                .to_string()
        }
    })
    .page("domains")
}

fn dkim(name: &str, found: Result<&[&RecordCheck], &str>) -> Check {
    let check = judge(
        &Record {
            id: "dkim",
            title: format!("{name}: signature on outgoing mail (DKIM)"),
            ok: "Mail is signed, and the key in DNS is the one this server signs with.",
            missing: "Mail from the domain is signed, but the public key is not in DNS, so nobody can verify the signature.",
            when_missing: Outcome::Problem,
            when_wrong: Outcome::Problem,
        },
        found,
    );
    let (Outcome::Problem, Ok(found)) = (check.result, found) else {
        return check;
    };
    let wrong = found
        .iter()
        .filter(|record| !record.status.works() && record.status != Status::Unknown)
        .copied()
        .collect::<Vec<_>>();
    let mut fix = publish(&wrong);
    if wrong.iter().any(|record| record.status != Status::Missing) {
        fix.text = format!(
            "If the key in DNS belongs to another server that signs for the domain, leave it: delete the key here and add one by another name. Otherwise replace it. {}",
            fix.text
        );
    }
    let working = found.iter().filter(|record| record.status.works()).count();
    if working == 0 {
        return check.fix(fix);
    }
    // Every message is signed with each key, and one good signature will do.
    let names = wrong
        .iter()
        .map(|record| record.name.as_str())
        .collect::<Vec<_>>();
    Check::new(
        "dkim",
        &check.title,
        Outcome::Warning,
        format!(
            "Mail is signed with {}, and for {} the right public key is not in DNS: {}. Receivers go by the other signature, unless it is of a kind they do not know.",
            plural(found.len() as u64, "key"),
            wrong.len(),
            listed(&names)
        ),
    )
    .fix(fix)
}

/// `mx` is what was found of the domain's MX record, which the usual SPF
/// record refers to.
fn spf(
    local: &Local,
    name: &str,
    host: Option<&Host>,
    mx: Result<&[&RecordCheck], &str>,
    found: Result<&[&RecordCheck], &str>,
    included: &BTreeMap<String, String>,
) -> Check {
    let title = format!("{name}: servers that may send its mail (SPF)");
    let judged = judge(
        &Record {
            id: "spf",
            title: title.clone(),
            ok: "The domain says that this server may send its mail.",
            missing: "Nothing in DNS says which servers may send mail for the domain, so receivers trust its mail less and forgeries are harder to spot.",
            when_missing: Outcome::Warning,
            when_wrong: Outcome::Problem,
        },
        found,
    );
    let (Ok([found]), Some(host)) = (found, host) else {
        return judged;
    };
    let too_many = |record: &str| record::takes_too_many(record, included);
    let host_addresses = host.public_addresses();
    let relay = local.smarthost.as_ref().ok().and_then(Option::as_ref);
    let for_anyone = |record: &String| {
        record
            .split_whitespace()
            .any(|term| matches!(term.to_ascii_lowercase().as_str(), "all" | "+all"))
    };
    let own = if relay.is_some() {
        Vec::new()
    } else {
        host_addresses
    };
    let fix = |text: String| Fix::new(text).page("domains");
    if let [published] = found.published.as_slice()
        && found.status != Status::Unknown
        && !record::is_broken(published)
        && too_many(published)
    {
        let covered = found.status.works() || own.is_empty();
        return Check::new(
            "spf",
            &title,
            judged.result.min(Outcome::Warning),
            format!(
                "The record takes more than {MAX_LOOKUPS} lookups, and receivers stop there: each include, a, mx, ptr, exists and redirect is one, and so is each of them in the records it includes. {}",
                if covered {
                    "Who is named after that point fails, and some receivers ignore the whole record."
                } else {
                    "They then ignore the record, or never get to who is named last, and this server is not named before that."
                }
            ),
        )
        .fix(fix(format!(
            "Shorten the TXT record {name} that begins with v=spf1: take out every service that no longer sends for the domain, and \"a\" and \"mx\" where an address (ip4: or ip6:), which takes no lookup, says the same.{} The other mail of the domain stays at risk until {MAX_LOOKUPS} lookups are enough.",
            if covered {
                String::new()
            } else {
                format!(" Put {} right after v=spf1.", record::terms(&own))
            }
        )));
    }
    // Mail leaves from the relay's addresses, so it does not matter whether
    // the record covers this server's. Whether it covers the relay's only its
    // operator can tell.
    if let (Some(relay), [published]) = (relay, found.published.as_slice())
        && found.status != Status::Unknown
        && !for_anyone(published)
    {
        return Check::new(
            "spf",
            &title,
            Outcome::NotChecked,
            format!(
                "The record is there. Your mail leaves through {relay}, and only its operator knows whether the record allows all of its addresses."
            ),
        )
        .what(super::ELSEWHERE)
        .fix(
            Fix::new("Compare the record with what the operator of the relay asks for, usually an \"include:\" of theirs.")
                .page("domains"),
        );
    }
    if judged.result == Outcome::Ok
        && let Err(error) = &local.smarthost
    {
        return Check::new(
            "spf",
            &title,
            Outcome::NotChecked,
            format!(
                "The record names this server. Whether mail leaves through another one could not be read: {error}"
            ),
        );
    }
    if !matches!(judged.result, Outcome::Problem | Outcome::Warning) {
        return judged;
    }
    if found.status == Status::Missing {
        return judged.fix(if let Some(relay) = relay {
            // The usual record would name this server and shut out the relay.
            fix(format!(
                "Ask the operator of {relay}, through which your mail leaves, what to put in the record; usually it is an \"include:\" of theirs. Whoever else sends for the domain belongs in it as well."
            ))
        } else {
            let covered = matches!(mx, Ok([mx, ..]) if mx.status.works());
            let value = if covered || own.is_empty() {
                found.value.clone()
            } else {
                record::first(&own)
            };
            fix(format!(
                "If others send mail for the domain too (a newsletter or invoicing service, a website, another server), put what they ask for in front of \"-all\"; without that, their mail will be refused. At your DNS provider, add a TXT record {name}: {value}"
            ))
        });
    }
    if let Some(broken) = found
        .published
        .iter()
        .find(|published| record::is_broken(published))
    {
        return judged.fix(fix(format!(
            "The record has a mistake in it, so receivers ignore all of it. Correct that first, then check again: {}",
            super::clip(broken, 500)
        )));
    }
    if matches!(host.addresses, Lookup::Missing) && found.published.len() == 1 {
        return judged.fix(fix(format!(
            "First add an address record for {}; see \"The server's name\".",
            host.name
        )));
    }
    let Some(merged) = record::merged(&found.published, &own) else {
        return judged.fix(fix(if found.published.len() > 1 {
            "Merge the records into one by hand that names everyone who is named now, and delete the others. Keep \"v=spf1\" once at the beginning and one \"all\" at the end.".to_string()
        } else {
            // Too long, or with characters that no record has.
            format!(
                "Change the TXT record {name} that begins with v=spf1 by hand: put {} right after v=spf1, and take out what is no longer needed. It is very long or has characters that do not belong there, so no finished text is given here.",
                record::terms(&own)
            )
        }));
    };
    if too_many(&merged) {
        // Only several: one that takes too many was dealt with above.
        return judged.fix(fix(format!(
            "Merge the TXT records of {name} that begin with v=spf1 into one by hand, and delete the others. Together they take more than {MAX_LOOKUPS} lookups (each include, a, mx, ptr, exists and redirect is one, and so is each of them in the records it includes), where receivers stop, so first leave out every service that no longer sends for the domain.{}",
            if own.is_empty() {
                String::new()
            } else {
                format!(" Put {} right after v=spf1.", record::terms(&own))
            }
        )));
    }
    judged.fix(fix(if found.published.len() > 1 {
        format!(
            "Delete all but one of the TXT records of {name} that begin with v=spf1, and change that one to the following, which names everyone that any of them names. Leave out who no longer sends for the domain. The record: {merged}"
        )
    } else if found.published.iter().any(for_anyone) {
        format!(
            "Find out who else sends for the domain (a newsletter or invoicing service, a website, another server), and put what they ask for in front of \"~all\"; until then their mail is looked at more closely. Change the TXT record {name} that begins with v=spf1 to: {merged}"
        )
    } else {
        let unread = record::unread(&merged, included);
        let others = if unread.is_empty() {
            "Everyone who may send now still may.".to_string()
        } else {
            format!(
                "It includes {}, where no such record could be read; while that is so, receivers may ignore all of it, so correct that too or take it out.",
                listed(&unread)
            )
        };
        format!(
            "Add this server to the record. {others} Change the TXT record {name} that begins with v=spf1 to: {merged}"
        )
    }))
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
    if record.result == Outcome::Problem {
        // What is suggested for a domain without a record would take back the
        // policy and the address for reports that somebody chose.
        let several = found.is_ok_and(|found| found.iter().any(|it| it.published.len() > 1));
        record = record.fix(
            Fix::new(if several {
                format!("At your DNS provider, keep the TXT record _dmarc.{name} that says what you want, and delete the others that begin with v=DMARC1.")
            } else {
                format!("At your DNS provider, correct the policy in the TXT record _dmarc.{name}: p=none only asks for reports, p=quarantine has forgeries put in the spam folder, p=reject has them refused. Leave the rest as it is.")
            })
            .page("domains"),
        );
    }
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
            record = record.what("ready").fix(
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
                .amount(failed)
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
    with_others: &[String],
    found: Result<&[&RecordCheck], &str>,
    policy: Option<&Policy>,
) -> Check {
    let title = format!("{name}: {MTA_STS}");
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
    if local.config.security.mta_sts_mode == MtaStsMode::Enforce
        && with_others.iter().any(|other| other == name)
    {
        return Check::new(
            "mta_sts",
            &title,
            Outcome::Advice,
            "The policy only names this server, but DNS names others as well that take the domain's mail. Whoever follows the policy does not deliver to those, so they are of no help while this one is down.",
        )
        .fix(
            Fix::new("If the others are to help out, go back to \"testing\". If they are not, remove them from the MX records.")
                .setting("security.mta_sts_mode")
                .command("sudo rmail_ctl settings set security.mta_sts_mode testing"),
        );
    }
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
                    // Enforced, a certificate that others do not accept keeps
                    // all mail out.
                    let accepted = server::certificate(local).result == Outcome::Ok;
                    let next = if !with_others.is_empty() {
                        Fix::new(format!(
                            "Leave it like this as long as other servers take mail as well, which they do for {}. The policy only names this one, and once it is enforced, nobody would deliver to them while this one is down.",
                            listed(with_others)
                        ))
                        .page("domains")
                    } else if accepted {
                        Fix::new("When the reports have shown no failures for a few weeks, choose \"enforce\", then update the record's id at your DNS provider.")
                            .setting("security.mta_sts_mode")
                            .command("sudo rmail_ctl settings set security.mta_sts_mode enforce")
                    } else {
                        Fix::new("Before anything else, put the certificate in order; see \"Certificate\". If the policy were enforced now, no mail would arrive.")
                            .page("certificates")
                    };
                    Check::new(
                        "mta_sts",
                        &title,
                        Outcome::Advice,
                        "The policy works, but it is in testing: other servers report failures and still deliver without encryption.",
                    )
                    .fix(next)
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
    let title = format!("{name}: {POSTMASTER}");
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
    let missing = crate::db::ROLES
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
    .names(missing.iter().cloned())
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
