//! The checks about the server as a whole.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::backup_state;
use crate::config::{AcmeChallenge, ScannerFailureAction};
use crate::dnscheck::{Lookup, Status};
use crate::heartbeat::State;
use crate::proxy::Network;
use crate::shell;
use crate::terminal::printable;

use super::access::{self, Need, Reach, ServiceUser, Step};
use super::chain::Chain;
use super::deadline::{Deadline, LOCKED, TOO_LONG, is_only_time};
use super::domains::{covers, or_unread, unread};
use super::local::{
    CertificateFile, Cut, DELIVERED_DAYS, Disk, FAILED_DAYS, FEEDBACK_DAYS, Fact, Files,
    INBOUND_DAYS, Last, Local, UNUSED_DAYS,
};
use super::outbound::Finding;
use super::probe::{Answer, Listener, Probes, Speaks, listeners};
use super::{Check, EARLIER, Fix, NOT_ASKED, Outcome, SKIPPED, ago, between, days, listed, plural};

const DAY: i64 = 86_400;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// A nightly backup may miss a night while the machine is down.
const BACKUP_DAYS: i64 = 3;
/// A message that waits longer than this is not just greylisted.
const QUEUE_HOURS: i64 = 24;
/// More messages than this at once are a backlog, or somebody sending spam.
const QUEUE_MANY: usize = 25;
/// The services that use the certificate.
const WITH_TLS: &[&str] = &["smtpd", "imapd", "web", "webmail"];
/// The check that says when the server's own data could not be read, which
/// the checks that need it only mention.
pub(super) const DATA_READABLE: &str = "data_readable";
const HISTORY: &str = "the record of connections";

pub(super) fn checks(local: &Local, probes: Option<&Probes>) -> Vec<Check> {
    let mut checks = vec![
        data_readable(local),
        services(local, probes),
        receiving(local, probes),
        inbound(local),
        received(local),
        delivered(local),
        submission(local, probes),
        reading(local, probes),
    ];
    checks.extend(other_listeners(local, probes));
    checks.push(service_write_access(local));
    checks.extend(restart_pending(local));
    checks.push(version(local));
    checks.push(certificate(local));
    checks.extend(certificate_key(local));
    checks.extend(certificate_in_use(local, probes));
    checks.extend(certificate_renewal(local));
    checks.push(plaintext_web(local));
    checks.extend(plaintext_oauth(local));
    checks.push(later_decryption(local, probes));
    checks.push(resolver(probes));
    checks.push(host_name(local, probes));
    checks.push(reverse_dns(local, probes));
    checks.extend(outbound(local));
    checks.push(admin(local));
    checks.push(passwords(local));
    checks.push(backup(local));
    checks.push(offsite(local));
    checks.push(alerts(local));
    checks.extend(disks(local));
    checks.push(files(local));
    checks.push(queue(local));
    checks.extend(relays(local));
    checks.extend(quotas(local));
    checks.push(app_passwords(local));
    checks.push(catchalls(local));
    checks.push(forged_mail(local));
    checks.push(spam_filter(local, probes));
    checks.push(sender_alignment(local));
    checks.push(sending_limits(local));
    checks.push(message_size(local));
    checks.push(proxies(local));
    checks.extend(lmtp(local));
    checks.extend(feedback(local));
    checks
}

/// Whether something noted at `then` still says how things are.
pub(super) fn is_recent(now: i64, then: i64) -> bool {
    now.saturating_sub(then) < DAY
}

pub(super) fn restart(services: &[&str]) -> String {
    let units = services
        .iter()
        .map(|service| format!(" --unit {service}"))
        .collect::<String>();
    format!("sudo rmail_ctl service restart{units}")
}

fn set(key: &str, value: &str) -> Option<String> {
    shell::command("sudo rmail_ctl settings set {} {}", &[key, value])
}

/// Everything that is read from the server itself and could not be. What
/// depends on it says that it was not checked, which alone would look as if
/// nothing were wrong.
fn data_readable(local: &Local) -> Check {
    let title = "The server's own data";
    let whole = [
        ("the settings", local.settings.as_ref().err()),
        ("all of the database", local.database.as_ref().err()),
        ("the domains and signing keys", local.domains.as_ref().err()),
        ("the accounts and aliases", local.accounts.as_ref().err()),
        ("the routes", local.smarthost.as_ref().err()),
        ("the refusals of relays", local.refusals.as_ref().err()),
        ("the state of the services", local.services.as_ref().err()),
        ("two-factor sign-in", local.admin_two_factor.as_ref().err()),
        ("the last renewal", local.renewal.as_ref().err()),
        ("the record of backups", local.backups.as_ref().err()),
        ("the alerts", local.undelivered_alerts.as_ref().err()),
        ("the DMARC reports", local.dmarc_reports.as_ref().err()),
        ("the complaints", local.unrecorded_feedback.as_ref().err()),
        ("the dismissed advice", local.dismissed.as_ref().err()),
        // One record tells all of these.
        (
            HISTORY,
            local
                .inbound
                .as_ref()
                .err()
                .or(local.received.as_ref().err())
                .or(local.delivered.as_ref().err()),
        ),
        ("the notes of the setup guide", local.guide.as_ref().err()),
        ("the queue", local.queue.as_ref().err()),
        ("the mail folders", local.files.as_ref().err()),
    ];
    let disks = local
        .disks
        .iter()
        .map(|disk| ("the free space", disk.as_ref().err()));
    let (cut_short, whole): (Vec<_>, Vec<_>) = whole
        .into_iter()
        .chain(disks)
        .filter_map(|(what, error)| Some((what.to_string(), error?)))
        .partition(|(_, error)| is_only_time(error));
    let mailboxes = local
        .accounts
        .iter()
        .flat_map(|accounts| &accounts.unreadable)
        .map(|(account, error)| {
            let seen = seen_earlier(local, account).map(|ago| format!(", as seen {ago}"));
            let seen = seen.unwrap_or_default();
            (format!("the mailbox of {account}{seen}"), error)
        });
    let failed = whole.into_iter().chain(mailboxes).collect::<Vec<_>>();
    let only_history = matches!(&*failed, [(what, _)] if what == HISTORY);
    let (locked, slow): (Vec<_>, Vec<_>) = cut_short
        .into_iter()
        .partition(|(_, error)| error.as_str() == LOCKED);
    let names = |parts: Vec<(String, &String)>| -> Vec<String> {
        parts.into_iter().map(|(what, _)| what).collect()
    };
    let locked = names(locked);
    let mut slow = names(slow);
    slow.extend(looked_at_in_part(local));
    let mut left = Vec::new();
    if !slow.is_empty() {
        left.push(format!(
            "There was not enough time to look at {}, so any damage there was not found. The disk is slow or busy, or there is a lot of it.",
            listed(&slow)
        ));
    }
    if !locked.is_empty() {
        left.push(format!(
            "Another program kept the database locked, so this could not be read: {}. Check again later.",
            listed(&locked)
        ));
    }
    let left = (!left.is_empty()).then(|| left.join(" "));
    if failed.is_empty() {
        if let Some(left) = left {
            return Check::new(
                DATA_READABLE,
                title,
                Outcome::NotChecked,
                format!("{left} In what was looked at, no damage was found."),
            );
        }
        let begun = local.database.as_ref().ok().map(|looked| &looked.begun);
        // Those say themselves how far they got.
        let files = local.files.as_ref().ok().and_then(|files| files.partly);
        let queue = local.queue.as_ref().ok().and_then(|queue| queue.partly);
        let partly = [
            files.map(|_| "the mail folders"),
            queue.map(|_| "the queue"),
        ];
        let partly = partly.into_iter().flatten().collect::<Vec<_>>();
        return Check::new(
            DATA_READABLE,
            title,
            Outcome::Ok,
            format!(
                "A quick look through the main database found no damage{}. The mail folders and the queue can be read.{}{} The messages, and the database that each mailbox has of its own, are not looked through.",
                begun
                    .filter(|begun| !begun.is_empty())
                    .map(|begun| format!("; large tables were only begun ({})", listed(begun)))
                    .unwrap_or_default(),
                if partly.is_empty() {
                    String::new()
                } else {
                    format!(" Only part of {} was looked at.", listed(&partly))
                },
                local
                    .history_from
                    .map(|from| match local.now - from {
                        ..60 => format!(" Of {HISTORY}, only the end was read."),
                        _ => format!(
                            " Of {HISTORY}, only the last {} could be read in time.",
                            between(from, local.now)
                        ),
                    })
                    .unwrap_or_default()
            ),
        );
    }
    // One cause often has several effects; the same words are said once.
    let mut reasons = failed
        .iter()
        .map(|(_, error)| error.as_str())
        .collect::<Vec<_>>();
    reasons.sort_unstable();
    reasons.dedup();
    let what = failed
        .iter()
        .map(|(what, _)| what.as_str())
        .collect::<Vec<_>>();
    Check::new(
        DATA_READABLE,
        title,
        Outcome::Problem,
        format!(
            "Could not be read: {} ({}). {}, and what depends on it was not checked.{}",
            listed(&what),
            listed(&reasons),
            if only_history {
                "Mail does not wait for it, but what happens to messages may not be recorded"
            } else {
                "The services need it as well"
            },
            left.map(|left| format!(" {left}")).unwrap_or_default()
        ),
    )
    .fix(Fix::new(if only_history {
        "A damaged history is not repaired. To start a new one, stop the services (sudo rmail_ctl service stop), move the folder _tracking in the mail folder somewhere else, and start them again (sudo rmail_ctl service start). What happened to earlier messages can then no longer be looked up in the console; the mail itself is not touched. You can keep the folder you moved. If other files on that disk cannot be read either, the disk is failing: copy everything somewhere safe first."
    } else {
        "If rMail was updated just now, start its services and check again: they add what a new version needs. If not, the database or the disk is damaged. Copy the database and the mail folders somewhere safe before trying anything, then restore the newest backup; the deployment guide says how."
    }))
}

/// When something was found of `account`, if there was no time to see whether
/// it is still so.
fn seen_earlier(local: &Local, account: &str) -> Option<String> {
    let accounts = local.accounts.as_ref().ok()?;
    let at = accounts.earlier.get(account)?;
    Some(ago(local.now, *at))
}

/// What may be damaged without another check saying that not all of it was
/// looked at.
fn looked_at_in_part(local: &Local) -> Vec<String> {
    let mut left = Vec::new();
    let database = local.database.as_ref().ok();
    if let Some(looked) = database.filter(|looked| !looked.is_enough()) {
        left.push(match looked.through {
            0 => "the tables of the main database".to_string(),
            _ => plural(looked.left as u64, "table") + " of the main database",
        });
    }
    let mailboxes = local.accounts.as_ref().map_or(0, |it| it.not_measured);
    if mailboxes > 0 {
        let databases = if mailboxes == 1 {
            "database"
        } else {
            "databases"
        };
        let mailboxes = plural(mailboxes as u64, "mailbox");
        left.push(format!("the {databases} of {mailboxes}"));
    }
    left
}

// ---------------------------------------------------------------------------
// Services and listeners

/// What a service is called when talking to an administrator.
fn described(service: &str) -> String {
    let does = match service {
        "smtpd" => "takes in mail",
        "imapd" => "lets mail apps read mail",
        "outbound" => "sends mail out",
        "web" => "is the admin console and renews certificates",
        "webmail" => "is mail in the browser",
        "classifier" => "sorts mail",
        _ => return service.to_string(),
    };
    format!("{service} (it {does})")
}

/// Services none of whose ports take connections.
fn unreachable(probes: Option<&Probes>) -> BTreeSet<&'static str> {
    let listeners = || {
        probes
            .into_iter()
            .flat_map(|probes| &probes.ports.listeners)
    };
    let refused = |answer: &Answer| matches!(answer, Answer::Refused(_));
    listeners()
        .filter(|(_, answer)| refused(answer))
        .map(|(listener, _)| listener.service)
        .filter(|service| {
            listeners()
                .filter(|(listener, _)| listener.service == *service)
                .all(|(_, answer)| refused(answer))
        })
        .collect()
}

/// Whether `service` is known to be down: it stopped reporting, or it never
/// did and its ports are closed.
fn is_down(service: &super::local::Service, unreachable: &BTreeSet<&str>) -> bool {
    match service.state {
        State::Running => false,
        State::Stopped => true,
        State::Unknown => unreachable.contains(service.name),
    }
}

fn services(local: &Local, probes: Option<&Probes>) -> Check {
    let unreachable = unreachable(probes);
    let (id, title) = ("services", "Services");
    let services = match or_unread(&local.services, id, title, "list of services") {
        Ok(services) => services,
        Err(check) => return *check,
    };
    let find = |state: &dyn Fn(&super::local::Service) -> bool| {
        services
            .iter()
            .filter(|service| service.required && state(service))
            .map(|service| service.name)
            .collect::<Vec<_>>()
    };
    let start = |names: &[&str]| {
        let units = names
            .iter()
            .map(|name| format!(" --unit {name}"))
            .collect::<String>();
        Fix::new("Start them. If they stop again, the log says why.")
            .page("system")
            .command(format!("sudo rmail_ctl service start{units}"))
            .command(format!("sudo journalctl -u rmail_{} -n 50", names[0]))
    };
    let names =
        |names: &[&str]| listed(&names.iter().map(|name| described(name)).collect::<Vec<_>>());
    let stopped = find(&|service| is_down(service, &unreachable));
    // One without ports cannot be seen to be down, only not to report.
    let silent =
        find(&|service| service.state == State::Unknown && !is_down(service, &unreachable));
    if !stopped.is_empty() {
        let seen = services
            .iter()
            .filter(|service| stopped.contains(&service.name))
            .filter_map(|service| service.last_seen)
            .max()
            .map(|at| format!(" The last sign of life was {}.", ago(local.now, at)))
            .unwrap_or_default();
        return Check::new(
            id,
            title,
            Outcome::Problem,
            if silent.is_empty() {
                format!("Not running: {}.{seen}", names(&stopped))
            } else {
                format!(
                    "Not running: {}.{seen} Never heard from: {}.",
                    names(&stopped),
                    names(&silent)
                )
            },
        )
        .names(stopped.clone())
        .fix(start(&[stopped, silent].concat()));
    }
    if !silent.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "Never heard from: {}. Either they have not been started on this server, or not since the last update.",
                names(&silent)
            ),
        )
        .names(silent.clone())
        .fix(
            start(&silent)
                .setting("global.expected_services")
                .also(" If you do not want one of them, take it off the list of expected services."),
        );
    }
    Check::new(
        id,
        title,
        Outcome::Ok,
        "Every service this server needs has reported in the last minute or so.",
    )
}

struct Port {
    id: &'static str,
    title: &'static str,
    ok: &'static str,
    kinds: &'static [&'static str],
}

pub(super) fn is_local_only(address: SocketAddr) -> bool {
    address.ip().is_loopback()
}

/// Whether the listeners of `port` answer. Without a `probes` it says that
/// this was left out.
fn answering(local: &Local, probes: Option<&Probes>, port: &Port) -> Check {
    let check = |outcome, detail: String| Check::new(port.id, port.title, outcome, detail);
    let Some(probes) = probes else {
        return check(Outcome::NotChecked, SKIPPED.to_string());
    };
    let mine = probes
        .ports
        .listeners
        .iter()
        .filter(|(listener, _)| port.kinds.contains(&listener.kind))
        .collect::<Vec<_>>();
    if mine.is_empty() {
        return check(
            Outcome::NotChecked,
            "The ports have not been tried since they were set.".to_string(),
        );
    }
    let failed = mine
        .iter()
        .filter_map(|(listener, answer)| {
            let reason = match answer {
                Answer::Fine(_) | Answer::Unencrypted => return None,
                Answer::Refused(error) => format!("does not take connections ({error})"),
                Answer::Wrong(error) => format!("does not answer properly ({error})"),
            };
            Some((listener.service, format!("{} {reason}", listener.address)))
        })
        .collect::<Vec<_>>();
    if failed.is_empty() {
        return check(Outcome::Ok, port.ok.to_string());
    }
    let services = failed
        .iter()
        .map(|(service, _)| *service)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let unreachable = unreachable(Some(probes));
    let down = local.services.as_ref().is_ok_and(|all| {
        services.iter().all(|name| {
            all.iter().any(|service| {
                service.name == *name && service.required && is_down(service, &unreachable)
            })
        })
    });
    if down {
        return check(
            Outcome::NotChecked,
            format!("{} is not running; see \"Services\".", listed(&services)),
        );
    }
    // Without a certificate they are not opened, and with one that cannot be
    // used they end every connection.
    if (!matches!(local.certificate.file, CertificateFile::Installed(_))
        || local.certificate.key_error.is_some())
        && mine.iter().all(|(listener, answer)| {
            matches!(answer, Answer::Fine(_) | Answer::Unencrypted)
                || listener.speaks == Speaks::Tls
        })
    {
        return check(
            Outcome::NotChecked,
            "Ports that are encrypted from the start only work with a certificate that can be used; see \"Certificate\" and its private key.".to_string(),
        )
        .what(super::ELSEWHERE);
    }
    let failed = failed.into_iter().map(|(_, text)| text).collect::<Vec<_>>();
    check(
        Outcome::Problem,
        format!("Tried from this server: {}.", listed(&failed)),
    )
    .fix(
        Fix::new("The service may not have been restarted since the address was changed, or another program holds the port; then its log says so.")
        .page("system")
        .command(restart(&services))
        .command(format!("sudo journalctl -u rmail_{} -n 50", services[0])),
    )
}

pub(super) fn configured(local: &Local, kinds: &[&str]) -> Vec<Listener> {
    listeners(&local.config.global)
        .into_iter()
        .filter(|listener| kinds.contains(&listener.kind))
        .collect()
}

fn from_outside(listeners: &[Listener]) -> bool {
    listeners
        .iter()
        .any(|listener| !is_local_only(listener.address))
}

/// The setting that says where listeners of `kind` listen.
pub(super) fn listener_setting(kind: &str) -> &'static str {
    match kind {
        "smtp" => "global.listeners.smtp",
        "submission" => "global.listeners.submission",
        "smtps" => "global.listeners.smtps",
        "imap" => "global.listeners.imap",
        "imaps" => "global.listeners.imaps",
        "pop3s" => "global.listeners.pop3s",
        "webmail" => "global.listeners.webmail",
        "http" => "global.listeners.http",
        other => unreachable!("no advice is given about {other}"),
    }
}

/// Have listeners of `kind` listen on `port` of every address in the families
/// of `examples`, or of both when there are none, and still wherever else they
/// do now. Then `text` says what is done.
fn listen(
    local: &Local,
    kind: &'static str,
    service: &'static str,
    port: u16,
    examples: &[IpAddr],
    text: String,
) -> Fix {
    let key = listener_setting(kind);
    if let Some(taken) = local
        .others_listening
        .iter()
        .find(|address| address.port() == port)
    {
        // The service would not start at all.
        return Fix::new(format!(
            "Something else on this machine already takes connections on {taken}. Find out what it is, and stop it or have it pass them on to {service}. Only then let {service} listen there."
        ))
        .setting(key)
        .command(format!("sudo ss -ltnp 'sport = :{port}'"));
    }
    // Another service of rMail may still have the port from before its
    // settings were changed. This one lets go of its own when it restarts.
    let held = local
        .still_listening
        .iter()
        .find(|address| address.port() == port);
    let holders = local
        .services
        .iter()
        .flatten()
        .filter(|other| {
            other.name != service && other.state == State::Running && !other.pending.is_empty()
        })
        .map(|other| other.name)
        .collect::<Vec<_>>();
    let wants = |v4: bool| examples.is_empty() || examples.iter().any(|ip| ip.is_ipv4() == v4);
    let addresses = everywhere(local, kind, port, wants);
    let value = format!(
        "[{}]",
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let fix = Fix::new(text).setting(key);
    match held {
        Some(address) if !holders.is_empty() => fix
            .also(&format!(
                " Another service of rMail may still take connections on {address}, as it did before its settings were changed, so {} restarted first.",
                if holders.len() == 1 {
                    format!("{} is", holders[0])
                } else {
                    format!("{} are", listed(&holders))
                }
            ))
            .command(restart(&holders)),
        _ => fix,
    }
    .command_if(set(key, &value))
    .command(restart(&[service]))
}

/// `port` of every address in the families that are wanted, and where else
/// listeners of `kind` are now.
pub(super) fn everywhere(
    local: &Local,
    kind: &str,
    port: u16,
    wants: impl Fn(bool) -> bool,
) -> Vec<String> {
    // `[::]` is every IPv6 address, and with this setting off every IPv4 one
    // as well; then a second listener for those could not start.
    let one_for_both = local.ipv6 && !local.config.global.tcp_listener.ipv6_only;
    let mut addresses = Vec::new();
    if one_for_both {
        addresses.push(format!("[::]:{port}"));
    } else {
        if wants(true) {
            addresses.push(format!("0.0.0.0:{port}"));
        }
        if wants(false) && local.ipv6 {
            addresses.push(format!("[::]:{port}"));
        }
    }
    for listener in configured(local, &[kind]) {
        let address = listener.address;
        let included = address.port() == port && (one_for_both || wants(address.is_ipv4()));
        if !included {
            addresses.push(address.to_string());
        }
    }
    addresses
}

/// The public addresses DNS gives for this server's name, one per family,
/// that none of its listeners of `kind` takes connections on. Who tries that
/// address first has to wait, or gets no further.
fn unserved(local: &Local, probes: Option<&Probes>, kind: &str) -> Vec<IpAddr> {
    let open = configured(local, &[kind])
        .into_iter()
        .map(|listener| listener.address.ip())
        .filter(|ip| !ip.is_loopback())
        .collect::<Vec<_>>();
    let Some(Lookup::Found(announced)) = probes.map(|probes| &probes.host.addresses) else {
        return Vec::new();
    };
    if open.is_empty() {
        return Vec::new();
    }
    let both = !local.config.global.tcp_listener.ipv6_only;
    [true, false]
        .into_iter()
        .filter(|v4| {
            !open.iter().any(|ip| {
                ip.is_ipv4() == *v4 || (*v4 && both && ip.is_ipv6() && ip.is_unspecified())
            })
        })
        .filter_map(|v4| {
            announced
                .iter()
                .find(|ip| ip.is_ipv4() == v4 && crate::deliverability::is_public(**ip))
                .copied()
        })
        .collect()
}

/// A warning when one of `kinds` leaves out an address that DNS announces.
fn one_family_only(
    local: &Local,
    probes: Option<&Probes>,
    port: &Port,
    kinds: &[&'static str],
) -> Option<Check> {
    let (kind, missing) = kinds
        .iter()
        .map(|kind| (*kind, unserved(local, probes, kind)))
        .find(|(_, missing)| !missing.is_empty())?;
    let first = configured(local, &[kind])
        .into_iter()
        .find(|listener| !is_local_only(listener.address))?;
    let number = first.address.port();
    let ip = missing.first()?;
    let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
    let host = local.config.global.server_hostname();
    let check = Check::new(
        port.id,
        port.title,
        Outcome::Warning,
        format!(
            "DNS gives {host} the {family} address {ip}, but nothing listens on port {number} over {family}. Whoever uses that address {}.",
            if ip.is_ipv4() {
                "does not get through, and that is most of the internet"
            } else {
                "has to wait and try the other, or does not get through"
            }
        ),
    );
    Some(check.fix(if ip.is_ipv6() && !local.ipv6 {
        Fix::new(format!(
            "This machine does not use IPv6. Remove the AAAA record of {host} at your DNS provider, or turn IPv6 on."
        ))
    } else {
        listen(
            local,
            kind,
            first.service,
            number,
            &missing,
            format!("Listen on every {family} address as well, then restart {}.", first.service),
        )
    }))
}

fn receiving(local: &Local, probes: Option<&Probes>) -> Check {
    let port = Port {
        id: "listener_smtp",
        title: "Receiving mail (port 25)",
        ok: "The service that takes mail from other servers answers on this machine.",
        kinds: &["smtp"],
    };
    let answers = answering(local, probes, &port);
    if answers.result == Outcome::Problem {
        return answers;
    }
    let listeners = configured(local, port.kinds);
    // A proxy in front takes the connections and says whose they are, or a
    // router passes port 25 on to another one here.
    let proxied = !local
        .config
        .security
        .proxy_protocol_trusted_networks
        .is_empty();
    let passed_on = proxied || matches!(local.inbound, Ok(Some(_)));
    let detail = if !from_outside(&listeners) && !proxied {
        "Port 25 is only open to this machine itself, so no other server can deliver mail here."
    } else if !passed_on
        && !listeners
            .iter()
            .any(|listener| listener.address.port() == 25)
    {
        "Mail is not taken on port 25. Other servers only ever try that port, so unless something passes it on, no mail arrives."
    } else {
        return one_family_only(local, probes, &port, &["smtp"]).unwrap_or(answers);
    };
    Check::new(port.id, port.title, Outcome::Warning, detail).fix(listen(
        local,
        "smtp",
        "smtpd",
        25,
        &[],
        "Listen on port 25 of every address, then restart smtpd.".to_string(),
    ))
}

/// What to add when a port that is encrypted from the start is opened.
fn once_there_is_a_certificate(local: &Local) -> &'static str {
    if matches!(local.certificate.file, CertificateFile::Installed(_)) {
        ""
    } else {
        " The port opens once there is a certificate."
    }
}

/// The server cannot see itself from outside; what it can see is who came in.
fn inbound(local: &Local) -> Check {
    let (id, title) = ("inbound_reachable", "Reaching port 25 from the internet");
    match &local.inbound {
        Ok(Some(at)) => Check::new(
            id,
            title,
            Outcome::Ok,
            format!(
                "A server on the internet connected {}, so the port can be reached.",
                ago(local.now, *at)
            ),
        ),
        other => {
            let host = local.config.global.server_hostname();
            let why = match (other, local.history_from.or(local.history_begins)) {
                (Err(error), _) if error == TOO_LONG => {
                    "There was not enough time to read the record of connections, and".to_string()
                }
                (Err(error), _) => {
                    format!("The record of connections could not be read ({error}), and")
                }
                (_, Some(from)) if local.history_from.is_none() => {
                    let length = match local.now - from {
                        ..60 => "The record of connections has only just begun".to_string(),
                        _ => format!(
                            "No server on the internet has connected in the last {}, and the record of connections does not go back further",
                            between(from, local.now)
                        ),
                    };
                    format!("{length}. That is normal for a new server, but")
                }
                (_, Some(from)) if local.now - from < 60 => {
                    "There was only enough time to read the end of the record of connections, and"
                        .to_string()
                }
                (_, Some(from)) => format!(
                    "No server on the internet has connected in the last {}. There was not enough time to look further back, and",
                    between(from, local.now)
                ),
                _ => format!(
                    "No server on the internet has connected in the last {INBOUND_DAYS} days. That is normal for a new server, but"
                ),
            };
            Check::new(
                id,
                title,
                Outcome::NotChecked,
                format!(
                    "{why} a server cannot tell by itself whether a firewall or the provider blocks the port."
                ),
            )
            .fix(
                Fix::new("Send yourself a message from an account elsewhere, or run this on a computer in another network. \"220\" in the answer means it works; many home connections block the port on their side.")
                    .command_with("nc -w 10 {} 25", &[&host]),
            )
        }
    }
}

/// Whether mail really comes in: a connection may be no more than somebody
/// trying the port.
fn received(local: &Local) -> Check {
    let (id, title) = ("inbound_received", "Mail from other servers");
    let fix = Fix::new("Write to an address of this server from an account at another provider.")
        .page("setup");
    let past = Past {
        found: &local.received,
        days: INBOUND_DAYS,
        happened: "message from another server arrived",
        not: "No message from another server has arrived",
        normal: "That is normal for a new server.",
    };
    past.check(local, id, title, fix)
}

/// Whether mail really leaves: another server took some.
fn delivered(local: &Local) -> Check {
    let (id, title) = ("outbound_delivered", "Mail to other servers");
    let fix = Fix::new("Send a message to an address at another provider: in webmail, or from the last step of the setup guide, which also shows what the other server answers.")
        .page("setup");
    let past = Past {
        found: &local.delivered,
        days: DELIVERED_DAYS,
        happened: "message from this server was taken by another one",
        not: "No other server has taken a message from this one",
        normal: "That is normal while nobody writes to anyone outside.",
    };
    past.check(local, id, title, fix)
}

/// Something the record of connections may tell, in words.
struct Past<'a> {
    found: &'a Fact<Last>,
    /// How long it proves that things work now.
    days: i64,
    happened: &'a str,
    not: &'a str,
    /// Why it is no sign of trouble that it did not.
    normal: &'a str,
}

impl Past<'_> {
    fn check(&self, local: &Local, id: &str, title: &str, fix: Fix) -> Check {
        let last = match self.found {
            Ok(last) => last,
            Err(error) if error == TOO_LONG => {
                let detail = "There was not enough time to read the record of connections.";
                return Check::new(id, title, Outcome::NotChecked, detail).fix(fix);
            }
            Err(error) => return unread(id, title, "record of connections", error),
        };
        if let Some(at) = last.at {
            let ago = ago(local.now, at);
            return if local.now.saturating_sub(at) <= self.days * DAY {
                Check::new(
                    id,
                    title,
                    Outcome::Ok,
                    format!("A {} {ago}.", self.happened),
                )
            } else {
                let detail = format!("The last {} {ago}, as far as is known.", self.happened);
                Check::new(id, title, Outcome::NotChecked, detail)
                    .what(EARLIER)
                    .fix(fix)
            };
        }
        let (not, normal) = (self.not, self.normal);
        let length = |from: i64| between(from, local.now);
        // Not having looked far enough is not the same as there being none.
        let detail = match (last.from, last.begins) {
            (Some(from), _) if local.now - from < 60 => {
                "There was only enough time to read the end of the record of connections.".into()
            }
            (Some(from), _) => format!(
                "{not} in the last {}. There was not enough time to look further back.",
                length(from)
            ),
            (None, Some(begins)) if local.now - begins < 60 => {
                "The record of connections has only just begun.".into()
            }
            (None, Some(begins)) => format!(
                "{not} in the last {}, and the record of connections does not go back further. {normal}",
                length(begins)
            ),
            (None, None) => format!("{not} in the last {} days. {normal}", self.days),
        };
        Check::new(id, title, Outcome::NotChecked, detail).fix(fix)
    }
}

fn submission(local: &Local, probes: Option<&Probes>) -> Check {
    let port = Port {
        id: "listener_submission",
        title: "Sending from mail apps (ports 465 and 587)",
        ok: "Mail apps can hand in mail over an encrypted connection.",
        kinds: &["submission", "smtps"],
    };
    if from_outside(&configured(local, port.kinds)) {
        let answers = answering(local, probes, &port);
        if answers.result == Outcome::Problem {
            return answers;
        }
        return one_family_only(local, probes, &port, &["smtps", "submission"]).unwrap_or(answers);
    }
    Check::new(
        port.id,
        port.title,
        Outcome::Advice,
        "Mail apps on phones and computers cannot send through this server, only webmail can.",
    )
    .fix(listen(
        local,
        "smtps",
        "smtpd",
        465,
        &[],
        format!(
            "Listen on port 465, which is encrypted from the start, then restart smtpd.{}",
            once_there_is_a_certificate(local)
        ),
    ))
}

fn reading(local: &Local, probes: Option<&Probes>) -> Check {
    let port = Port {
        id: "listener_imap",
        title: "Reading mail in apps (port 993)",
        ok: "Mail apps can read mail over an encrypted connection.",
        kinds: &["imap", "imaps"],
    };
    let answers = answering(local, probes, &port);
    if answers.result == Outcome::Problem {
        return answers;
    }
    if from_outside(&configured(local, &["imaps"])) {
        return one_family_only(local, probes, &port, &["imaps"]).unwrap_or(answers);
    }
    let (what, detail) = if from_outside(&configured(local, &["imap"])) {
        (
            "starttls",
            "Mail apps can only use port 143, where encryption starts after connecting. Port 993 is encrypted from the start, and is what most apps try first.",
        )
    } else {
        (
            "none",
            "Mail apps on phones and computers cannot read mail here, only webmail can.",
        )
    };
    Check::new(port.id, port.title, Outcome::Advice, detail)
        .what(what)
        .fix(listen(
            local,
            "imaps",
            "imapd",
            993,
            &[],
            format!(
                "Listen on port 993, then restart imapd.{}",
                once_there_is_a_certificate(local)
            ),
        ))
}

fn other_listeners(local: &Local, probes: Option<&Probes>) -> Vec<Check> {
    [
        Port {
            id: "listener_web",
            title: "Webmail and the admin console",
            ok: "Both answer on the addresses they are set to.",
            kinds: &["webmail", "admin", "http"],
        },
        Port {
            id: "listener_other",
            title: "The other mail services",
            ok: "Every other address the server is set to listen on answers.",
            kinds: &["pop3", "pop3s", "managesieve", "lmtp"],
        },
    ]
    .iter()
    .filter(|port| !configured(local, port.kinds).is_empty())
    .map(|port| {
        let answers = answering(local, probes, port);
        if port.id == "listener_web" && answers.result != Outcome::Problem {
            // The console is for whom the administrator chose.
            one_family_only(local, probes, port, &["webmail", "http"]).unwrap_or(answers)
        } else {
            answers
        }
    })
    .collect()
}

fn service_write_access(local: &Local) -> Check {
    let (id, title) = (
        "service_write_access",
        "The services' access to the data folders",
    );
    let services = match or_unread(&local.services, id, title, "list of services") {
        Ok(services) => services,
        Err(check) => return *check,
    };
    let known = services
        .iter()
        .filter_map(|service| Some((service.name, service.read_only.as_ref()?)))
        .collect::<Vec<_>>();
    if known.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::NotChecked,
            "No service is running on this machine whose view of the folders could be looked at, or there was not enough time to follow every link in the mail folder.",
        );
    }
    let blocked = known
        .iter()
        .filter(|(_, folders)| !folders.is_empty())
        .collect::<Vec<_>>();
    if blocked.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "The mail folders and the database are writable for every running service.",
        );
    }
    let folders = blocked
        .iter()
        .flat_map(|(_, folders)| folders.iter())
        .collect::<BTreeSet<_>>();
    let shown = folders
        .iter()
        .map(|folder| folder.display().to_string())
        .collect::<Vec<_>>();
    let names = blocked.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    let allow = shown
        .iter()
        .map(|folder| shell::command(" --allow {}", &[folder]))
        .collect::<Option<String>>();
    Check::new(
        id,
        title,
        Outcome::Problem,
        format!(
            "{} may not write to {}, so mail cannot be stored there. Services are only allowed to write to the folders they were given, which matters after moving data to another disk.",
            listed(&names),
            listed(&shown)
        ),
    )
    .fix(
        Fix::new("Give the services access to the folders, then restart them.")
            .command_if(allow.map(|allow| format!("sudo rmail_ctl service paths{allow}")))
            .command(restart(&names)),
    )
}

fn restart_pending(local: &Local) -> Option<Check> {
    let services = local.services.as_ref().ok()?;
    let waiting = services
        .iter()
        .filter(|service| service.state == State::Running && !service.pending.is_empty())
        .collect::<Vec<_>>();
    if waiting.is_empty() {
        return None;
    }
    let names = waiting
        .iter()
        .map(|service| service.name)
        .collect::<Vec<_>>();
    let settings = waiting
        .iter()
        .flat_map(|service| service.pending.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    Some(
        Check::new(
            "restart_pending",
            "Changed settings waiting for a restart",
            Outcome::Warning,
            format!(
                "{} still {} with earlier values of {}.",
                listed(&names),
                if names.len() == 1 { "works" } else { "work" },
                listed(&settings)
            ),
        )
        .fix(
            Fix::new("Restart them. Open connections are dropped; mail apps connect again by themselves.")
                .page("settings")
                .command(restart(&names)),
        ),
    )
}

fn version(local: &Local) -> Check {
    let (id, title) = ("version", "Version in use");
    let outdated = local
        .services
        .iter()
        .flatten()
        .filter(|service| service.outdated)
        .map(|service| service.name)
        .collect::<Vec<_>>();
    if !outdated.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "rMail was updated, but {} still {} the version from before, without its fixes.",
                listed(&outdated),
                if outdated.len() == 1 { "runs" } else { "run" }
            ),
        )
        .fix(
            Fix::new("Restart them.")
                .page("system")
                .command(restart(&outdated)),
        );
    }
    Check::new(
        id,
        title,
        Outcome::Ok,
        format!(
            "This is rMail {}. Whether there is a newer one is not looked up.",
            env!("CARGO_PKG_VERSION")
        ),
    )
}

// ---------------------------------------------------------------------------
// Certificate and encryption

fn date(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).map_or_else(
        || "an unknown day".to_string(),
        |at| at.format("%Y-%m-%d").to_string(),
    )
}

/// The names that `file` is for besides `host`, which one that replaces it
/// has to be for as well, or what uses them stops working.
fn other_names(file: &CertificateFile, host: &str) -> Vec<String> {
    let CertificateFile::Installed(info) = file else {
        return Vec::new();
    };
    if info.self_signed {
        return Vec::new();
    }
    let mut names = info
        .names
        .iter()
        .filter_map(|name| match name.strip_prefix("*.") {
            Some(base) => Some(format!(
                "*.{}",
                crate::domain::canonicalize_domain(base).ok()?
            )),
            None => crate::domain::canonicalize_domain(name).ok(),
        })
        .filter(|name| name.contains('.') && name != host)
        // The most that Let's Encrypt puts on one.
        .take(99)
        .collect::<Vec<_>>();
    names.dedup();
    names
}

/// Before a certificate is requested, have it include the names of the present
/// one, unless the administrator has said which ones it is for.
fn keep_names(local: &Local, mut fix: Fix) -> Fix {
    let acme = &local.config.acme;
    let host = local.config.global.server_hostname();
    let checked_over_http = acme.challenge == AcmeChallenge::Http01;
    if acme.domains.is_empty() {
        let others = other_names(&local.certificate.file, &host);
        let (wild, others): (Vec<_>, Vec<_>) = others
            .into_iter()
            .partition(|name| name.starts_with("*.") && checked_over_http);
        if !wild.is_empty() {
            fix = fix.also(&format!(
                " The present one is also for {}, which takes the check over DNS; without it, add the names you use one by one.",
                listed(&wild)
            ));
        }
        if !others.is_empty() {
            let mut names = vec![host];
            names.extend(others);
            fix = fix
                .also(" The names are those of the present one; leave out any that no longer lead to this server.")
                .command_if(set("acme.domains", &serde_json::json!(names).to_string()));
        }
    }
    fix
}

/// How to get a certificate from Let's Encrypt. The one that is there stays
/// in use until the new one has arrived.
fn new_certificate(local: &Local) -> Fix {
    let acme = &local.config.acme;
    let host = local.config.global.server_hostname();
    let text = "Let's Encrypt issues certificates free of charge, and rMail renews them by itself.";
    if !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return Fix::new(format!(
            "{text} First give the server its full name; see \"The server's name\"."
        ))
        .page("certificates");
    }
    let mut fix = Fix::new(format!(
        "{text} If another program, such as certbot, looks after the certificate, see there first why it did not. Otherwise turn on automatic certificates; the request marked as a test installs nothing."
    ))
    .page("certificates");
    let checked_over_http = acme.challenge == AcmeChallenge::Http01;
    let on_80 = configured(local, &["http"])
        .iter()
        .any(|listener| listener.address.port() == 80 && !is_local_only(listener.address));
    if checked_over_http && !on_80 {
        // The authority connects to port 80 to see whose name it is.
        let open = listen(local, "http", "web", 80, &[], String::new());
        if local.others_listening.iter().any(|it| it.port() == 80) {
            return Fix::new(format!(
                "{text} It connects to port 80 to see that the name is yours, and there another program, probably a web server, answers. Have that pass on /.well-known/acme-challenge/ to the console, or choose the check over DNS on the certificates page. Then request one there."
            ))
            .page("certificates")
            .command(open.commands[0].clone());
        }
        fix.commands.extend(open.commands);
    }
    fix = keep_names(local, fix);
    if !acme.enabled {
        fix = fix.command_if(set("acme.enabled", "true"));
    }
    let fix = fix
        .command("sudo rmail_ctl acme issue --test")
        .command("sudo rmail_ctl acme issue");
    if local.config.global.tls_cert.is_none() {
        // Later ones are picked up by themselves. The first is in a new
        // place, and ports that need one are not open yet.
        fix.command(restart(WITH_TLS))
    } else {
        fix
    }
}

pub(super) fn certificate(local: &Local) -> Check {
    let (id, title) = ("certificate", "Certificate");
    let check = |outcome, detail: String| Check::new(id, title, outcome, detail);
    let info = match &local.certificate.file {
        CertificateFile::Installed(info) => info,
        CertificateFile::Unreadable(error) => {
            return check(
                Outcome::Problem,
                format!("The certificate cannot be read ({error}). {UNUSABLE}"),
            )
            .fix(
                Fix::new(format!("Check the path, and that the user of the services can read the file. {NO_RESTART}"))
                    .setting("global.tls_cert"),
            );
        }
        CertificateFile::None => {
            return check(
                Outcome::Problem,
                "There is no certificate, which proves to mail apps that they talk to your server and makes encryption possible. Mail apps cannot sign in without one.".to_string(),
            )
            .fix(new_certificate(local));
        }
    };
    let now = local.now;
    let host = local.config.global.server_hostname();
    if info.not_after <= now {
        return check(
            Outcome::Problem,
            format!(
                "The certificate expired on {}. Mail apps refuse to connect or show a warning.",
                date(info.not_after)
            ),
        )
        .fix(new_certificate(local));
    }
    if info.not_before > now + 3600 {
        return check(
            Outcome::Problem,
            format!(
                "The certificate is only valid from {}. Either it was installed too early or this server's clock is wrong.",
                date(info.not_before)
            ),
        )
        .fix(Fix::new("Compare the time of the server with a clock.").command("timedatectl"));
    }
    if info.self_signed {
        return check(
            Outcome::Warning,
            "The certificate was made by this server itself, so nobody can tell it from a forged one. Mail apps show a warning, and some refuse to connect.".to_string(),
        )
        .fix(new_certificate(local));
    }
    let incomplete = |detail: String| {
        check(Outcome::Problem, detail).fix(if local.config.acme.enabled {
            keep_names(
                local,
                Fix::new("Request it again; what is installed then has everything in it.")
                    .page("certificates"),
            )
            .command("sudo rmail_ctl acme issue")
        } else {
            Fix::new("Install the file that has the certificates of the authority in it as well. Certbot calls it fullchain.pem, and cert.pem the one without; others offer it as \"full chain\" or \"bundle\".")
                .setting("global.tls_cert")
        })
    };
    match &local.certificate.chain {
        Chain::Complete => {}
        Chain::Expired { name, not_after } => {
            return incomplete(format!(
                "The certificate itself is valid, but the one between it and the authority that comes with it ({name}) expired on {}. Mail apps and other servers refuse to connect or show a warning.",
                date(*not_after)
            ));
        }
        Chain::Missing { issuer } => {
            return incomplete(format!(
                "The file only has the server's own certificate and not the one that signed it ({issuer}). Some browsers make up for that; most mail apps and other servers refuse to connect or show a warning."
            ));
        }
    }
    if !info.names.iter().any(|name| covers(name, &host)) {
        return check(
            Outcome::Warning,
            format!(
                "The certificate is for {}, but the server is called {host}. Mail apps warn about that or refuse to connect.",
                if info.names.is_empty() { "no name at all".to_string() } else { listed(&info.names) }
            ),
        )
        .fix(
            Fix::new(format!("Get a certificate that includes {host}, or correct the server's name in the settings."))
                .page("certificates"),
        );
    }
    // Certificates last from days to a year, and are normally replaced when a
    // third of that is left.
    let left = info.not_after.saturating_sub(now);
    if left < (14 * DAY).min(info.lifetime_secs() / 6) {
        return check(
            Outcome::Warning,
            format!(
                "The certificate expires on {}, in {}, and has not been replaced yet.",
                date(info.not_after),
                plural(days(left).max(0) as u64, "day")
            ),
        )
        .fix(if local.config.acme.enabled {
            keep_names(
                local,
                Fix::new("See why the renewal does not work, and start it by hand.")
                    .page("certificates"),
            )
            .command("sudo rmail_ctl acme issue")
        } else {
            new_certificate(local)
        });
    }
    check(
        Outcome::Ok,
        format!(
            "Issued by {} for {}, valid until {}.",
            info.issuer,
            listed(&info.names),
            date(info.not_after)
        ),
    )
}

/// What a certificate and key that cannot be used mean.
const UNUSABLE: &str = "Services that run keep the pair they have, but at their next start they come up without: mail still arrives on port 25, unencrypted, mail apps cannot connect, and webmail and the console show a certificate that browsers warn about.";
/// The services look at the files themselves.
const NO_RESTART: &str = "Once the files are in order they are taken into use within a minute, without a restart; only a changed setting needs one.";

pub(super) fn certificate_key(local: &Local) -> Vec<Check> {
    let (id, title) = ("certificate_key", "The certificate's private key");
    if !matches!(local.certificate.file, CertificateFile::Installed(_)) {
        return Vec::new();
    }
    let path = local.certificate.key_path.display().to_string();
    vec![if let Some(defect) = &local.certificate.key_defect {
        let check = Check::new(
            id,
            title,
            Outcome::Problem,
            format!("The certificate cannot be used with its key {path}: {defect}. {UNUSABLE}"),
        );
        check.fix(if local.config.acme.enabled {
            keep_names(
                local,
                Fix::new("The console requests a new pair by itself within the hour. To do it now:")
                    .page("certificates"),
            )
            .command("sudo rmail_ctl acme issue")
        } else {
            Fix::new(format!(
                "Put the key there that was made together with the certificate, or the certificate that goes with this key; certbot keeps the two as privkey.pem and fullchain.pem in one folder. Where one file is both, it has to hold both. {NO_RESTART}"
            ))
            .setting("global.tls_key")
        })
    } else if let Some(error) = &local.certificate.key_error {
        Check::new(
            id,
            title,
            Outcome::Problem,
            format!("The certificate cannot be used with its key {path}: {error}. {UNUSABLE}"),
        )
        .fix(
            Fix::new(format!("Check that the key is there, has no passphrase and can be read by the user of the services. {NO_RESTART}"))
                .setting("global.tls_key")
                .command_with("sudo ls -l -- {}", &[&path]),
        )
    } else if local.certificate.key_exposed {
        Check::new(
            id,
            title,
            Outcome::Problem,
            format!("Every user and program on this machine can read {path}. Whoever has the key can pretend to be this server."),
        )
        .fix(close_key(local))
    } else {
        Check::new(
            id,
            title,
            Outcome::Ok,
            "The key belongs to the certificate, and other users of the machine cannot read it.",
        )
    }]
}

/// Take the key away from everybody but the services. They may be reading it
/// as "everybody" themselves, so they are given access of their own first.
fn close_key(local: &Local) -> Fix {
    const ALSO: &str = "Another program that uses the key, or a certificate that is in the same file, such as a web server, may also be reading it as \"everybody\"; it loses access as well, so give it a copy of its own first. If others use this machine, get a new certificate with a new key.";
    let certificate = &local.certificate;
    let path = certificate.key_path.as_path();
    let needs = [Need { path, write: false }];
    let mode = |change| Step::Mode(change, Reach::Itself, vec![path]);
    let settled = certificate.key_files.settled(path).is_ok();
    let entry = certificate.key_files.entry(path);
    let user = local.user.as_ref().ok();
    let (text, steps) = match (entry, user) {
        (Some(entry), Some(user)) if entry.uid == user.uid && settled => {
            ("Take the access away.".to_string(), vec![mode("u+r,o-rwx")])
        }
        (Some(entry), Some(user)) if entry.uid == user.uid => {
            (as_themselves(user), vec![Step::Own("u+r,o-rwx", path)])
        }
        (Some(entry), Some(user)) if user.groups.contains(&entry.gid) => {
            ("Take the access away.".to_string(), vec![mode("g+r,o-rwx")])
        }
        (Some(entry), _) => {
            let group = certificate.key_files.group(entry.gid);
            if group.contains("ssl") || group.contains("cert") {
                // A group made for sharing keys. Others read it that way, and
                // so can the services. No other group is safe to put them in.
                (
                    format!(
                        "This puts the user of the services in the group {group}, which the file belongs to, and restarts them. Only then does it take the access of everybody else away."
                    ),
                    vec![
                        // A member of a group that cannot read it is refused,
                        // whatever everybody else may do.
                        mode("g+r"),
                        Step::Join(entry.gid),
                        Step::Restart(WITH_TLS),
                        mode("o-rwx"),
                    ],
                )
            } else {
                let members = if entry.gid == 0 {
                    String::new()
                } else {
                    format!(
                        " If other programs read it as members of the group {group}, give them a copy of their own."
                    )
                };
                (
                    format!(
                        "This gives the file to the group of the services first, and only then takes the access of everybody else away.{members}"
                    ),
                    vec![mode("g+r"), Step::Group(path), mode("o-rwx")],
                )
            }
        }
        (None, _) => (String::new(), vec![mode("o-rwx")]),
    };
    match access::command(&certificate.key_files, &local.user, &needs, &steps) {
        Ok(command) => Fix::new(format!("{text} {ALSO}")).command(command),
        Err(why) => Fix::new(format!(
            "Take the access away from everybody but the user of the services. {why} So no command is given here: the services may be reading the key as \"everybody\" themselves, and without it they have no encryption after their next start. {ALSO}"
        )),
    }
}

/// Whether the services show the certificate that is installed.
fn certificate_in_use(local: &Local, probes: Option<&Probes>) -> Option<Check> {
    let (id, title) = ("certificate_in_use", "The certificate the services show");
    if !matches!(local.certificate.file, CertificateFile::Installed(_))
        || local.certificate.key_error.is_some()
    {
        return None;
    }
    let Some(probes) = probes else {
        return Some(Check::new(id, title, Outcome::NotChecked, SKIPPED));
    };
    let mut old = BTreeSet::new();
    let mut plain = BTreeSet::new();
    let mut seen = false;
    for (listener, answer) in &probes.ports.listeners {
        match answer {
            Answer::Fine(Some(shown)) => {
                seen = true;
                if shown.certificate != local.certificate.der {
                    old.insert(listener.service);
                }
            }
            Answer::Unencrypted => {
                plain.insert(listener.service);
            }
            _ => {}
        }
    }
    const LATE: &str = "New files are taken into use within a minute; check again then. If this stays, restart them; their log says what was wrong with the files (tls_unavailable or tls_reload_failed).";
    let stale = old.union(&plain).copied().collect::<Vec<_>>();
    Some(if !old.is_empty() {
        Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "{} still shows another certificate than the one installed.",
                listed(&stale)
            ),
        )
        .fix(Fix::new(LATE).page("system").command(restart(&stale)))
    } else if !plain.is_empty() {
        Check::new(
            id,
            title,
            Outcome::Warning,
            format!("{} does not offer encryption although there is a certificate, so mail travels in the open.", listed(&stale)),
        )
        .fix(Fix::new(LATE).page("system").command(restart(&stale)))
    } else if seen {
        Check::new(
            id,
            title,
            Outcome::Ok,
            "Every encrypted port that answers shows the installed certificate.",
        )
    } else {
        Check::new(
            id,
            title,
            Outcome::NotChecked,
            "No encrypted port answered.",
        )
    })
}

fn certificate_renewal(local: &Local) -> Option<Check> {
    let (id, title) = ("certificate_renewal", "Certificate renewal");
    if !local.config.acme.enabled {
        // Without one from an authority, that is the first thing to get.
        let CertificateFile::Installed(info) = &local.certificate.file else {
            return None;
        };
        return (!info.self_signed).then(|| {
            Check::new(
                id,
                title,
                Outcome::NotChecked,
                format!(
                    "rMail does not renew this certificate; it expires on {}. If another program such as certbot does, rMail picks up the new file by itself.",
                    date(info.not_after)
                ),
            )
            .fix(
                Fix::new("If nothing renews it, turn on automatic certificates.")
                    .page("certificates"),
            )
        });
    }
    let renewal = match or_unread(&local.renewal, id, title, "last renewal") {
        Ok(renewal) => renewal,
        Err(check) => return Some(*check),
    };
    if renewal.failures > 0 {
        return Some(Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "The last {} to get a certificate failed{}. It is tried again by itself, but usually something has to be corrected first.",
                match renewal.failures {
                    1 => "attempt".to_string(),
                    more => plural(u64::from(more), "attempt"),
                },
                renewal
                    .error
                    .as_ref()
                    .map(|error| format!(": {error}"))
                    .unwrap_or_default()
            ),
        )
        .fix(
            Fix::new("The certificates page shows each step of the last attempt. A test run changes nothing.")
                .page("certificates")
                .command("sudo rmail_ctl acme issue --test"),
        ));
    }
    Some(match renewal.last_success {
        Some(at) => Check::new(
            id,
            title,
            Outcome::Ok,
            format!(
                "Automatic certificates are on, and it last worked {}.",
                ago(local.now, at)
            ),
        ),
        None => Check::new(
            id,
            title,
            Outcome::NotChecked,
            "Automatic certificates are on, but none has been requested yet.",
        )
        .fix(
            keep_names(
                local,
                Fix::new("The console requests it within the hour. To do it now:")
                    .page("certificates"),
            )
            .command("sudo rmail_ctl acme issue"),
        ),
    })
}

/// The mail protocols refuse passwords without encryption by themselves; the
/// web services can be told not to encrypt.
fn plaintext_web(local: &Local) -> Check {
    let (id, title) = ("plaintext_sign_in", "Encryption of passwords on the way");
    let open = configured(local, &["webmail", "admin"])
        .into_iter()
        .filter(|listener| !is_local_only(listener.address))
        .map(|listener| format!("{} on {}", listener.kind, listener.address))
        .collect::<Vec<_>>();
    let open_webmail = from_outside(&configured(local, &["webmail"]));
    if local.config.global.tls.web_http_only && !open.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "{} can be reached from other machines without encryption. Anyone on the way can read the passwords that are typed in.",
                listed(&open)
            ),
        )
        .fix(if local.config.security.http_trusted_proxies.is_empty() {
            Fix::new("Turn encryption on for the web services; they are then only reached with https:// in the address. If a reverse proxy does the encryption, leave this and let them listen where only the proxy gets to: on 127.0.0.1 if it is on this machine.")
                .setting("global.tls.web_http_only")
                .command("sudo rmail_ctl settings set global.tls.web_http_only false")
                .command(restart(&["web", "webmail"]))
        } else {
            // Turning it on would cut the proxy off.
            Fix::new("Let them listen where only your reverse proxy gets to: on 127.0.0.1 if it is on this machine, otherwise on an address in the network you share with it, with a firewall that lets nobody else through.")
                .setting(if open_webmail { "global.listeners.webmail" } else { "global.listeners.admin" })
        });
    }
    Check::new(
        id,
        title,
        Outcome::Ok,
        "No service takes a password from another machine over an unencrypted connection.",
    )
}

fn plaintext_oauth(local: &Local) -> Option<Check> {
    let oauth = local.config.security.oauth.as_ref()?;
    let url = reqwest::Url::parse(&oauth.introspection_url).ok()?;
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    let here = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    (url.scheme() == "http" && !here).then(|| {
        Check::new(
            "plaintext_oauth",
            "Encryption of sign-in tokens",
            Outcome::Warning,
            format!(
                "Sign-in tokens are sent to {host} without encryption. Anyone on the way can read them and sign in as that person."
            ),
        )
        .fix(
            Fix::new("Use the https address of the identity provider.")
                .setting("security.oauth.introspection_url"),
        )
    })
}

/// Whether recorded connections stay closed to a future quantum computer.
/// For information only: nothing is unsafe today without it, and for outgoing
/// mail it depends on the system rMail runs on.
fn later_decryption(local: &Local, probes: Option<&Probes>) -> Check {
    let (id, title) = ("later_decryption", "Protection against quantum computers");
    let sending = match &local.sending {
        Some(library) if library.offers_hybrid => format!(
            "Outgoing mail has the same protection where the receiving server supports it ({}).",
            library.name
        ),
        Some(library) if library.knows_hybrid => format!(
            "Outgoing mail is encrypted as usual, but without this: the settings of {} on this system leave it out.",
            library.name
        ),
        Some(library) => format!(
            "Outgoing mail is encrypted as usual, but without this: it takes OpenSSL 3.5, and this system comes with {}. A newer release of the system brings it, such as Debian 13 or Ubuntu 26.04. There is nothing you need to do.",
            library.name
        ),
        None => "Whether outgoing mail has it too is known once the outbound service has started."
            .to_string(),
    };
    let Some(probes) = probes else {
        return Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!("{SKIPPED} {sending}"),
        );
    };
    let mut encrypted = false;
    let mut without = BTreeSet::new();
    for (listener, answer) in &probes.ports.listeners {
        if let Answer::Fine(Some(encryption)) = answer {
            encrypted = true;
            if !encryption.hybrid {
                without.insert(listener.service);
            }
        }
    }
    if !encrypted {
        return Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!("No encrypted port answered. {sending}"),
        );
    }
    let without = without.into_iter().collect::<Vec<_>>();
    let but = match without.len() {
        0 => String::new(),
        1 => format!(" So far {} does not do this.", listed(&without)),
        _ => format!(" So far {} do not do this.", listed(&without)),
    };
    Check::new(
        id,
        title,
        Outcome::Ok,
        format!(
            "Connections to this server are protected against being recorded now and decrypted later with a quantum computer, where the mail app or browser supports that too.{but} {sending}"
        ),
    )
}

// ---------------------------------------------------------------------------
// DNS and reputation

fn resolver(probes: Option<&Probes>) -> Check {
    let (id, title) = ("dns_resolver", "DNS lookups");
    let Some(probes) = probes else {
        return Check::new(id, title, Outcome::NotChecked, SKIPPED);
    };
    if !probes.asked {
        return Check::new(id, title, Outcome::NotChecked, NOT_ASKED);
    }
    let records = || probes.domains.values().flat_map(|domain| &domain.records);
    let answered = !matches!(probes.host.addresses, Lookup::Failed(_))
        || records().any(|record| record.status != Status::Unknown);
    if answered {
        return Check::new(id, title, Outcome::Ok, "DNS answers.");
    }
    let error = match &probes.host.addresses {
        Lookup::Failed(error) => error.as_str(),
        _ => "no answer",
    };
    Check::new(
        id,
        title,
        Outcome::Warning,
        format!("No lookup got an answer ({error}). Without DNS no mail can be sent, and the checks that need it say nothing."),
    )
    .fix(
        Fix::new("Check the name servers this machine is set to use, and its connection to the internet.")
            .command("resolvectl status"),
    )
}

fn host_name(local: &Local, probes: Option<&Probes>) -> Check {
    let (id, title) = ("host_name", "The server's name");
    let host = local.config.global.server_hostname();
    let rename = || {
        let fix = Fix::new("Choose a full name such as mail.example.com, add an address record (A, and AAAA for IPv6) for it at your DNS provider, then tell the server.")
            .setting("global.hostname");
        // Under a domain that is really theirs, so that the command can be
        // used as it is.
        let domain = local
            .domains
            .iter()
            .flatten()
            .map(|domain| &domain.name)
            .find(|name| name.contains('.'));
        match domain {
            Some(domain) => fix
                .command_if(set("global.hostname", &format!("mail.{domain}")))
                .command(restart(&["smtpd", "outbound"])),
            None => fix,
        }
    };
    if !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return Check::new(
            id,
            title,
            Outcome::Problem,
            format!("The server introduces itself as \"{host}\", which means nothing to others. Many refuse mail from a server without a proper name."),
        )
        .fix(rename());
    }
    let Some(probes) = probes else {
        return Check::new(id, title, Outcome::NotChecked, SKIPPED);
    };
    if !probes.asked {
        return Check::new(id, title, Outcome::NotChecked, NOT_ASKED);
    }
    match &probes.host.addresses {
        Lookup::Found(addresses)
            if addresses
                .iter()
                .any(|ip| crate::deliverability::is_public(*ip)) =>
        {
            Check::new(
                id,
                title,
                Outcome::Ok,
                format!(
                    "{host} has the address {}.",
                    listed(&addresses.iter().map(ToString::to_string).collect::<Vec<_>>())
                ),
            )
        }
        Lookup::Found(addresses) => Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!(
                "Seen from this machine, {host} has the address {}, which is only valid inside your own network. What the rest of the world sees cannot be told from here.",
                listed(&addresses.iter().map(ToString::to_string).collect::<Vec<_>>())
            ),
        ),
        Lookup::Missing => Check::new(
            id,
            title,
            Outcome::Problem,
            format!("{host} has no address in DNS, so neither mail apps nor other servers find this one."),
        )
        .fix(
            Fix::new(format!(
                "At your DNS provider, add an A record for {host} with this server's IPv4 address, and an AAAA record if it has an IPv6 address. If the name is wrong, correct it in the settings."
            ))
            .setting("global.hostname"),
        ),
        Lookup::Failed(error) => Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!("The address of {host} could not be looked up: {error}"),
        ),
    }
}

const RELAYED: &str = "Your mail leaves through a relay, so what others think of this server's own address does not matter.";

fn reverse_dns(local: &Local, probes: Option<&Probes>) -> Check {
    let (id, title) = ("reverse_dns", "Name of the sending address (reverse DNS)");
    let relay = match or_unread(&local.smarthost, id, title, "routes") {
        Ok(relay) => relay,
        Err(check) => return *check,
    };
    if relay.is_some() {
        return Check::new(id, title, Outcome::Ok, RELAYED);
    }
    let Some(probes) = probes else {
        return Check::new(id, title, Outcome::NotChecked, SKIPPED);
    };
    if !probes.asked {
        return Check::new(id, title, Outcome::NotChecked, NOT_ASKED);
    }
    let of = |wanted: &[Status]| {
        probes
            .reverse
            .iter()
            .find(|(_, reverse)| wanted.contains(&reverse.status))
            .map(|(ip, reverse)| {
                reverse
                    .detail
                    .clone()
                    .unwrap_or_else(|| format!("{ip} could not be looked up."))
            })
    };
    let host = local.config.global.server_hostname();
    let fix = || {
        Fix::new(format!(
            "Only whoever provides the address can set this, usually your hosting provider: look for \"reverse DNS\" or \"PTR\" in their panel and enter {host}."
        ))
        .page("delivery")
    };
    if let Some(detail) = of(&[Status::Missing, Status::Different, Status::Problem]) {
        Check::new(
            id,
            title,
            Outcome::Warning,
            format!("{detail} Many servers refuse mail from an address without a matching name, or treat it as spam."),
        )
        .fix(fix())
    } else if let Some(detail) = of(&[Status::Improve]) {
        Check::new(id, title, Outcome::Advice, detail.clone())
            .what(detail)
            .fix(fix())
    } else if let Some(detail) = of(&[Status::Unknown]) {
        Check::new(id, title, Outcome::NotChecked, detail)
    } else if probes.reverse.is_empty() {
        Check::new(
            id,
            title,
            Outcome::NotChecked,
            "The public address that mail leaves from is not known.",
        )
    } else {
        Check::new(
            id,
            title,
            Outcome::Ok,
            "The address mail is sent from leads back to this server's name.",
        )
    }
}

/// What the console's deliverability test found.
fn outbound(local: &Local) -> Vec<Check> {
    let checks = [
        (
            "outbound_port25",
            "Reaching other mail servers (port 25)",
            "Another mail server answered on port 25, so mail can be delivered.",
        ),
        (
            "blocklists",
            "Blocklists",
            "None of the large blocklists has this server's address.",
        ),
    ];
    let relayed = matches!(&local.smarthost, Ok(Some(_)));
    checks
        .into_iter()
        .map(|(id, title, good)| {
            if relayed {
                return Check::new(id, title, Outcome::Ok, RELAYED);
            }
            let again = |check: Check| {
                check.fix(
                    Fix::new("Open the Delivery page of the console and test again.")
                        .page("delivery"),
                )
            };
            // It leaves others alone until there is mail to deliver.
            let asked = if matches!(&local.domains, Ok(domains) if domains.is_empty()) {
                "The admin console does when it is told to, and every half hour once there is a domain"
            } else {
                "The admin console tests it every half hour while it runs"
            };
            let Some(seen) = &local.outbound else {
                return again(Check::new(
                    id,
                    title,
                    Outcome::NotChecked,
                    format!("This takes asking servers of others, which this check does not do. {asked}, and has no result yet."),
                ));
            };
            let finding = if id == "blocklists" {
                &seen.blocklists
            } else {
                &seen.port25
            };
            let when = ago(local.now, seen.at);
            if !is_recent(local.now, seen.at) {
                let (said, what) = match finding {
                    Finding::Good(detail) => (detail.as_deref().unwrap_or(good), EARLIER),
                    Finding::Bad(detail) | Finding::Unknown(detail) => (detail.as_str(), ""),
                };
                return again(
                    Check::new(
                        id,
                        title,
                        Outcome::NotChecked,
                        format!("This was last tested {when}, and may be different by now. The result was: {said} {asked}."),
                    )
                    .what(what),
                );
            }
            match finding {
                Finding::Good(detail) => Check::new(
                    id,
                    title,
                    Outcome::Ok,
                    format!("{} Tested {when}.", detail.as_deref().unwrap_or(good)),
                ),
                Finding::Bad(detail) => {
                    Check::new(id, title, Outcome::Problem, format!("{detail} Tested {when}."))
                        .fix(if id == "blocklists" {
                            Fix::new("Find out why first: look for an account that sends spam. Then ask the list to remove the address on its website.")
                                .page("delivery")
                        } else {
                            Fix::new("Ask your hosting provider to open outgoing port 25, or send through a relay (a route for *).")
                                .page("routing")
                        })
                }
                Finding::Unknown(detail) => {
                    Check::new(id, title, Outcome::NotChecked, format!("{detail} Tested {when}."))
                }
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Accounts

fn admin(local: &Local) -> Check {
    let (id, title) = ("admin_two_factor", "Admin account");
    let exposed = configured(local, &["admin"])
        .iter()
        .any(|listener| !is_local_only(listener.address));
    let global = &local.config.global;
    if global.web_admin_user.is_none() || global.web_admin_password_hash.is_none() {
        return Check::new(
            id,
            title,
            if exposed { Outcome::Warning } else { Outcome::Advice },
            "Nobody has created the admin account of the console yet. Doing so takes a code that only this server shows.",
        )
        .what("no_account")
        .fix(
            Fix::new("Open the console and enter the code this prints.")
                .command("sudo rmail_ctl setup-code"),
        );
    }
    match or_unread(&local.admin_two_factor, id, title, "admin account") {
        Err(check) => *check,
        Ok(true) => Check::new(
            id,
            title,
            Outcome::Ok,
            "Signing in to the console takes a code from your phone as well as the password.",
        ),
        Ok(false) => Check::new(
            id,
            title,
            if exposed { Outcome::Warning } else { Outcome::Advice },
            format!(
                "The admin password alone opens the console, and with it everybody's mail.{}",
                if exposed {
                    " The console can be reached from other machines, so anyone can try passwords."
                } else {
                    ""
                }
            ),
        )
        .fix(
            Fix::new("Turn on two-factor sign-in under \"Admin account\". You need an authenticator app on your phone.")
                .page("system"),
        ),
    }
}

fn passwords(local: &Local) -> Check {
    let (id, title) = ("password_storage", "Stored passwords");
    let accounts = match or_unread(&local.accounts, id, title, "accounts") {
        Ok(accounts) => accounts,
        Err(check) => return *check,
    };
    let command = |account: &str| shell::command("sudo rmail_ctl set-password -- {}", &[account]);
    if let Some(first) = accounts.unusable.first() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "The stored password of {} is in a form this server cannot check, so they cannot sign in.",
                listed(&accounts.unusable)
            ),
        )
        .fix(
            Fix::new("Set a new password for each of them.")
                .page("accounts")
                .command_if(command(first)),
        );
    }
    if let Some(first) = accounts.weak.first() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "The password of {} is stored with too little protection: whoever gets hold of the database or a backup could work it out.",
                listed(&accounts.weak)
            ),
        )
        .fix(
            Fix::new("Set the passwords again, which stores them the current way. Taking the same one is fine; with another, their mail apps need it too.")
                .page("accounts")
                .command_if(command(first)),
        );
    }
    Check::new(
        id,
        title,
        Outcome::Ok,
        "Passwords cannot be read from the database, and are slow to guess at (Argon2).",
    )
}

fn app_passwords(local: &Local) -> Check {
    let (id, title) = ("unused_app_passwords", "Forgotten app passwords");
    let accounts = match or_unread(&local.accounts, id, title, "accounts") {
        Ok(accounts) => accounts,
        Err(check) => return *check,
    };
    if accounts.unused_app_passwords.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            format!("Every app password was used in the last {UNUSED_DAYS} days."),
        );
    }
    let names = accounts
        .unused_app_passwords
        .iter()
        .map(|(account, name)| {
            if account == crate::two_factor::ADMIN_KEY {
                format!("\"{name}\" of the admin console")
            } else {
                format!("\"{name}\" of {account}")
            }
        })
        .collect::<Vec<_>>();
    Check::new(
        id,
        title,
        Outcome::Advice,
        format!(
            "Not used for over {UNUSED_DAYS} days: {}. A password on a phone that was sold or lost still works.",
            listed(&names)
        ),
    )
    .names(names)
    .fix(Fix::new(
        "Their owners can remove them in webmail under Settings, those of the console under System.",
    ))
}

fn catchalls(local: &Local) -> Check {
    let (id, title) = ("catchalls", "Catch-all addresses");
    let accounts = match or_unread(&local.accounts, id, title, "accounts") {
        Ok(accounts) => accounts,
        Err(check) => return *check,
    };
    if accounts.catchalls.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "Mail to an address that does not exist goes back to its sender.",
        );
    }
    let names = accounts
        .catchalls
        .iter()
        .map(|(domain, target)| format!("{domain} (to {target})"))
        .collect::<Vec<_>>();
    Check::new(
        id,
        title,
        Outcome::Advice,
        format!(
            "A catch-all takes mail to any address of {}. Spammers try many addresses, and somebody who mistypes one is never told.",
            listed(&names)
        ),
    )
    .names(names)
    .fix(Fix::new("Add aliases for the addresses that are used, then remove the catch-all.").page("routing"))
}

fn quotas(local: &Local) -> Option<Check> {
    let (id, title) = ("mailbox_quota", "Full mailboxes");
    let accounts = local.accounts.as_ref().ok()?;
    let full = &accounts.near_quota;
    let left = (accounts.not_measured > 0).then(|| {
        format!(
            "There was not enough time to find out how full {} of {} with a quota {}. Each check begins with other ones.",
            accounts.not_measured,
            plural(accounts.quotas.len() as u64, "mailbox"),
            if accounts.not_measured == 1 {
                "is"
            } else {
                "are"
            }
        )
    });
    if full.is_empty() {
        return left.map(|left| Check::new(id, title, Outcome::NotChecked, left));
    }
    let names = full
        .iter()
        .map(|(account, percent)| match seen_earlier(local, account) {
            None => format!("{account} ({percent}%)"),
            Some(ago) => format!("{account} ({percent}% {ago})"),
        })
        .collect::<Vec<_>>();
    Some(
        Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "Nearly full: {}. Mail to a full mailbox is refused.{}",
                listed(&names),
                left.map(|left| format!(" {left}")).unwrap_or_default()
            ),
        )
        .fix(Fix::new("Raise the quota, or have their owners delete mail.").page("accounts")),
    )
}

// ---------------------------------------------------------------------------
// Data

fn backup(local: &Local) -> Check {
    let (id, title) = ("backup", "Backup");
    let backups = match or_unread(&local.backups, id, title, "record of backups") {
        Ok(backups) => backups,
        Err(check) => return *check,
    };
    let fix = || {
        Fix::new(
            "Turn on the nightly backup and make the first one now. One of each of the last seven days is kept on this machine, so there has to be room for them. The log says why one failed.",
        )
        .command("sudo systemctl enable --now rmail_backup.timer")
        .command("sudo systemctl start rmail_backup.service")
        .command("sudo journalctl -u rmail_backup -n 50")
    };
    let Some(outcome) = &backups.local else {
        return Check::new(
            id,
            title,
            // One who backs up the whole machine in another way can say so.
            Outcome::Advice,
            "No backup by rMail is known. If the disk fails, all mail, accounts and settings are lost. If you back up this machine in another way, dismiss this.",
        )
        .fix(fix());
    };
    let reason = match judge_backup(local.now, outcome) {
        // One made by hand is no promise of more.
        Ok(at) if !backups.nightly => {
            return Check::new(
                id,
                title,
                Outcome::Advice,
                format!(
                    "The last one was made {}, in {}, but the nightly backup is not on. Mail that comes after it would be lost with the disk. If something else makes one regularly, dismiss this.",
                    ago(local.now, at),
                    outcome.place
                ),
            )
            .fix(
                Fix::new("Turn on the nightly backup. One of each of the last seven days is kept on this machine, so there has to be room for them.")
                    .page("backups")
                    .command("sudo systemctl enable --now rmail_backup.timer"),
            );
        }
        Ok(at) => {
            return Check::new(
                id,
                title,
                Outcome::Ok,
                format!(
                    "The last one was made {}, in {}.",
                    ago(local.now, at),
                    outcome.place
                ),
            );
        }
        Err(reason) => reason,
    };
    if backups.nightly {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!("{reason} Newer mail would be lost with the disk."),
        )
        .fix(
            Fix::new("Make one now. The log says why one failed.")
                .page("backups")
                .command("sudo systemctl start rmail_backup.service")
                .command("sudo journalctl -u rmail_backup -n 50"),
        );
    }
    // Whoever backs up in another way is told no more than without any, and has
    // dismissed the same.
    Check::new(
        id,
        title,
        Outcome::Advice,
        format!(
            "{reason} The nightly backup is not on, and newer mail would be lost with the disk. If you back up this machine in another way, dismiss this."
        ),
    )
    .fix(fix())
}

fn judge_backup(now: i64, outcome: &backup_state::Outcome) -> Result<i64, String> {
    let last = match outcome.last_success {
        Some(at) => format!("The last one that worked was {}.", ago(now, at)),
        None => "None has worked so far.".to_string(),
    };
    if let Some(at) = outcome.last_failure {
        let why = outcome.reason.map(|reason| format!(" {}", reason.text()));
        return Err(format!(
            "The backup failed {}.{} {last}",
            ago(now, at),
            why.unwrap_or_default()
        ));
    }
    match outcome.last_success {
        Some(at) if now - at <= BACKUP_DAYS * DAY => Ok(at),
        _ => Err(last),
    }
}

fn offsite(local: &Local) -> Check {
    let (id, title) = ("backup_offsite", "Copy of the backup elsewhere");
    let backups = match or_unread(&local.backups, id, title, "record of backups") {
        Ok(backups) => backups,
        Err(check) => return *check,
    };
    let mail_root = Path::new(&local.config.global.mail_root);
    let target = crate::offsite::target(&local.config.backup_upload, mail_root);
    if matches!(target, Ok(None)) {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            "Backups stay on this machine. Fire, theft or somebody who breaks in can take them along with the mail.",
        )
        .what("none")
        .fix(
            Fix::new("Have each backup uploaded to storage somewhere else (S3, Azure or a server with SFTP).")
                .setting("backup_upload.target"),
        );
    }
    let fix = || {
        Fix::new("Check the address and the credentials, then make a backup to try them.")
            .setting("backup_upload.target")
            .command("sudo rmail_ctl backup remote")
            .command("sudo systemctl start rmail_backup.service")
    };
    let failed = match (&target, &backups.offsite) {
        (Err(error), _) => format!("The storage for copies is not set up properly: {error:#}."),
        (_, None) => {
            return Check::new(
                id,
                title,
                Outcome::NotChecked,
                "Storage for copies is set up, but no backup has been uploaded since.",
            )
            .fix(fix());
        }
        (_, Some(outcome)) => match judge_backup(local.now, outcome) {
            Ok(at) => {
                return Check::new(
                    id,
                    title,
                    Outcome::Ok,
                    format!(
                        "The last copy was uploaded {}, to {}.",
                        ago(local.now, at),
                        outcome.place
                    ),
                );
            }
            Err(reason) => reason,
        },
    };
    Check::new(
        id,
        title,
        // Without the timer, copies are only made by hand; see `backup`.
        if backups.nightly || target.is_err() {
            Outcome::Warning
        } else {
            Outcome::Advice
        },
        format!("The copies elsewhere are not up to date. {failed}"),
    )
    .what("old")
    .fix(fix())
}

/// Whether somebody hears of it when one of the other checks fails.
fn alerts(local: &Local) -> Check {
    let (id, title) = ("alerts", "Telling you when something breaks");
    let recipients = crate::alerts::recipients(&local.config.alerts);
    let page = |text: &str| Fix::new(text).page("alerts");
    if recipients.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            "Nobody is told when a service stops, the disk fills up, a backup fails or the certificate is not renewed. You only see it here. If something else watches this server, dismiss this.",
        )
        .what("off")
        .fix(page(
            "Have a message sent to a mail address at another provider, to a webhook, or to both.",
        ));
    }
    let undelivered = match or_unread(&local.undelivered_alerts, id, title, "record of alerts") {
        Ok(undelivered) => undelivered,
        Err(check) => return *check,
    };
    let named = |recipient: &str| match recipient {
        crate::alerts::WEBHOOK => "the webhook".to_string(),
        address => address.to_string(),
    };
    let failed = undelivered
        .iter()
        .filter(|(recipient, _)| recipients.contains(recipient))
        .map(|(recipient, error)| format!("{} ({error})", named(recipient)))
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!("The last message did not get to {}.", listed(&failed)),
        )
        .fix(page("Put it right and send a test."));
    }
    let to = listed(&recipients.iter().map(|it| named(it)).collect::<Vec<_>>());
    let here = |address: &String| {
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        local
            .domains
            .iter()
            .flatten()
            .any(|hosted| hosted.name == domain)
    };
    if recipients.iter().all(here) {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            format!("Messages go to {to}, which is on this server. While it is down, nobody can read them there."),
        )
        .what("here")
        .fix(page("Add an address at another provider or a webhook."));
    }
    Check::new(id, title, Outcome::Ok, format!("Messages go to {to}."))
}

fn size(bytes: u64) -> String {
    match bytes {
        0..GIB => format!("{} MiB", bytes / MIB),
        GIB..1_099_511_627_776 => format!("{:.1} GiB", bytes as f64 / GIB as f64),
        _ => format!("{:.1} TiB", bytes as f64 / (1024 * GIB) as f64),
    }
}

fn disks(local: &Local) -> Vec<Check> {
    let title = "Disk space";
    let judge = |disk: &Disk| {
        let percent = disk.free.saturating_mul(100) / disk.total.max(1);
        let few_entries = disk.free_inodes.is_some_and(|percent| percent < 5);
        if disk.free < 200 * MIB || (percent < 1 && disk.free < 2 * GIB) {
            Outcome::Problem
        } else if disk.free < GIB || (percent < 10 && disk.free < 20 * GIB) || few_entries {
            Outcome::Warning
        } else {
            Outcome::Ok
        }
    };
    let described = |disk: &Disk| {
        format!(
            "{} of {} are free where {} {} kept ({})",
            size(disk.free),
            size(disk.total),
            disk.holds.join(" and "),
            if disk.holds == ["mail"] { "is" } else { "are" },
            disk.path.display()
        )
    };
    let mut checks = Vec::new();
    if let Some(error) = local.disks.iter().find_map(|disk| disk.as_ref().err()) {
        checks.push(super::domains::unread(
            "disk_space",
            title,
            "free space",
            error,
        ));
    } else {
        let disks = local.disks.iter().flatten().collect::<Vec<_>>();
        let worst = disks
            .iter()
            .map(|disk| judge(disk))
            .min()
            .unwrap_or(Outcome::NotChecked);
        let shown = disks
            .iter()
            .filter(|disk| judge(disk) == worst)
            .map(|disk| described(disk))
            .collect::<Vec<_>>();
        let entries = worst == Outcome::Warning
            && disks
                .iter()
                .any(|disk| disk.free_inodes.is_some_and(|percent| percent < 5));
        let detail = format!("{}.", listed(&shown));
        checks.push(if worst == Outcome::Ok {
            Check::new("disk_space", title, worst, detail)
        } else {
            Check::new(
                "disk_space",
                title,
                worst,
                format!(
                    "{detail} {}When it is full, no mail can be received.",
                    if entries {
                        "There is also little room for more files, however small. "
                    } else {
                        ""
                    }
                ),
            )
            .fix(
                Fix::new(
                    "Make room, or move the mail to a larger disk. This shows what takes the most.",
                )
                .command_with(
                    "sudo du -xh --max-depth=2 -- {} | sort -h | tail",
                    &[&local.config.global.mail_root],
                ),
            )
        });
    }
    checks
}

pub(super) fn files(local: &Local) -> Check {
    let (id, title) = ("data_permissions", "Access to the stored data");
    let files = match or_unread(&local.files, id, title, "permissions of the data") {
        Ok(files) => files,
        Err(check) => return *check,
    };
    let shown = |paths: &[std::path::PathBuf]| {
        listed(
            &paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>(),
        )
    };
    let mut result = Outcome::Ok;
    let mut detail = Vec::new();
    let user = local.user.as_ref().ok();
    if !files.exposed.is_empty() {
        result = Outcome::Problem;
        detail.push(format!(
            "Every user and program on this machine can read {}, which holds mail or passwords.",
            shown(&files.exposed)
        ));
    }
    if !files.closed.is_empty() {
        let name = user.map_or("another user", |user| user.name.as_str());
        let holds_db = Path::new(&local.config.global.db_path)
            .parent()
            .is_some_and(|folder| files.closed.iter().any(|path| path == folder));
        result = result.min(if holds_db {
            Outcome::Problem
        } else {
            Outcome::Warning
        });
        detail.push(format!(
            "The services run as {name}, who cannot make files in {}. {} That happens when files are copied as root, or a new disk is put in place.",
            shown(&files.closed),
            if holds_db {
                "They have to beside the database: those that run may go on for a while, but none can start again."
            } else {
                "They need to for every new domain."
            }
        ));
    }
    if !files.foreign.is_empty() {
        result = result.min(Outcome::Warning);
        let foreign = outermost(files.foreign.iter().map(PathBuf::as_path));
        let one = foreign.len() == 1;
        let belong = if one { "belongs" } else { "belong" };
        let than = user.map_or("the database".to_string(), |user| {
            format!("{}, whom the services run as", user.name)
        });
        detail.push(format!(
            "{} {belong} to another user than {than}, so the services may not be able to change {}. That happens when files are copied as root, or a new disk is put in place.",
            listed(&names(&foreign)),
            if one { "it" } else { "them" },
        ));
    }
    if let Some(cut) = files.partly {
        result = result.min(Outcome::NotChecked);
        let why = match cut {
            Cut::Time => {
                "There is too much in the mail folder to look at all of it in the time there is"
                    .to_string()
            }
            Cut::Many(most) => format!(
                "There is too much in the mail folder: this check looks at no more than {most} files and folders"
            ),
            Cut::Enough(most) => format!(
                "After the first {most} that belong to another user, this check looked for no more"
            ),
        };
        detail.push(format!("{why}, so some of it may belong to another user than the services run as, or be open to others, without being named here."));
    }
    if result == Outcome::NotChecked {
        detail.push("What was looked at is as it should be.".to_string());
        return Check::new(id, title, result, detail.join(" "));
    }
    if result == Outcome::Ok {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "The mail folders and the database belong to the server's user, and others cannot read them.",
        );
    }
    Check::new(id, title, result, detail.join(" ")).fix(hand_over(
        Path::new(&local.config.global.mail_root),
        Path::new(&local.config.global.db_path),
        &local.user,
        files,
    ))
}

fn as_themselves(user: &ServiceUser) -> String {
    format!(
        "The command is run as the account {}, which can change nothing but what belongs to it.",
        user.name
    )
}

/// Give what the services lack to them, and close to everyone else what they
/// can read. What somebody else than root could have put there, or still can,
/// is only spoken of: see [`access`].
fn hand_over(mail_root: &Path, db: &Path, user: &Fact<ServiceUser>, files: &Files) -> Fix {
    let folders = [Some(mail_root), db.parent()];
    let folders = folders.into_iter().flatten().collect::<BTreeSet<_>>();
    let found = &files.found;
    let real = |path: &Path| found.ways.get(path).map(|way| way.real.as_path());
    let mut give = BTreeSet::new();
    let mut whole = BTreeSet::new();
    let mut close = BTreeSet::new();
    let mut own = BTreeSet::new();
    // For which there is no command, and the first reason for that.
    let (mut left, mut open) = (Vec::new(), BTreeSet::new());
    let mut reason = None;

    // What is behind a link in the mail folder may be anything, even where the
    // link is root's: a copy made by root makes all links root's.
    let mut mounted = BTreeSet::new();
    let lacking = files.closed.iter().chain(&files.foreign);
    let lacking = lacking
        .filter(|path| !files.links.contains_key(*path))
        .filter(|path| match found.mounted(path) {
            Ok(Some(mount)) => {
                mounted.insert(mount);
                false
            }
            _ => true,
        })
        .map(PathBuf::as_path)
        .collect::<BTreeSet<_>>();
    // A folder comes before what is in it. There may be thousands, so this
    // stops where it is too much for a command anyway.
    let mut given = 0;
    for path in &lacking {
        if path.ancestors().skip(1).any(|above| whole.contains(above)) {
            continue;
        }
        given += 1;
        if given > access::MAX_HANDED_OVER {
            break;
        }
        match found.settled(path) {
            Ok(real) => {
                if found.is_whole(real) {
                    whole.insert(*path);
                }
                give.insert(*path);
            }
            Err(why) => {
                left.push(*path);
                reason.get_or_insert(why);
            }
        }
    }
    if given > access::MAX_HANDED_OVER {
        give.clear();
        left = lacking.into_iter().collect();
        reason.get_or_insert_with(|| "These are too many for one command.".to_string());
    }

    for path in &files.exposed {
        if files.links.contains_key(path) {
            continue;
        }
        // Nobody can read what is in a folder that is closed to them. Of the
        // two, one may be in the other.
        let folder = folders
            .iter()
            .rfind(|folder| path.starts_with(folder))
            .and_then(|folder| real(folder))
            .and_then(|inner| {
                let around = |folder: &&&Path| real(folder).is_some_and(|it| inner.starts_with(it));
                folders.iter().find(around)
            });
        let Some(folder) = folder else {
            open.insert(path.as_path());
            continue;
        };
        let theirs = found
            .entry(folder)
            .zip(user.as_ref().ok())
            .is_some_and(|(entry, user)| entry.uid == user.uid && user.uid != 0);
        match found.settled(folder) {
            Ok(_) => {
                close.insert(*folder);
            }
            Err(_) if theirs => {
                own.insert(*folder);
            }
            Err(why) => {
                open.insert(*folder);
                reason.get_or_insert(why);
            }
        }
    }

    let mut text = Vec::new();
    let mut fix = Fix::default();
    if !give.is_empty() || !close.is_empty() || !own.is_empty() {
        // The services may be reading some of it as "everyone else"
        // themselves, so that is taken last.
        let mut steps = found.giving(&give);
        if !close.is_empty() {
            let close = close.iter().copied().collect();
            steps.push(Step::Mode("o-rwx", Reach::Itself, close));
        }
        steps.extend(own.iter().map(|path| Step::Own("o-rwx", path)));
        let needs = give
            .iter()
            .chain(&close)
            .chain(&own)
            .map(|path| Need { path, write: true })
            .collect::<Vec<_>>();
        let command = match found.unsure.first() {
            Some(path) => Err(access::too_large(path)),
            None => access::command(found, user, &needs, &steps),
        };
        match command {
            Ok(command) => {
                if !give.is_empty() {
                    text.push(
                        "This gives what the services need to the user they run as.".to_string(),
                    );
                    let alone = give
                        .iter()
                        .filter(|path| {
                            !folders.contains(*path)
                                && !whole.contains(*path)
                                && found.entry(path).is_some_and(|entry| entry.directory)
                        })
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>();
                    if !alone.is_empty() {
                        text.push(format!(
                            "Of {} only the folder itself is given, because others than root may have put something in there, or another disk is mounted in it. Look at what is in there as well: the services need it to be theirs.",
                            listed(&alone)
                        ));
                    }
                }
                let folders = close
                    .union(&own)
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>();
                if !folders.is_empty() {
                    text.push(format!(
                        "This keeps everyone else out of {}, and so away from all that is in there. Another program that uses something in there loses access as well.",
                        listed(&folders)
                    ));
                }
                if let Some(user) = user.as_ref().ok().filter(|_| !own.is_empty()) {
                    text.push(as_themselves(user));
                }
                fix = fix.command(command);
            }
            Err(why) => text.push(format!(
                "All of it has to belong to the user the services run as, who also has to get through the folders on the way. {why} So no command is given here: the wrong one would keep the services from starting. The line \"User=\" in their units (rmail_smtpd.service and the others) says who it should be."
            )),
        }
    }
    text.extend(about_links(files));
    text.extend(about_mounts(&mounted, user));
    // Whoever gives a folder by hand must not go into what is mounted in it.
    let spared = found.mounts.is_some().then(|| {
        let inside = found.mounts_inside().filter(|mount| {
            let mut left = left.iter().filter_map(|path| real(path));
            left.any(|folder| mount.starts_with(folder))
        });
        inside.collect()
    });
    text.extend(by_hand(&left, &open, spared, reason, user));
    fix.text = text.join(" ");
    fix
}

/// How long to look at the files for that.
const ADVICE_TIME: Duration = Duration::from_secs(5);

/// How to give the data to user `uid`, for a tool that will not touch it as it
/// is. The commands are lines of their own, and nothing else can make one.
pub(crate) fn advise_owner(mail_root: &Path, db: &Path, uid: u32) -> String {
    let user = ServiceUser::of(uid);
    let deadline = Deadline::after(ADVICE_TIME, Arc::default());
    match super::local::files(mail_root, db, user.as_ref().ok(), &deadline) {
        Ok(mut files) => {
            files.exposed.clear();
            let fix = hand_over(mail_root, db, &user, &files);
            let check = Check::new("", "", Outcome::Problem, "").fix(fix).cleaned();
            let fix = check.fix.unwrap_or_default();
            [&[fix.text], &fix.commands[..]].concat().join("\n")
        }
        Err(error) => printable(&format!("{error:#}")),
    }
}

fn about_links(files: &Files) -> Option<String> {
    let links = files.links.values().collect::<BTreeSet<_>>();
    let links = links
        .iter()
        .map(|(link, target)| match target {
            Some(target) => format!("{} leads to {}", link.display(), target.display()),
            None => format!("{} (it was not followed to its end)", link.display()),
        })
        .collect::<Vec<_>>();
    (!links.is_empty()).then(|| format!(
        "There are links in the mail folder: {}. Find out who made them. If it was not an administrator, somebody may be trying to get at files that are not theirs: remove the link, and change nothing where it leads. For links no command is given.",
        listed(&links)
    ))
}

fn account(user: &Fact<ServiceUser>) -> String {
    user.as_ref().map_or_else(
        |_| "the account the services run as".to_string(),
        |user| format!("the account {} (user id {})", user.name, user.uid),
    )
}

fn about_mounts(mounted: &BTreeSet<&Path>, user: &Fact<ServiceUser>) -> Option<String> {
    (!mounted.is_empty()).then(|| format!(
        "Something else is mounted at {}: another disk, or a folder or file that is also in another place, where a change to it would show as well. It may not be rMail's, so no command is given for it. Find out who mounted it, and what it is. If it was not meant to be there, unmount it and change nothing in it. If it is rMail's, such as a domain on a disk of its own, give it to {} by hand, with what is in there.",
        listed(&names(mounted)),
        account(user)
    ))
}

fn names(paths: &BTreeSet<&Path>) -> Vec<String> {
    let names = paths.iter().map(|path| path.display().to_string());
    names.collect()
}

/// `paths` without those that are in another one of them.
fn outermost<'a>(paths: impl IntoIterator<Item = &'a Path>) -> BTreeSet<&'a Path> {
    let paths = paths.into_iter().collect::<BTreeSet<_>>();
    let inside = |path: &Path| path.ancestors().skip(1).any(|above| paths.contains(above));
    let outer = paths.iter().filter(|path| !inside(path));
    outer.copied().collect()
}

/// More places than this in one command are nothing to read in a sentence.
const MAX_UNMOUNTED: usize = 10;

/// The steps in words, for `left` to be given to the services except for what
/// is mounted in there, and `open` to be closed to everyone else. Without the
/// list of mounts, whoever does it has to look for them.
fn by_hand(
    left: &[&Path],
    open: &BTreeSet<&Path>,
    mounted: Option<BTreeSet<&Path>>,
    reason: Option<String>,
    user: &Fact<ServiceUser>,
) -> Option<String> {
    let shown = |paths: BTreeSet<&Path>| listed(&names(&paths));
    let all = outermost(left.iter().chain(open).copied());
    if all.is_empty() {
        return None;
    }
    let mut steps = vec!["stop the services (sudo rmail_ctl service stop)".to_string()];
    // Neither `chown -R` nor `find -xdev` stops at a folder that is mounted
    // from another place on the same disk.
    let unmount = match &mounted {
        _ if left.is_empty() => None,
        None => Some("look for what is mounted in there (findmnt), and unmount all of it (sudo umount and the place) until findmnt shows nothing there any more".to_string()),
        Some(mounted) if mounted.is_empty() => None,
        Some(mounted) => {
            // What is mounted in another one of them has to go first.
            let words = mounted.iter().rev().map(|mount| shell::path(mount));
            let words = words.collect::<Option<Vec<_>>>();
            Some(match words.filter(|words| words.len() <= MAX_UNMOUNTED) {
                Some(words) => format!(
                    "unmount what is mounted in there (sudo umount {})",
                    words.join(" ")
                ),
                None => format!(
                    "unmount what is mounted in there, the innermost first (sudo umount and the place): {}",
                    shown(mounted.clone())
                ),
            })
        }
    };
    let unmounted = unmount.is_some();
    steps.extend(unmount);
    if mounted.is_some() && unmounted {
        // One place can be mounted several times, and shows only the last.
        steps.push(
            "check with findmnt that nothing is left in there, and unmount again what is"
                .to_string(),
        );
    }
    steps.push(
        "look there for links and for files that do not belong there, and find out who made them"
            .to_string(),
    );
    if !left.is_empty() {
        steps.push(format!(
            "give {} to {}, with what is in there and belongs to somebody else",
            shown(outermost(left.iter().copied())),
            account(user)
        ));
    }
    if !open.is_empty() {
        steps.push(format!(
            "take the access to {} away from everyone else",
            shown(outermost(open.iter().copied()))
        ));
    }
    if unmounted {
        steps.push("mount again what is meant to be there".to_string());
    }
    steps.push("start the services again (sudo rmail_ctl service start)".to_string());
    Some(format!(
        "For {} no command is given. {} Do it by hand, in this order: {}. This does not stop the timer of the nightly backup (rmail_backup.timer): a backup that runs in the meantime may fail, and can be made again afterwards.",
        shown(all),
        reason.unwrap_or_else(|| "It is not in the folders of rMail.".to_string()),
        steps.join("; ")
    ))
}

fn queue(local: &Local) -> Check {
    let (id, title) = ("queue", "Outgoing mail");
    let queue = match or_unread(&local.queue, id, title, "queue") {
        Ok(queue) => queue,
        Err(check) => return *check,
    };
    let fix = || {
        Fix::new("The Delivery page shows what each receiving server said, and can try again.")
            .page("delivery")
            .command("sudo rmail_queuectl list")
    };
    let waiting = match queue.waiting {
        1 if queue.partly.is_none() => "1 message is".to_string(),
        waiting if queue.partly.is_some() => format!("At least {waiting} messages are"),
        waiting => format!("{waiting} messages are"),
    };
    let late = queue
        .oldest
        .filter(|at| local.now - at > QUEUE_HOURS * 3600);
    if let Some(at) = late {
        if queue.retrying == 0 && queue.partly.is_none() {
            return Check::new(
                id,
                title,
                Outcome::Warning,
                format!(
                    "{waiting} waiting to be sent, the oldest since {}, and none was even tried. The service that sends mail does not work through the queue.",
                    ago(local.now, at)
                ),
            )
            .fix(
                Fix::new("Restart it. Its log says what keeps it.")
                    .page("delivery")
                    .command(restart(&["outbound"]))
                    .command("sudo journalctl -u rmail_outbound -n 50"),
            );
        }
        let said = queue
            .last_error
            .as_ref()
            .map(|error| format!(" The last answer for it was: {}", super::clip(error, 300)))
            .unwrap_or_default();
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "{waiting} waiting to be sent, the oldest since {}.{said}",
                ago(local.now, at)
            ),
        )
        .fix(fix());
    }
    if queue.waiting > QUEUE_MANY {
        return Check::new(
            id,
            title,
            Outcome::Warning,
            format!(
                "{waiting} waiting to be sent. If nobody has just written to that many people, an account may be sending spam, or other servers do not take the mail."
            ),
        )
        .fix(fix());
    }
    if queue.failed > 0 {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            format!(
                "{}{} could not be delivered in the last {FAILED_DAYS} days. The senders have been told. A few are normal, usually because of mistyped addresses.",
                if queue.partly.is_some() {
                    "At least "
                } else {
                    ""
                },
                plural(queue.failed as u64, "message")
            ),
        )
        .amount(queue.failed as u64)
        .fix(
            Fix::new("The Delivery page shows why each one failed.")
                .page("delivery")
                .command("sudo rmail_queuectl list --spool failed"),
        );
    }
    if let Some(cut) = queue.partly {
        let why = match cut {
            Cut::Time => "There was not enough time to look at each".to_string(),
            Cut::Many(most) | Cut::Enough(most) => format!(
                "One of the folders of the queue holds more than {most} files, and this check looks at no more than that"
            ),
        };
        return Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!(
                "{waiting} waiting to be sent. {why}, so some may have been waiting for long, or could not be delivered."
            ),
        )
        .fix(fix());
    }
    Check::new(
        id,
        title,
        Outcome::Ok,
        match queue.waiting {
            0 => "No message is waiting.".to_string(),
            waiting => format!(
                "{} on the way; none has been waiting for long.",
                plural(waiting as u64, "message")
            ),
        },
    )
}

fn relays(local: &Local) -> Option<Check> {
    let (id, title) = ("relay_sign_in", "Sign-in at the relay");
    let refusals = match or_unread(&local.refusals, id, title, "routes") {
        Ok(refusals) => refusals,
        Err(check) => return Some(*check),
    };
    let first = refusals.first()?;
    let names = refusals
        .iter()
        .map(|refusal| {
            if refusal.domain == "*" {
                format!("{} (for all mail)", refusal.host)
            } else {
                format!("{} (for {})", refusal.host, refusal.domain)
            }
        })
        .collect::<Vec<_>>();
    Some(
        Check::new(
            id,
            title,
            Outcome::Problem,
            format!(
                "{} has refused the stored user name or password since {}. The mail waits in the queue until that is corrected.",
                listed(&names),
                ago(local.now, first.since)
            ),
        )
        .fix(Fix::new("Enter the current password for the route.").page("routing")),
    )
}

// ---------------------------------------------------------------------------
// Protection

fn forged_mail(local: &Local) -> Check {
    let (id, title) = ("dmarc_enforcement", "Forged mail to you");
    if local.config.global.enforce_dmarc == Some(true) {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "Mail that pretends to be from a domain is refused or put in Junk when that domain asks for it.",
        );
    }
    Check::new(
        id,
        title,
        Outcome::Advice,
        "Mail that pretends to be from your bank is delivered even when the bank's domain asks to refuse it. Following such requests stops most phishing.",
    )
    .fix(
        Fix::new("Turn on DMARC enforcement, then restart smtpd. Mail that a mailing list or another account forwards to you and changes on the way may then be refused as well, when the domain it is from asks for that.")
            .setting("global.enforce_dmarc")
            .command("sudo rmail_ctl settings set global.enforce_dmarc true")
            .command(restart(&["smtpd"])),
    )
}

fn spam_filter(local: &Local, probes: Option<&Probes>) -> Check {
    let (id, title) = ("spam_filter", "Spam and virus filter");
    let security = &local.config.security;
    let scanning = security.clamav_enabled || security.rspamd_enabled;
    if !scanning && security.dnsbl_zones.is_empty() && !security.greylist_enabled {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            "Nothing filters incoming mail, so every piece of spam reaches the inbox.",
        )
        .fix(
            Fix::new("Install rspamd, which scores each message, and turn it on here. Refusing mail from addresses on a blocklist needs no other program.")
                .setting("security.rspamd_enabled"),
        );
    }
    let ok = "A filter for incoming mail is turned on.";
    if !scanning {
        return Check::new(id, title, Outcome::Ok, ok);
    }
    let Some(probes) = probes else {
        return Check::new(
            id,
            title,
            Outcome::NotChecked,
            format!("A scanner is turned on. {SKIPPED}"),
        );
    };
    let gone = probes
        .ports
        .scanners
        .iter()
        .filter_map(|(name, reached)| Some(format!("{name} ({})", reached.as_ref().err()?)))
        .collect::<Vec<_>>();
    if gone.is_empty() {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "The scanners that are turned on answer.",
        );
    }
    let (outcome, effect) = match security.scanner_failure_action {
        ScannerFailureAction::Tempfail => (
            Outcome::Problem,
            "Until it does, no mail is accepted; other servers keep trying for a few days.",
        ),
        ScannerFailureAction::Reject => (Outcome::Problem, "Until it does, all mail is refused."),
        ScannerFailureAction::Accept => (
            Outcome::Warning,
            "Until it does, mail is delivered unchecked.",
        ),
    };
    Check::new(
        id,
        title,
        outcome,
        format!("{} does not answer. {effect}", listed(&gone)),
    )
    .fix(
        Fix::new("Start the scanner, correct its address, or turn it off.").setting(
            if security.rspamd_enabled {
                "security.rspamd_url"
            } else {
                "security.clamav_endpoint"
            },
        ),
    )
}

fn sender_alignment(local: &Local) -> Check {
    let (id, title) = ("sender_alignment", "Sending as somebody else");
    if local.config.security.submission_require_from_alignment {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "The sender address of a message has to be the account's own or one of its aliases.",
        );
    }
    Check::new(
        id,
        title,
        Outcome::Advice,
        "Anyone with an account can send mail that shows a colleague's address as the sender.",
    )
    .fix(
        Fix::new("Require the sender address to match the account, then restart smtpd. First make every shared address that people send from an alias of theirs; mail from any other is refused after that.")
            .setting("security.submission_require_from_alignment")
            .command("sudo rmail_ctl settings set security.submission_require_from_alignment true")
            .command(restart(&["smtpd"])),
    )
}

fn sending_limits(local: &Local) -> Check {
    let (id, title) = ("sending_limits", "Limit on sent mail");
    let security = &local.config.security;
    let (account, domain) = (
        security.submission_max_messages_per_user_per_day,
        security.submission_max_messages_per_domain_per_hour,
    );
    if account > 0 || domain > 0 {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            if account > 0 {
                format!(
                    "One account can send {} a day.",
                    plural(account as u64, "message")
                )
            } else {
                format!(
                    "One domain can send {} an hour.",
                    plural(domain as u64, "message")
                )
            },
        );
    }
    let advice = Check::new(
        id,
        title,
        Outcome::Advice,
        format!(
            "An account can send {} a minute, all day long. If its password is stolen, that is enough to get the server on every blocklist.",
            plural(security.submission_max_messages_per_minute as u64, "message")
        ),
    )
    .amount(security.submission_max_messages_per_minute as u64);
    let set_one = |how: String| {
        Fix::new(format!(
            "Set a daily limit well above what anyone needs, then restart smtpd. {how}"
        ))
        .setting("security.submission_max_messages_per_user_per_day")
    };
    // Mail is sent at some hours and not at others, so less than a day says
    // nothing about one, and too low a limit stops mail.
    let since = local.history_from.or(local.history_begins);
    let counted = match (&local.inbound, since) {
        (Err(_), _) => Err("the record of what was sent could not be read".to_string()),
        (_, Some(from)) if local.now - from < DAY => {
            let length = match local.now - from {
                ..60 => "less than a minute".to_string(),
                _ => format!("the last {}", between(from, local.now)),
            };
            Err(if local.history_from.is_some() {
                format!("there was only enough time to look at {length} of what was sent")
            } else {
                format!("the record of what was sent covers {length}")
            })
        }
        (_, Some(from)) => Ok(format!("the last {}", between(from, local.now))),
        (_, None) => Ok("the last week".to_string()),
    };
    let stretch = match counted {
        Ok(stretch) => stretch,
        Err(why) => {
            return advice.fix(set_one(format!(
                "No number is suggested here, because {why}, and one that is too low stops mail that people send. Think of the busiest day, and of newsletters."
            )));
        }
    };
    // All accounts together as one, twice: nobody who sends today runs into it.
    let limit = local.busiest_day.saturating_mul(2).div_ceil(500).max(1) * 500;
    let set = set(
        "security.submission_max_messages_per_user_per_day",
        &limit.to_string(),
    );
    advice.fix(
        set_one(if local.busiest_day > 0 {
            format!("{limit} is at least twice what all accounts together sent on the busiest day of {stretch}; choose more if somebody now and then writes to many people.")
        } else {
            format!("{limit} is plenty for people; choose more for an account that sends a newsletter or the messages of a program.")
        })
        .command_if(set)
        .command(restart(&["smtpd"])),
    )
}

fn message_size(local: &Local) -> Check {
    let (id, title) = ("message_size", "Size of messages");
    let security = &local.config.security;
    let most = security.max_message_bytes as u64;
    // Attachments grow by 37% on the way.
    let attachments = size(most * 100 / 137);
    let scanned = security.scanner_max_message_bytes as u64;
    if (security.clamav_enabled || security.rspamd_enabled) && scanned > 0 && scanned < most {
        return Check::new(
            id,
            title,
            Outcome::Advice,
            format!(
                "The server takes messages of up to {}, but only those of up to {} are scanned. Larger ones are treated as if the scanner had failed.",
                size(most),
                size(scanned)
            ),
        )
        .what("scanned")
        .amount(most / scanned)
        .fix(
            Fix::new("Set the largest scanned size to 0, which follows the largest message.")
                .setting("security.scanner_max_message_bytes"),
        );
    }
    let (what, amount, detail) = if most < 10 * MIB {
        (
            "small",
            // The smaller, the more is refused.
            GIB / most.max(1),
            format!(
                "Files of more than {attachments} do not fit in a message, so mail with a few photos is refused."
            ),
        )
    } else if most > 150 * MIB {
        (
            "large",
            most / MIB,
            format!(
                "Messages of up to {} are taken. Hardly any other server accepts that much, and a few such messages at once can fill the memory.",
                size(most)
            ),
        )
    } else {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            format!("Up to {attachments} of files fit in a message."),
        );
    };
    Check::new(id, title, Outcome::Advice, detail)
        .what(what)
        .amount(amount)
        .fix(
            Fix::new("Most servers take 25 to 50 MiB; the default is 35.")
                .setting("security.max_message_bytes"),
        )
}

/// Whether a network is too wide to hold only proxies of one's own.
fn too_wide(network: &Network) -> Option<Outcome> {
    let public = crate::deliverability::is_public(network.address());
    let (everyone, few) = if network.address().is_ipv4() {
        (8, 24)
    } else {
        (16, 48)
    };
    match network.prefix() {
        prefix if prefix < everyone => Some(Outcome::Problem),
        prefix if public && prefix < few => Some(Outcome::Warning),
        _ => None,
    }
}

fn proxies(local: &Local) -> Check {
    let (id, title) = ("trusted_proxies", "Trusted proxies");
    let security = &local.config.security;
    let mut worst: Option<Outcome> = None;
    let mut wide = Vec::new();
    let mut setting = "security.http_trusted_proxies";
    for (key, networks) in [
        (
            "security.proxy_protocol_trusted_networks",
            &security.proxy_protocol_trusted_networks,
        ),
        (
            "security.http_trusted_proxies",
            &security.http_trusted_proxies,
        ),
    ] {
        for network in networks {
            if let Some(outcome) = Network::parse(network).ok().as_ref().and_then(too_wide) {
                worst = Some(worst.map_or(outcome, |worst| worst.min(outcome)));
                wide.push(network.clone());
                setting = key;
            }
        }
    }
    let Some(outcome) = worst else {
        return Check::new(
            id,
            title,
            Outcome::Ok,
            "Nobody else can make the server believe that they connect from another address.",
        );
    };
    Check::new(
        id,
        title,
        outcome,
        format!(
            "{} {} far more machines than your own proxies. Each of them can claim any address, and so get around the limits on wrong passwords and hide in the logs.",
            listed(&wide),
            if wide.len() == 1 { "covers" } else { "cover" }
        ),
    )
    .fix(Fix::new("List only the addresses of the proxies you run.").setting(setting))
}

fn lmtp(local: &Local) -> Option<Check> {
    let open = configured(local, &["lmtp"])
        .into_iter()
        .filter(|listener| !is_local_only(listener.address))
        .map(|listener| listener.address.to_string())
        .collect::<Vec<_>>();
    (!open.is_empty()).then(|| {
        Check::new(
            "lmtp_exposed",
            "Local delivery (LMTP)",
            Outcome::Warning,
            format!(
                "LMTP listens on {}. It is meant for programs of your own that hand in finished mail: anyone who can connect gets mail into the mailboxes past the checks made on port 25.",
                listed(&open)
            ),
        )
        .fix(
            Fix::new("Let it listen on 127.0.0.1 only, or make sure a firewall lets nobody else through.")
                .setting("global.listeners.lmtp"),
        )
    })
}

fn feedback(local: &Local) -> Option<Check> {
    if !local.config.security.feedback_addresses.is_empty() {
        return None;
    }
    let reports = local.unrecorded_feedback.as_ref().ok()?;
    let busiest = reports.first()?;
    let total = reports.iter().map(|entry| entry.reports).sum::<u64>();
    Some(
        Check::new(
            "feedback_loop",
            "Spam complaints",
            Outcome::Advice,
            format!(
                "{} about spam arrived in the last {FEEDBACK_DAYS} days, most at {}. They were delivered, but not tied to the account that sent the mail, which is how a stolen account is noticed early.",
                plural(total, "complaint"),
                busiest.recipient
            ),
        )
        .names(reports.iter().map(|entry| entry.recipient.clone()))
        .amount(total)
        .fix(
            Fix::new(format!("Add {} as a feedback-loop address.", busiest.recipient))
                .setting("security.feedback_addresses"),
        ),
    )
}
