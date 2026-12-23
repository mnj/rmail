//! Which services a server offers, as a few choices that make sense instead
//! of a list of addresses each. What a choice changes is worked out here from
//! how the server is set now, and shown before anything is done.
//!
//! The console's own address is never touched, nor is any other that a preset
//! says nothing about. A port that something else uses is left alone, as the
//! service would not start with it.

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Global;

use super::local::Local;
use super::probe::listeners;
use super::server::{configured, everywhere, is_local_only, listener_setting};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Apps,
    Webmail,
    OlderApps,
}

/// A port that others can connect to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Port {
    pub port: u16,
    /// Who uses it, and for what.
    pub what: &'static str,
}

/// What choosing a preset does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub preset: Preset,
    pub title: &'static str,
    pub text: &'static str,
    pub recommended: bool,
    /// The ports that others can connect to afterwards.
    pub ports: Vec<Port>,
    /// Those of them that are opened, and those that are closed.
    pub opens: Vec<u16>,
    pub closes: Vec<Port>,
    /// What stays as it is although the preset has it, and why.
    pub left_out: Vec<String>,
    /// The advice that does not matter any more with this choice.
    pub dismisses: Vec<String>,
    /// The new values. Empty when the server is set this way already.
    pub changes: BTreeMap<String, Value>,
}

enum Wanted {
    Everywhere(u16),
    /// Only for this machine: webmail hands in mail there.
    Here(u16),
    Closed,
}

impl Preset {
    const ALL: [Self; 3] = [Self::Apps, Self::Webmail, Self::OlderApps];

    fn wanted(self) -> [(&'static str, Wanted); 8] {
        use Wanted::{Closed, Everywhere, Here};
        let (apps, older) = (self != Self::Webmail, self == Self::OlderApps);
        [
            ("smtp", Everywhere(25)),
            ("http", Everywhere(80)),
            ("webmail", Everywhere(443)),
            ("smtps", if apps { Everywhere(465) } else { Closed }),
            (
                "submission",
                if older { Everywhere(587) } else { Here(587) },
            ),
            ("imaps", if apps { Everywhere(993) } else { Closed }),
            ("imap", if older { Everywhere(143) } else { Here(143) }),
            ("pop3s", if older { Everywhere(995) } else { Closed }),
        ]
    }
}

fn used_for(kind: &str) -> &'static str {
    match kind {
        "smtp" => "mail from other servers",
        "http" => "checks for the certificate, and sending browsers on to the encrypted address",
        "webmail" => "webmail, calendars and contacts",
        "smtps" => "mail apps sending",
        "submission" => "mail apps sending, the older way",
        "imaps" => "mail apps reading",
        "imap" => "mail apps reading, the older way",
        _ => "mail apps that fetch mail with POP3",
    }
}

fn service(kind: &str) -> &'static str {
    match kind {
        "smtp" | "smtps" | "submission" => "smtpd",
        "imap" | "imaps" | "pop3s" => "imapd",
        "webmail" => "webmail",
        _ => "the console",
    }
}

fn is_set(local: &Local, kind: &str) -> bool {
    let listeners = &local.config.global.listeners;
    match kind {
        "smtp" => &listeners.smtp,
        "http" => &listeners.http,
        "webmail" => &listeners.webmail,
        "smtps" => &listeners.smtps,
        "submission" => &listeners.submission,
        "imaps" => &listeners.imaps,
        "imap" => &listeners.imap,
        _ => &listeners.pop3s,
    }
    .is_some()
}

/// Why `kind` cannot have `port`, if it cannot.
fn taken(local: &Local, kind: &str, port: u16) -> Option<String> {
    let name = service(kind);
    if configured(local, &["admin"])
        .iter()
        .any(|listener| listener.address.port() == port)
    {
        return Some(format!(
            "Port {port} stays as it is: this console is on it, and would no longer be reached. ({})",
            used_for(kind)
        ));
    }
    if let Some(other) = local
        .others_listening
        .iter()
        .find(|address| address.port() == port)
    {
        return Some(format!(
            "Port {port} stays as it is: another program already takes connections on {other}. Stop it, or have it pass them on to {name}, and choose again. To see which it is: sudo ss -ltnp 'sport = :{port}'"
        ));
    }
    // One that no preset says anything about, or that was put there on
    // purpose.
    const KINDS: [&str; 11] = [
        "smtp",
        "submission",
        "smtps",
        "lmtp",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        "managesieve",
        "webmail",
        "http",
    ];
    KINDS
        .iter()
        .filter(|other| **other != kind)
        .any(|other| {
            configured(local, &[*other])
                .iter()
                .any(|listener| listener.address.port() == port)
        })
        .then(|| {
            format!("Port {port} stays as it is: another service of rMail is set to use it. Change that under Settings first.")
        })
}

/// Why a listener that `after` has and `before` does not would not start, or
/// take the address of the console: `others` are the sockets of other programs.
/// Whichever of two services comes first gets an address, and if it is not the
/// console, nobody can sign in to put it right.
pub(super) fn conflict(before: &Global, after: &Global, others: &[SocketAddr]) -> Option<String> {
    let (was, is) = (listeners(before), listeners(after));
    let new = is.iter().filter(|new| {
        !was.iter()
            .any(|old| (old.kind, old.address) == (new.kind, new.address))
    });
    for new in new {
        let address = new.address;
        let other = is
            .iter()
            .find(|it| it.kind != new.kind && overlap(it.address, address));
        if let Some(other) = other {
            let console = [new.kind, other.kind].contains(&"admin");
            return Some(if console {
                format!(
                    "{address} was used by {} then, and this console is on it now. It would no longer be reached.",
                    if new.kind == "admin" {
                        other.service
                    } else {
                        new.service
                    }
                )
            } else {
                format!(
                    "{address} would be used by two services of rMail at once, {} and {}.",
                    new.service, other.service
                )
            });
        }
        if let Some(other) = others.iter().find(|it| {
            // On most machines one for all of IPv6 takes IPv4 as well.
            overlap(**it, address)
                || (it.port() == address.port() && it.ip() == Ipv6Addr::UNSPECIFIED)
        }) {
            return Some(format!(
                "Port {} is used by another program now, on {other}, and {} would not get it. To see which it is: sudo ss -ltnp 'sport = :{}'",
                address.port(),
                new.service,
                address.port()
            ));
        }
    }
    None
}

/// Whether two sockets cannot both take connections on these.
fn overlap(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// What each preset would do to the server as it is now.
pub fn plans(local: &Local) -> Vec<Plan> {
    Preset::ALL
        .into_iter()
        .map(|preset| plan(local, preset))
        .collect()
}

pub fn plan(local: &Local, preset: Preset) -> Plan {
    let mut plan = Plan {
        preset,
        title: match preset {
            Preset::Apps => "Mail apps and webmail",
            Preset::Webmail => "Webmail only",
            Preset::OlderApps => "Older mail apps as well",
        },
        text: match preset {
            Preset::Apps => {
                "People read mail in the browser and in apps on phones and computers. Every connection of theirs is encrypted from the start."
            }
            Preset::Webmail => {
                "People only use the browser. Fewer open ports, and no app can be set up."
            }
            Preset::OlderApps => {
                "Also opens the ports where encryption starts after connecting, and POP3. Only for apps that cannot do without."
            }
        },
        recommended: preset == Preset::Apps,
        ports: Vec::new(),
        opens: Vec::new(),
        closes: Vec::new(),
        left_out: Vec::new(),
        dismisses: match preset {
            Preset::Webmail => vec!["listener_submission".into(), "listener_imap".into()],
            _ => Vec::new(),
        },
        changes: BTreeMap::new(),
    };
    for (kind, wanted) in preset.wanted() {
        let now = configured(local, &[kind]);
        let as_now = || {
            now.iter()
                .map(|listener| listener.address.to_string())
                .collect::<Vec<_>>()
        };
        let next = match wanted {
            Wanted::Everywhere(port) => {
                let has = now.iter().any(|listener| listener.address.port() == port);
                match taken(local, kind, port).filter(|_| !has) {
                    Some(why) => {
                        plan.left_out.push(why);
                        as_now()
                    }
                    // What it is without being set is only good for trying
                    // out; what somebody chose is kept.
                    None if is_set(local, kind) => everywhere(local, kind, port, |_| true),
                    None => {
                        let mut all = everywhere(local, kind, port, |_| true);
                        let old = as_now();
                        all.retain(|address| {
                            !old.contains(address) || address.ends_with(&format!(":{port}"))
                        });
                        all
                    }
                }
            }
            Wanted::Here(port) => {
                let here = now
                    .iter()
                    .filter(|listener| is_local_only(listener.address))
                    .map(|listener| listener.address.to_string())
                    .collect::<Vec<_>>();
                if here.is_empty() {
                    let ours = now.iter().any(|listener| listener.address.port() == port);
                    match taken(local, kind, port).filter(|_| !ours) {
                        Some(_) => as_now(),
                        None => vec![format!("127.0.0.1:{port}")],
                    }
                } else {
                    here
                }
            }
            Wanted::Closed => now
                .iter()
                .filter(|listener| is_local_only(listener.address))
                .map(|listener| listener.address.to_string())
                .collect(),
        };
        let open = |addresses: &[String]| {
            let mut ports = addresses
                .iter()
                .filter_map(|address| address.parse::<std::net::SocketAddr>().ok())
                .filter(|address| !is_local_only(*address))
                .map(|address| address.port())
                .collect::<Vec<_>>();
            ports.sort_unstable();
            ports.dedup();
            ports
        };
        let (was, is) = (open(&as_now()), open(&next));
        let what = used_for(kind);
        plan.ports
            .extend(is.iter().map(|port| Port { port: *port, what }));
        plan.opens
            .extend(is.iter().filter(|port| !was.contains(port)));
        plan.closes.extend(
            was.iter()
                .filter(|port| !is.contains(port))
                .map(|port| Port { port: *port, what }),
        );
        let in_order = |mut addresses: Vec<String>| {
            addresses.sort();
            addresses
        };
        if in_order(next.clone()) != in_order(as_now()) {
            plan.changes
                .insert(listener_setting(kind).to_string(), next.into());
        }
    }
    plan.ports.sort();
    plan.opens.sort_unstable();
    plan
}
