//! Which services a server offers, as a few choices that make sense instead
//! of a list of addresses each. What a choice changes is worked out here from
//! how the server is set now, and shown before anything is done.
//!
//! The console's own address is never touched, nor is any other that a preset
//! says nothing about. A port that something else uses is left alone, as the
//! service would not start with it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Global;

use super::local::Local;
use super::probe::{Listener, listeners};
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

/// Where `kind` is set to listen, unless it is not set at all.
fn setting<'a>(global: &'a mut Global, kind: &str) -> &'a mut Option<Vec<String>> {
    let listeners = &mut global.listeners;
    match kind {
        "smtp" => &mut listeners.smtp,
        "http" => &mut listeners.http,
        "webmail" => &mut listeners.webmail,
        "smtps" => &mut listeners.smtps,
        "submission" => &mut listeners.submission,
        "imaps" => &mut listeners.imaps,
        "imap" => &mut listeners.imap,
        _ => &mut listeners.pop3s,
    }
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
    let one_for_both = one_for_both(after);
    // Then `[::]` takes more than it did, without being new itself.
    let widened = one_for_both && before.tcp_listener.ipv6_only;
    let (was, is) = (listeners(before), listeners(after));
    let new = is.iter().enumerate().filter(|(_, new)| {
        (widened && new.address.ip() == Ipv6Addr::UNSPECIFIED)
            || !was
                .iter()
                .any(|old| (old.kind, old.address) == (new.kind, new.address))
    });
    for (index, new) in new {
        let address = new.address;
        let clashing = is
            .iter()
            .enumerate()
            .filter(|(other, it)| *other != index && in_the_way(after, it, new));
        // Nothing is as bad as losing the console.
        let other = clashing
            .map(|(_, it)| it)
            .max_by_key(|it| it.kind == "admin");
        if let Some(other) = other {
            let (console, service) = if new.kind == "admin" {
                (new, other)
            } else {
                (other, new)
            };
            let (at, name) = (service.address, service.service);
            return Some(if service.kind == console.kind {
                format!(
                    "{name} cannot listen on {at} and {} at once, as each takes connections meant for the other.",
                    console.address
                )
            } else if console.kind != "admin" {
                format!(
                    "{at} would be used by two services of rMail at once, {name} and {}.",
                    console.service
                )
            } else if console.address == at {
                format!(
                    "{at} was used by {name} then, and this console is on it now. It would no longer be reached."
                )
            } else {
                format!(
                    "{at} would be used by {name}, but this console is on {} now, which takes the same connections. It would no longer be reached.",
                    console.address
                )
            });
        }
        if let Some(other) = others.iter().find(|it| {
            // On most machines one for all of IPv6 takes IPv4 as well.
            overlap(
                **it,
                address,
                one_for_both || it.ip() == Ipv6Addr::UNSPECIFIED,
            )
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

/// Two listeners that cannot both have the address they are set to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Clash {
    /// Keys of the settings, which are the same when a service is in its own way.
    pub setting: String,
    pub other: String,
    pub address: SocketAddr,
    pub other_address: SocketAddr,
}

/// How many addresses of one service are looked at. The settings take more, but
/// nobody needs them, and every one is held against every other.
const MAX_ADDRESSES: usize = 32;
/// How many clashes between the same two services are named.
const MAX_NAMED: usize = 4;

/// Every pair of listeners that are in each other's way, whether they are new
/// or not, within the limits above. Each is there twice, once for either
/// setting.
pub fn clashes(global: &Global) -> Vec<Clash> {
    let mut seen = HashMap::new();
    let listeners = listeners(global)
        .into_iter()
        .filter(|listener| {
            let count = seen.entry(listener.kind).or_insert(0);
            *count += 1;
            *count <= MAX_ADDRESSES
        })
        .collect::<Vec<_>>();
    let key = |listener: &Listener| format!("global.listeners.{}", listener.kind);
    let mut named = HashMap::<_, HashSet<_>>::new();
    let mut found = Vec::new();
    for (index, one) in listeners.iter().enumerate() {
        for (other_index, other) in listeners.iter().enumerate() {
            // Once is enough for a service that is in its own way.
            let again = other_index == index || (one.kind == other.kind && other_index < index);
            if again || !in_the_way(global, one, other) {
                continue;
            }
            let named = named.entry((one.kind, other.kind)).or_default();
            if named.len() < MAX_NAMED && named.insert((one.address, other.address)) {
                found.push(Clash {
                    setting: key(one),
                    other: key(other),
                    address: one.address,
                    other_address: other.address,
                });
            }
        }
    }
    found
}

/// Whether a socket for `[::]` takes connections over IPv4 as well.
fn one_for_both(global: &Global) -> bool {
    !global.tcp_listener.ipv6_only
}

fn in_the_way(global: &Global, a: &Listener, b: &Listener) -> bool {
    // With this on, a service may have two sockets for the same.
    !(a.kind == b.kind && global.tcp_listener.reuse_port)
        && overlap(a.address, b.address, one_for_both(global))
}

/// Whether two sockets cannot both take connections on these. With
/// `one_for_both`, one for every IPv6 address takes those over IPv4 as well.
fn overlap(a: SocketAddr, b: SocketAddr, one_for_both: bool) -> bool {
    // An IPv4 address can be written as an IPv6 one.
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    let covers = |all: IpAddr, other: IpAddr| {
        all.is_unspecified()
            && (all.is_ipv4() == other.is_ipv4() || (one_for_both && all.is_ipv6()))
    };
    // Port 0 stands for any that is free.
    a.port() != 0 && a.port() == b.port() && (x == y || covers(x, y) || covers(y, x))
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
        let mut global = local.config.global.clone();
        let is_set = setting(&mut global, kind).is_some();
        // A port that it has on one address may be somebody else's on others.
        let mut clash = |next: &[String]| {
            *setting(&mut global, kind) = Some(next.to_vec());
            conflict(&local.config.global, &global, &local.others_listening)
        };
        let next = match wanted {
            Wanted::Everywhere(port) => {
                let has = now.iter().any(|listener| listener.address.port() == port);
                let mut all = everywhere(local, kind, port, |_| true);
                // What it is without being set is only good for trying out;
                // what somebody chose is kept.
                if !is_set {
                    let old = as_now();
                    all.retain(|address| {
                        !old.contains(address) || address.ends_with(&format!(":{port}"))
                    });
                }
                let taken = taken(local, kind, port);
                let why = match clash(&all) {
                    Some(why) => Some(taken.unwrap_or(why)),
                    None => taken.filter(|_| !has),
                };
                match why {
                    Some(why) => {
                        plan.left_out.push(why);
                        as_now()
                    }
                    None => all,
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
                    let next = vec![format!("127.0.0.1:{port}")];
                    if clash(&next).is_some() || (!ours && taken(local, kind, port).is_some()) {
                        as_now()
                    } else {
                        next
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{TcpListenerConfig, bind_tcp_listener_with_config};

    /// What cannot be used together is what the system refuses, whichever of
    /// the two services is started first.
    #[tokio::test]
    async fn addresses_overlap_where_the_system_says_so() {
        let v6 = std::net::TcpListener::bind("[::1]:0").is_ok();
        let all = [
            "0.0.0.0",
            "127.0.0.1",
            "127.0.0.2",
            "[::]",
            "[::1]",
            "[::ffff:127.0.0.1]",
        ];
        for ipv6_only in [true, false] {
            let config = TcpListenerConfig {
                ipv6_only,
                ..TcpListenerConfig::default()
            };
            let usable = all.iter().filter(|it| {
                // One that is written as IPv6 needs a socket for both.
                (v6 || !it.starts_with('[')) && !(ipv6_only && it.contains("ffff"))
            });
            let usable = usable.collect::<Vec<_>>();
            for (a, b) in usable
                .iter()
                .flat_map(|a| usable.iter().map(move |b| (*a, *b)))
            {
                let mut attempt = 0;
                loop {
                    let first = bind_tcp_listener_with_config(&format!("{a}:0"), &config).unwrap();
                    let port = first.local_addr().unwrap().port();
                    let (a, b) = (format!("{a}:{port}"), format!("{b}:{port}"));
                    let both = bind_tcp_listener_with_config(&b, &config).is_ok();
                    let said = overlap(a.parse().unwrap(), b.parse().unwrap(), !ipv6_only);
                    if both != said {
                        break;
                    }
                    // Another test may have had the port on the other address.
                    attempt += 1;
                    assert!(
                        said || attempt < 20,
                        "{a} and {b}, only: {ipv6_only}, both: {both}"
                    );
                    assert!(!both, "{a} and {b} go together, only: {ipv6_only}");
                }
            }
        }
        let at = |address: &str| address.parse::<SocketAddr>().unwrap();
        assert!(!overlap(at("[::]:1"), at("0.0.0.0:2"), true));
        assert!(!overlap(at("[2001:db8::1]:1"), at("0.0.0.0:1"), true));
    }

    fn set(ipv6_only: bool, listeners: &[(&str, &[&str])]) -> Global {
        let text = "[global]\nmail_root = \"mail\"\ndb_path = \"rmail.db\"\n";
        let mut global = toml::from_str::<crate::config::Config>(text)
            .unwrap()
            .global;
        global.tcp_listener.ipv6_only = ipv6_only;
        for (kind, addresses) in listeners {
            let addresses = addresses.iter().map(ToString::to_string).collect();
            let at = match *kind {
                "admin" => &mut global.listeners.admin,
                kind => setting(&mut global, kind),
            };
            *at = Some(addresses);
        }
        global
    }

    #[test]
    fn one_socket_for_both_protocols_is_in_the_way_of_ipv4() {
        const AT: &str = "[::]:8081";
        let before = |only| set(only, &[("admin", &[AT]), ("webmail", &[])]);
        for (webmail, only, refused) in [
            ("127.0.0.1:8081", false, true),
            ("0.0.0.0:8081", false, true),
            ("10.0.0.1:8081", false, true),
            ("[::ffff:127.0.0.1]:8081", false, true),
            ("[::1]:8081", false, true),
            ("127.0.0.1:8082", false, false),
            ("127.0.0.1:8081", true, false),
            ("[::1]:8081", true, true),
        ] {
            let after = set(only, &[("admin", &[AT]), ("webmail", &[webmail])]);
            let found = conflict(&before(only), &after, &[]);
            assert_eq!(found.is_some(), refused, "{webmail} {only}: {found:?}");
            if let Some(why) = found {
                assert!(why.contains("this console is on [::]:8081 now"), "{why}");
                assert!(why.contains("webmail"), "{why}");
            }
        }
        // The other way round, and a single IPv6 address, which takes no more.
        for (admin, webmail, refused) in [
            ("127.0.0.1:8081", "[::]:8081", true),
            ("[::1]:8081", "127.0.0.1:8081", false),
            ("[2001:db8::1]:8081", "0.0.0.0:8081", false),
            ("[2001:db8::1]:8081", "[::]:8081", true),
            ("[::ffff:127.0.0.1]:8081", "127.0.0.1:8081", true),
        ] {
            let was = set(false, &[("admin", &[admin]), ("webmail", &[])]);
            let is = set(false, &[("admin", &[admin]), ("webmail", &[webmail])]);
            let found = conflict(&was, &is, &[]);
            assert_eq!(found.is_some(), refused, "{admin} {webmail}: {found:?}");
        }
    }

    #[test]
    fn listeners_in_each_others_way_are_named_with_their_settings() {
        let pairs = |global: &Global| {
            clashes(global)
                .into_iter()
                .map(|it| {
                    format!(
                        "{} {} {} {}",
                        it.setting, it.address, it.other, it.other_address
                    )
                })
                .collect::<Vec<_>>()
        };
        let both = set(
            false,
            &[("admin", &["[::]:443"]), ("webmail", &["0.0.0.0:443"])],
        );
        assert_eq!(
            pairs(&both),
            [
                "global.listeners.webmail 0.0.0.0:443 global.listeners.admin [::]:443",
                "global.listeners.admin [::]:443 global.listeners.webmail 0.0.0.0:443",
            ]
        );
        assert!(
            pairs(&set(
                true,
                &[("admin", &["[::]:443"]), ("webmail", &["0.0.0.0:443"])]
            ))
            .is_empty()
        );
        // Where a service listens without being told counts as well.
        assert!(!pairs(&set(true, &[("submission", &["127.0.0.1:2525"])])).is_empty());
        assert!(pairs(&set(false, &[])).is_empty());

        let mut own = set(false, &[("smtp", &["0.0.0.0:25", "[::]:25"])]);
        assert_eq!(
            pairs(&own),
            ["global.listeners.smtp 0.0.0.0:25 global.listeners.smtp [::]:25"]
        );
        own.tcp_listener.reuse_port = true;
        assert!(pairs(&own).is_empty());

        // Port 0 is any that is free.
        let free = set(
            true,
            &[("smtp", &["127.0.0.1:0"]), ("imap", &["127.0.0.1:0"])],
        );
        assert!(pairs(&free).is_empty());

        // An address given twice is named once, and the answer stays short
        // however many there are.
        let same = vec!["127.0.0.1:2525"; 1000];
        let many = pairs(&set(true, &[("smtp", &same), ("imap", &same)]));
        assert_eq!(many.len(), 4, "{many:?}");
        let ports = (0..1000)
            .map(|port| format!("127.0.0.1:{}", 20000 + port))
            .collect::<Vec<_>>();
        let ports = ports.iter().map(String::as_str).collect::<Vec<_>>();
        let many = pairs(&set(true, &[("smtp", &ports), ("imap", &ports)]));
        assert_eq!(many.len(), 2 * MAX_NAMED, "{many:?}");
    }

    /// The addresses stay as they are, and one of them takes more than before.
    #[test]
    fn changing_what_ipv6_addresses_take_is_looked_at_as_well() {
        let listeners: &[(&str, &[&str])] =
            &[("admin", &["[::]:8081"]), ("webmail", &["127.0.0.1:8081"])];
        let (apart, one) = (set(true, listeners), set(false, listeners));
        assert!(conflict(&apart, &one, &[]).unwrap().contains("console"));
        // It is no worse than it was, or better.
        assert_eq!(conflict(&one, &one, &[]), None);
        assert_eq!(conflict(&one, &apart, &[]), None);

        // A service with one socket for each cannot start either, unless the
        // system is told that it may.
        let listeners: &[(&str, &[&str])] = &[("smtp", &["0.0.0.0:25", "[::]:25"])];
        let (apart, mut one) = (set(true, listeners), set(false, listeners));
        let why = conflict(&apart, &one, &[]).unwrap();
        assert!(why.contains("smtpd cannot listen on"), "{why}");
        one.tcp_listener.reuse_port = true;
        assert_eq!(conflict(&apart, &one, &[]), None);

        // Nor beside another program.
        let listeners: &[(&str, &[&str])] = &[("smtp", &["[::]:25"])];
        let (apart, one) = (set(true, listeners), set(false, listeners));
        let other = ["127.0.0.1:25".parse().unwrap()];
        assert!(
            conflict(&apart, &one, &other)
                .unwrap()
                .contains("127.0.0.1:25")
        );
        assert_eq!(conflict(&one, &apart, &other), None);
    }
}
