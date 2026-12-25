//! The advice is followed here, step by step, on a server made for it: a check
//! that finds something has to be content afterwards, and nothing that worked
//! before may have stopped, not even between two steps.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use super::access::{Found, ServiceUser};
use super::chain::Chain;
use super::deadline::Deadline;
use super::local::{CertificateFile, Local};
use super::probe::{Answer, Probes};
use super::tests::*;
use super::{Check, Fix, Outcome, Report, evaluate};
use crate::backup_state;
use crate::config::Config;
use crate::discovery::{DnsRecord, MtaStsMode};
use crate::dnscheck::Lookup;
use crate::heartbeat::State;
use crate::test_support::{PRINTED_COMMANDS, Zone};

/// Run `line` in a shell. What only looks or needs a real server is not run
/// but returned as the shell takes it apart; the rest is run as it is.
fn shell(line: &str) -> Option<Vec<String>> {
    let shims = [
        "rmail_ctl",
        "rmail_queuectl",
        "systemctl",
        "journalctl",
        "usermod",
        "ss",
        "nc",
        "du",
        "ls",
        "timedatectl",
        "resolvectl",
    ]
    .map(|name| format!("{name}() {{ printf '%s\\0' {name} \"$@\"; }}\n"))
    .concat();
    let output = Command::new("sh")
        .arg("-euc")
        .arg(format!(
            "sudo() {{ if [ \"$1\" = -u ]; then shift 2; fi; \"$@\"; }}\n{shims}{line}"
        ))
        .output()
        .unwrap();
    assert!(output.status.success(), "{line}: {output:?}");
    let words = String::from_utf8(output.stdout).unwrap();
    let words = words
        .split_terminator('\0')
        .map(str::to_string)
        .collect::<Vec<_>>();
    (!words.is_empty()).then_some(words)
}

/// `words` with what differs from server to server replaced, as in
/// [`PRINTED_COMMANDS`].
fn form(words: &[String]) -> String {
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    match words.as_slice() {
        ["rmail_ctl", "settings", "set", _, _] => "rmail_ctl settings set KEY VALUE".into(),
        ["rmail_ctl", "dkim", "add", _, _] => "rmail_ctl dkim add DOMAIN SELECTOR".into(),
        ["rmail_ctl", "add-mailbox", account] => {
            assert!(account.contains('@') && !account.starts_with('-'));
            "rmail_ctl add-mailbox ACCOUNT".into()
        }
        ["rmail_ctl", "set-password", "--", account] => {
            assert!(account.contains('@'));
            "rmail_ctl set-password -- ACCOUNT".into()
        }
        [
            "rmail_ctl",
            "service",
            verb @ ("start" | "restart"),
            units @ ..,
        ] => {
            assert!(!units.is_empty() && units.len() % 2 == 0, "{units:?}");
            for unit in units.chunks(2) {
                assert_eq!(unit[0], "--unit");
                assert!(crate::settings::SERVICES.contains(&unit[1]), "{units:?}");
            }
            format!("rmail_ctl service {verb} --unit UNIT")
        }
        ["rmail_ctl", "service", "paths", folders @ ..] => {
            assert!(!folders.is_empty() && folders.len() % 2 == 0);
            assert!(
                folders
                    .chunks(2)
                    .all(|it| it[0] == "--allow" && it[1].starts_with('/'))
            );
            "rmail_ctl service paths --allow DIRECTORY".into()
        }
        _ => words.join(" "),
    }
}

/// Where the services take connections: over IPv4 or not, and whether from
/// elsewhere or from this machine, which one for everywhere does as well.
fn reachable(config: &Config) -> BTreeSet<(&'static str, bool, u16, bool)> {
    let both = !config.global.tcp_listener.ipv6_only;
    super::probe::listeners(&config.global)
        .into_iter()
        .flat_map(|listener| {
            let ip = listener.address.ip();
            let port = listener.address.port();
            let mut families = vec![ip.is_ipv4()];
            if ip.is_ipv6() && ip.is_unspecified() && both {
                families.push(true);
            }
            let mut places = Vec::new();
            for v4 in families {
                if !ip.is_loopback() {
                    places.push((listener.kind, v4, port, true));
                }
                if ip.is_loopback() || ip.is_unspecified() {
                    places.push((listener.kind, v4, port, false));
                }
            }
            places
        })
        .collect()
}

/// Really listen where `addresses` say, on other ports, as the services do:
/// one that cannot be had ends the whole service. Then connect over both
/// protocols wherever a wildcard should take that.
fn listen_for_real(addresses: &[String], config: &Config) {
    let tcp = &config.global.tcp_listener;
    let wanted = addresses
        .iter()
        .map(|address| address.parse::<SocketAddr>().unwrap())
        // An address this machine does not have.
        .filter(|address| address.ip().is_unspecified() || address.ip().is_loopback())
        .collect::<Vec<_>>();
    let ports = wanted.iter().map(SocketAddr::port).collect::<BTreeSet<_>>();
    'ports: for port in ports {
        let wanted = wanted.iter().filter(|it| it.port() == port);
        // Another test may take the port between two of the listeners.
        for attempt in 0.. {
            let mut held = Vec::new();
            let mut chosen = 0;
            let mut taken = None;
            for address in wanted.clone() {
                let address = SocketAddr::new(address.ip(), chosen);
                match crate::net::bind_tcp_listener_with_config(&address.to_string(), tcp) {
                    Ok(listener) => {
                        chosen = listener.local_addr().unwrap().port();
                        held.push(listener);
                    }
                    Err(error) => {
                        taken = Some(error);
                        break;
                    }
                }
            }
            if let Some(error) = taken {
                assert!(attempt < 20, "{addresses:?} do not go together: {error:#}");
                continue;
            }
            let open = |ip: IpAddr| match TcpStream::connect((ip, chosen)) {
                Ok(_) => true,
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => false,
                Err(error) => panic!("{error}"),
            };
            for address in wanted.clone().filter(|it| it.ip().is_unspecified()) {
                if address.is_ipv4() || !tcp.ipv6_only {
                    assert!(open(Ipv4Addr::LOCALHOST.into()), "{addresses:?}");
                }
                if address.is_ipv6() {
                    assert!(open(Ipv6Addr::LOCALHOST.into()), "{addresses:?}");
                }
            }
            continue 'ports;
        }
    }
}

/// A server that somebody follows the advice on.
struct Machine {
    server: Server,
    local: Local,
    probes: Probes,
    /// The user of the services, who is not root and in these groups.
    uid: u32,
    groups: Vec<u32>,
    /// The key of the certificate, where the scenario is about it.
    key: Option<std::path::PathBuf>,
    /// The settings the running services have read.
    running: BTreeMap<&'static str, Config>,
    printed: BTreeSet<String>,
}

impl Machine {
    /// The healthy server, with its settings where the commands find them.
    async fn new(settings: &[(&str, serde_json::Value)], ips: &[&str]) -> Self {
        let server = Server::set_up();
        let one_for_both = settings
            .iter()
            .any(|(key, value)| *key == "global.tcp_listener.ipv6_only" && *value == false);
        let everywhere = |port: u16| {
            if one_for_both {
                serde_json::json!([format!("[::]:{port}")])
            } else {
                serde_json::json!([format!("0.0.0.0:{port}"), format!("[::]:{port}")])
            }
        };
        server.set(&[
            ("global.listeners.smtp", everywhere(25)),
            ("global.listeners.smtps", everywhere(465)),
            ("global.listeners.imaps", everywhere(993)),
            ("global.listeners.webmail", everywhere(443)),
            ("global.enforce_dmarc", true.into()),
            ("security.rspamd_enabled", true.into()),
            ("security.submission_require_from_alignment", true.into()),
            (
                "security.submission_max_messages_per_user_per_day",
                500.into(),
            ),
            ("security.mta_sts_mode", "enforce".into()),
            ("acme.enabled", true.into()),
        ]);
        server.set(settings);
        let mut local = healthy();
        local.config = server.gather().config;
        local.config.global.web_admin_user = Some("admin".to_string());
        local.config.global.web_admin_password_hash = Some("$argon2id$".to_string());
        let zone = zone(&local).ips(HOST, ips);
        let mut probes = probed(&local, &zone).await;
        probes.host.addresses = Lookup::Found(ips.iter().map(|ip| ip.parse().unwrap()).collect());
        let running = crate::settings::SERVICES
            .iter()
            .map(|name| (*name, local.config.clone()))
            .collect();
        Self {
            server,
            local,
            probes,
            uid: 4242,
            groups: Vec::new(),
            key: None,
            running,
            printed: BTreeSet::new(),
        }
    }

    fn report(&self) -> Report {
        evaluate(&self.local, Some(&self.probes))
    }

    fn check(&self, id: &str) -> Check {
        self.report()
            .checks
            .into_iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("{id} was not checked"))
    }

    /// Follow what `id` says, and see that nothing gets worse on the way.
    fn follow(&mut self, id: &str) -> Fix {
        let check = self.check(id);
        let fix = check
            .fix
            .clone()
            .unwrap_or_else(|| panic!("nothing to do: {check:?}"));
        let before = reachable(&self.local.config);
        for command in &fix.commands {
            self.printed.insert(command.clone());
            // Somebody else may look at any moment, so after each step.
            for step in command.split(" && ") {
                if let Some(words) = shell(step) {
                    self.act(&words);
                }
                self.key_can_be_read(step);
            }
            let now = reachable(&self.local.config);
            assert!(
                now.is_superset(&before),
                "{command}: {before:?} became {now:?}"
            );
        }
        fix
    }

    fn key_can_be_read(&self, after: &str) {
        let Some(key) = &self.key else { return };
        let meta = std::fs::metadata(key).unwrap();
        let allowed = if meta.uid() == self.uid {
            meta.mode() & 0o400
        } else if self.groups.contains(&meta.gid()) {
            meta.mode() & 0o040
        } else {
            meta.mode() & 0o004
        };
        assert!(allowed != 0, "the services lost the key: {after}");
    }

    fn act(&mut self, words: &[String]) {
        let words = words.iter().map(String::as_str).collect::<Vec<_>>();
        let form = form(&words.iter().map(|it| it.to_string()).collect::<Vec<_>>());
        if words[0].starts_with("rmail") {
            assert!(PRINTED_COMMANDS.contains(&form.as_str()), "{form}");
        }
        match words.as_slice() {
            ["rmail_ctl", "settings", "set", key, value] => {
                // As `rmail_ctl` takes it.
                let value = serde_json::from_str(value).unwrap_or_else(|_| (*value).into());
                self.server.set(&[(key, value)]);
                let admin = self.local.config.global.web_admin_user.clone();
                let hash = self.local.config.global.web_admin_password_hash.clone();
                self.local.config = self.server.gather().config;
                self.local.config.global.web_admin_user = admin;
                self.local.config.global.web_admin_password_hash = hash;
            }
            ["rmail_ctl", "service", verb, units @ ..] if *verb != "paths" => {
                for unit in units.chunks(2) {
                    self.start(unit[1]);
                }
            }
            ["rmail_ctl", "service", "paths", ..] => {
                let services = self.local.services.as_mut().unwrap();
                for service in services {
                    service.read_only = Some(Vec::new());
                }
            }
            ["rmail_ctl", "acme", "issue"] => self.request_certificate(),
            ["rmail_ctl", "acme", "issue", "--test"] => {}
            ["rmail_ctl", "dkim", "add", domain, selector] => {
                let algorithm = crate::dkim::Algorithm::Ed25519;
                crate::dkim::add_key(&self.server.db(), domain, selector, algorithm, None).unwrap();
                self.local.domains = self.server.gather().domains;
            }
            ["rmail_ctl", "add-mailbox", account]
            | ["rmail_ctl", "set-password", "--", account] => {
                assert!(
                    crate::domain::canonicalize_domain(account.rsplit_once('@').unwrap().1).is_ok()
                );
            }
            ["systemctl", "enable", "--now", "rmail_backup.timer"] => {
                self.local.backups.as_mut().unwrap().nightly = true;
            }
            ["systemctl", "start", "rmail_backup.service"] => {
                let done = Some(backup_state::Outcome {
                    place: "/var/backups/rmail".to_string(),
                    last_success: Some(NOW),
                    last_failure: None,
                    ..Default::default()
                });
                let backups = self.local.backups.as_mut().unwrap();
                backups.local = done.clone();
                backups.offsite = done;
            }
            ["usermod", "-aG", group, user] => {
                panic!("{user} is put in {group}, which access.rs has a test for");
            }
            ["rmail_ctl", "setup-code" | "backup", ..]
            | ["rmail_queuectl", ..]
            | ["journalctl", "-u", _, "-n", "50"]
            | ["ss" | "nc" | "du" | "ls" | "timedatectl" | "resolvectl", ..] => {}
            other => panic!("{other:?} is not known here"),
        }
    }

    /// The service reads its settings and the certificate, and has its ports.
    fn start(&mut self, name: &str) {
        let config = self.local.config.clone();
        let listeners = super::probe::listeners(&config.global)
            .into_iter()
            .filter(|listener| listener.service == name)
            .collect::<Vec<_>>();
        for kind in listeners.iter().map(|it| it.kind).collect::<BTreeSet<_>>() {
            let addresses = listeners
                .iter()
                .filter(|listener| listener.kind == kind)
                .map(|listener| listener.address.to_string())
                .collect::<Vec<_>>();
            // Another service that has yet to be restarted is as bad.
            let held = self.local.still_listening.iter().filter(|_| {
                let services = self.local.services.as_ref().unwrap();
                services
                    .iter()
                    .any(|it| it.name != name && !it.pending.is_empty())
            });
            for taken in self.local.others_listening.iter().chain(held) {
                assert!(
                    !addresses.contains(&taken.to_string()),
                    "{name} ends, as {taken} is taken"
                );
            }
            if self.local.ipv6 {
                listen_for_real(&addresses, &config);
            } else {
                assert!(
                    !addresses.iter().any(|it| it.starts_with('[')),
                    "{addresses:?}"
                );
            }
        }
        let answers = &mut self.probes.ports.listeners;
        answers.retain(|(listener, _)| listener.service != name);
        let der = &self.local.certificate.der;
        answers.extend(
            listeners
                .into_iter()
                .map(|listener| (listener, Answer::Fine(Some(encrypted(der))))),
        );
        let services = self.local.services.as_mut().unwrap();
        let service = services.iter_mut().find(|it| it.name == name).unwrap();
        service.state = State::Running;
        service.pending = Vec::new();
        service.outdated = false;
        self.running.insert(service.name, config);
        // It holds the ports it was told to, and no others.
        self.local.still_listening.clear();
    }

    /// What the authority asks for before it issues a certificate, and that
    /// the new one is good for all the old one was.
    fn request_certificate(&mut self) {
        let config = &self.local.config;
        assert!(config.acme.enabled);
        if config.acme.challenge == crate::config::AcmeChallenge::Http01 {
            let open = reachable(&self.running["web"]);
            for ip in self.probes.host.public_addresses() {
                assert!(
                    open.contains(&("http", ip.is_ipv4(), 80, true)),
                    "the authority does not get through to {ip}"
                );
            }
        }
        let names = crate::acme::certificate_names(config).unwrap();
        let CertificateFile::Installed(new) = healthy().certificate.file else {
            panic!("the sample has a certificate");
        };
        if let CertificateFile::Installed(old) = &self.local.certificate.file
            && !old.self_signed
        {
            for name in old.names.iter().filter(|name| !name.starts_with("*.")) {
                assert!(names.contains(name), "{name} is no longer in {names:?}");
            }
        }
        self.local.certificate = healthy().certificate;
        self.local.certificate.file =
            CertificateFile::Installed(crate::acme::cert::CertificateInfo { names, ..new });
        self.local.renewal = healthy().renewal;
        for (_, answer) in &mut self.probes.ports.listeners {
            *answer = Answer::Fine(Some(encrypted(&self.local.certificate.der)));
        }
    }
}

fn my_groups() -> Vec<u32> {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    crate::privileges::user(uid).map_or_else(Vec::new, |(_, groups)| groups)
}

fn me() -> ServiceUser {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let name = crate::privileges::user(uid).map_or_else(|| uid.to_string(), |(name, _)| name);
    ServiceUser::made(uid, &name, &[])
}

/// IPv6 can be off on the machine the tests run on.
fn has_ipv6() -> bool {
    std::net::TcpListener::bind("[::1]:0").is_ok()
}

const IP6: &str = "2606:2800:21f:cb07::1";

#[tokio::test]
async fn listeners_are_opened_for_everyone_and_closed_for_nobody() {
    let kinds = [
        ("smtp", "listener_smtp", 25_u16),
        ("smtps", "listener_submission", 465),
        ("imaps", "listener_imap", 993),
        ("webmail", "listener_web", 443),
    ];
    let starts: &[&[&str]] = &[
        &["127.0.0.1:PORT"],
        &["127.0.0.1:PORT", "[::1]:PORT"],
        &["0.0.0.0:PORT"],
        &["[::]:PORT"],
        &["93.184.215.14:PORT"],
        &["[2606:2800:21f:cb07::1]:PORT"],
        &["0.0.0.0:2525", "[::]:PORT"],
        &["127.0.0.1:2525", "[::1]:2525"],
        &["0.0.0.0:PORT", "[::]:PORT"],
    ];
    let mut followed = 0;
    for (kind, id, port) in kinds {
        for start in starts {
            for (ipv6_only, ipv6, ips) in [
                (true, true, &[IP][..]),
                (true, true, &[IP, IP6][..]),
                (false, true, &[IP, IP6][..]),
                (true, false, &[IP][..]),
            ] {
                let addresses = start
                    .iter()
                    .map(|address| address.replace("PORT", &port.to_string()))
                    .collect::<Vec<_>>();
                let v6 = addresses.iter().any(|address| address.starts_with('['));
                // Neither starts.
                let clash = !ipv6_only
                    && addresses.contains(&format!("0.0.0.0:{port}"))
                    && addresses.contains(&format!("[::]:{port}"));
                if (ipv6 && !has_ipv6()) || (!ipv6 && v6) || clash {
                    continue;
                }
                let key = format!("global.listeners.{kind}");
                let keys = kinds.map(|(kind, _, port)| (format!("global.listeners.{kind}"), port));
                let mut settings = vec![("global.tcp_listener.ipv6_only", ipv6_only.into())];
                if !ipv6 {
                    settings.extend(keys.iter().map(|(key, port)| {
                        (key.as_str(), serde_json::json!([format!("0.0.0.0:{port}")]))
                    }));
                }
                settings.push((&key, serde_json::json!(addresses)));
                let mut machine = Machine::new(&settings, ips).await;
                machine.local.ipv6 = ipv6;
                machine.local.inbound = Ok(None);
                let what = format!("{key} = {addresses:?}, only: {ipv6_only}, DNS: {ips:?}");
                let check = machine.check(id);
                // What is announced and served by nobody is always said.
                let open = reachable(&machine.local.config);
                let missing = ips.iter().any(|ip| {
                    let v4 = !ip.contains(':');
                    !open.iter().any(|it| it.0 == kind && it.1 == v4 && it.3)
                });
                if check.result == Outcome::Ok {
                    // The web may be meant for this machine only.
                    let local = open.iter().all(|it| it.0 != kind || !it.3);
                    assert!(!missing || (kind == "webmail" && local), "{what}");
                    continue;
                }
                machine.follow(id);
                followed += 1;
                assert_eq!(machine.check(id).result, Outcome::Ok, "{what}");
                let now = reachable(&machine.local.config);
                for ip in ips {
                    let v4 = !ip.contains(':');
                    assert!(
                        now.iter().any(|it| it.0 == kind && it.1 == v4 && it.3),
                        "{what}"
                    );
                }
            }
        }
    }
    assert!(followed > 30, "{followed}");

    // DNS gives an address of a kind that this machine does not have.
    let mut machine = Machine::new(
        &[("global.listeners.smtp", serde_json::json!(["0.0.0.0:25"]))],
        &[IP, IP6],
    )
    .await;
    machine.local.ipv6 = false;
    let check = machine.check("listener_smtp");
    assert_eq!(check.result, Outcome::Warning);
    let fix = check.fix.unwrap();
    assert!(
        fix.commands.is_empty() && fix.text.contains("AAAA"),
        "{fix:?}"
    );

    // A web server or another mail server has the port: listening there as
    // well would end the service.
    let mut machine = Machine::new(
        &[(
            "global.listeners.smtp",
            serde_json::json!(["127.0.0.1:2525"]),
        )],
        &[IP],
    )
    .await;
    machine.local.inbound = Ok(None);
    machine.local.others_listening = vec!["0.0.0.0:25".parse().unwrap()];
    let fix = machine.follow("listener_smtp");
    assert_eq!(fix.commands, ["sudo ss -ltnp 'sport = :25'"]);

    // One of rMail's own that was not restarted since its address was
    // changed: nobody has to be found. Another service is restarted first.
    for holds in ["smtpd", "webmail"] {
        let mut machine = Machine::new(
            &[(
                "global.listeners.smtp",
                serde_json::json!(["127.0.0.1:2525"]),
            )],
            &[IP],
        )
        .await;
        machine.local.ipv6 = has_ipv6();
        machine.local.inbound = Ok(None);
        machine.local.still_listening = vec!["0.0.0.0:25".parse().unwrap()];
        let services = machine.local.services.as_mut().unwrap();
        let service = services.iter_mut().find(|it| it.name == holds).unwrap();
        service.pending = vec!["global.listeners".into()];
        let fix = machine.follow("listener_smtp");
        if holds == "smtpd" {
            // It has the port until the moment it takes it again.
            assert_eq!(fix.commands.len(), 2, "{fix:?}");
        } else {
            assert_eq!(
                fix.commands[0],
                "sudo rmail_ctl service restart --unit webmail"
            );
            assert_eq!(fix.commands.len(), 3, "{fix:?}");
        }
        assert!(!fix.text.contains("Something else"), "{fix:?}");
        assert_eq!(machine.check("listener_smtp").result, Outcome::Ok);
    }
}

/// The key as somebody has it, and its group: `true` for one of the user of
/// the services.
#[tokio::test]
async fn the_services_can_read_the_key_at_every_step() {
    let mine = my_groups();
    for mode in [0o644, 0o604, 0o444, 0o666, 0o755] {
        for (owner, in_group) in [(true, false), (false, true), (false, false)] {
            let mut machine = Machine::new(&[], &[IP]).await;
            let key = machine.server.dir.path().join("the key.pem");
            std::fs::write(&key, "key").unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            let meta = std::fs::metadata(&key).unwrap();
            if owner {
                machine.uid = meta.uid();
            }
            // One the file can really be given to, where there is another.
            let group = mine.iter().copied().find(|gid| *gid != meta.gid());
            machine.groups = match group {
                _ if in_group => vec![meta.gid()],
                Some(group) => vec![group],
                None => continue,
            };
            let gid = machine.groups[0];
            let name = crate::privileges::group_name(gid);
            machine.local.user = Ok(ServiceUser::made(machine.uid, "rmail", &[(gid, &name)]));
            let certificate = &mut machine.local.certificate;
            certificate.key_path = key.clone();
            certificate.key_exposed = true;
            certificate.key_files = Found::among(&[]);
            certificate.key_files.add(&key);
            certificate
                .key_files
                .open_above(&machine.server.dir.path().canonicalize().unwrap());
            machine.key = Some(key.clone());
            if in_group && mode & 0o040 == 0 {
                // Then it could not be read to begin with.
                continue;
            }
            machine.key_can_be_read("before");
            machine.follow("certificate_key");
            let mode = std::fs::metadata(&key).unwrap().mode();
            assert_eq!(mode & 0o007, 0, "{mode:o}");
        }
    }

    // A group that is there for this, as Debian has it.
    let mut machine = Machine::new(&[], &[IP]).await;
    machine.local.certificate.key_exposed = true;
    let of_group = |gid| Found::made(&[("/etc/rmail/key.pem", 0, gid, 0o644, false)]);
    machine.local.certificate.key_files = of_group(42);
    let commands = machine.check("certificate_key").fix.unwrap().commands;
    // One line, because the last step without the others would be the end of
    // the services.
    assert_eq!(
        commands,
        [
            "sudo chmod g+r /etc/rmail/key.pem && sudo usermod -aG ssl-cert rmail && \
             sudo rmail_ctl service restart --unit smtpd --unit imapd --unit web --unit webmail && \
             sudo chmod o-rwx /etc/rmail/key.pem"
        ]
    );
    // Being in any other group may let the services in on much more.
    machine.local.certificate.key_files = of_group(50);
    let fix = machine.check("certificate_key").fix.unwrap();
    assert!(!fix.commands.iter().any(|it| it.contains("usermod")));
    assert!(fix.text.contains("staff"));
    // Whoever else reads it as "everybody" is spoken of as well.
    assert!(fix.text.contains("Another program that uses the key"));
}

/// Everything there is to see of `path` and what is in it, and when that was
/// last changed.
fn seen(path: &Path) -> Vec<(u32, u32, u32, i64, i64)> {
    let mut paths = vec![path.to_path_buf()];
    paths.extend(
        std::fs::read_dir(path)
            .unwrap()
            .map(|it| it.unwrap().path()),
    );
    paths.sort();
    let meta = paths
        .iter()
        .map(|it| std::fs::symlink_metadata(it).unwrap());
    meta.map(|it| (it.mode(), it.uid(), it.gid(), it.ctime(), it.ctime_nsec()))
        .collect()
}

/// The services can write in the mail folder. If somebody has taken one over,
/// what the check saw there is something else when the command is run. The
/// directory of the test stands for the folder of root's that all is in, and
/// `system` for what is none of rMail's.
#[tokio::test]
async fn a_folder_that_is_swapped_after_the_check_leads_nowhere() {
    for planted_before in [false, true] {
        let mut machine = Machine::new(&[], &[IP]).await;
        let top = machine.server.dir.path().canonicalize().unwrap();
        let (mail, db) = (top.join("mail"), machine.server.db());
        assert_eq!(mail, machine.server.mail_root().canonicalize().unwrap());
        let system = top.join("system");
        std::fs::create_dir(&system).unwrap();
        std::fs::write(system.join("passwords"), "secret").unwrap();
        let domain = mail.join("example.com");
        let alice = domain.join("alice");
        std::fs::create_dir_all(&alice).unwrap();
        std::fs::write(alice.join("1.eml"), "mail").unwrap();
        let open = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for path in [&mail, &system, &domain, &alice] {
            open(path, 0o755);
        }
        open(&system.join("passwords"), 0o644);

        let strike = || {
            let link = |place: &Path, target: &Path| {
                let aside = place.with_extension("aside");
                if std::fs::symlink_metadata(place).is_ok() && !aside.exists() {
                    std::fs::rename(place, &aside).unwrap();
                }
                let _ = std::fs::remove_file(place);
                std::os::unix::fs::symlink(target, place).unwrap();
            };
            if !domain.is_symlink() {
                link(&alice, &system);
            }
            link(&domain, &system);
            let second = mail.join("second name");
            if !second.exists() {
                std::fs::hard_link(system.join("passwords"), second).unwrap();
            }
        };
        if planted_before {
            strike();
        }
        // Nothing below the test's folder may be root's, as whoever runs the
        // tests may be.
        if crate::privileges::is_root() {
            let given = Command::new("chown")
                .args(["-R", "-h", "4321"])
                .arg(&top)
                .output();
            if !given.is_ok_and(|output| output.status.success()) {
                eprintln!("left out: this root cannot give files to anybody");
                return;
            }
        }

        // All of it belongs to somebody else than the services, whose name is
        // one that a test may give files to.
        let mut user = me();
        (user.uid, user.groups) = (user.uid + 1, Vec::new());
        let mut files = super::local::files(&mail, &db, Some(&user), &Deadline::far()).unwrap();
        files.found.open_above(&top);
        machine.local.user = Ok(user);
        machine.local.config.global.mail_root = mail.display().to_string();
        machine.local.config.global.db_path = db.display().to_string();
        machine.local.files = Ok(files);

        let fix = machine.check("data_permissions").fix.unwrap();
        let [command] = &fix.commands[..] else {
            panic!("{fix:?}");
        };
        assert!(
            command.contains(&format!(" {}", mail.display())),
            "{command}"
        );
        for name in ["example.com", "system", "second", " -R"] {
            assert!(!command.contains(name), "{command}");
        }
        if planted_before {
            let told = format!("{} leads to {}", domain.display(), system.display());
            assert!(fix.text.contains(&told), "{fix:?}");
            assert!(fix.text.contains("second name"), "{fix:?}");
        } else {
            let told = format!("Others than root can change what is in {}", mail.display());
            assert!(fix.text.contains(&told), "{fix:?}");
        }

        if !planted_before {
            // It would have led there.
            strike();
        }
        let before = seen(&system);
        for step in command.split(" && ") {
            strike();
            shell(step);
        }
        assert_eq!(seen(&system), before, "{command}");
        shell(&format!("chmod o-rwx '{}'", domain.display()));
        assert_ne!(seen(&system), before);
    }
}

/// Where root alone has had its hands on all of it, that is given at once.
#[tokio::test]
async fn a_copy_that_lost_its_owners_can_be_given_as_a_whole() {
    let mut machine = Machine::new(&[], &[IP]).await;
    let top = machine.server.dir.path().canonicalize().unwrap();
    let mail = top.join("mail");
    let alice = mail.join("example.com/alice");
    std::fs::create_dir_all(&alice).unwrap();
    std::fs::write(alice.join("1.eml"), "mail").unwrap();
    std::os::unix::fs::symlink("/usr", alice.join("link")).unwrap();
    for (path, mode) in [(alice.join("1.eml"), 0o044), (alice.clone(), 0o555)] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let mut user = me();
    (user.uid, user.groups) = (user.uid + 1, Vec::new());
    let mut files =
        super::local::files(&mail, &machine.server.db(), Some(&user), &Deadline::far()).unwrap();
    files.found.open_above(&mail);
    files.found.all_roots(&mail);
    machine.local.user = Ok(user);
    machine.local.config.global.mail_root = mail.display().to_string();
    machine.local.config.global.db_path = machine.server.db().display().to_string();
    machine.local.files = Ok(files);
    let fix = machine.follow("data_permissions");
    let given = format!("sudo chown -R -h {} {}", me().name, mail.display());
    assert!(fix.commands[0].contains(&given), "{fix:?}");
    for (path, wanted) in [(alice.join("1.eml"), 0o600), (alice, 0o700)] {
        let mode = std::fs::metadata(&path).unwrap().mode();
        assert_eq!(mode & 0o700, wanted, "{}", path.display());
    }
}

type Change = fn(&mut Machine);

/// Everything else that has a command, and whether following it is enough for
/// the check; some only show where to look.
const OTHERS: &[(&str, bool, Change)] = &[
    ("services", true, |it| {
        let services = it.local.services.as_mut().unwrap();
        for service in services {
            service.state = match service.name {
                "outbound" => State::Unknown,
                _ => State::Stopped,
            };
        }
    }),
    ("listener_imap", true, |it| {
        for (listener, answer) in &mut it.probes.ports.listeners {
            if listener.kind == "imaps" {
                *answer = Answer::Wrong("it hung up".into());
            }
        }
    }),
    ("inbound_reachable", false, |it| it.local.inbound = Ok(None)),
    ("backup", true, |it| {
        it.local.backups.as_mut().unwrap().nightly = false;
    }),
    ("service_write_access", true, |it| {
        it.local.services.as_mut().unwrap()[0].read_only = Some(vec!["/srv/my mail".into()]);
    }),
    ("restart_pending", true, |it| {
        it.local.services.as_mut().unwrap()[0].pending = vec!["global.hostname".into()];
    }),
    ("version", true, |it| {
        it.local.services.as_mut().unwrap()[0].outdated = true;
    }),
    ("certificate_in_use", true, |it| {
        for (_, answer) in &mut it.probes.ports.listeners {
            *answer = Answer::Fine(Some(encrypted(b"the last one")));
        }
    }),
    ("certificate", false, |it| {
        if let CertificateFile::Installed(info) = &mut it.local.certificate.file {
            info.not_before = NOW + DAY;
        }
    }),
    ("certificate_key", false, |it| {
        it.local.certificate.key_error = Some("they do not match".into());
    }),
    ("certificate_renewal", false, |it| {
        it.local.renewal.as_mut().unwrap().failures = 3;
    }),
    ("dns_resolver", false, |it| {
        it.probes.host.addresses = Lookup::Failed("refused".into());
        it.probes.domains.clear();
    }),
    ("admin_two_factor", false, |it| {
        it.local.config.global.web_admin_user = None;
    }),
    ("password_storage", false, |it| {
        it.local.accounts.as_mut().unwrap().weak = vec!["o'hara@example.com".into()];
    }),
    ("password_storage", false, |it| {
        it.local.accounts.as_mut().unwrap().unusable = vec!["old@example.com".into()];
    }),
    ("backup", true, |it| {
        let backups = it.local.backups.as_mut().unwrap();
        (backups.local, backups.nightly) = (None, false);
    }),
    ("backup", true, |it| {
        let backups = it.local.backups.as_mut().unwrap();
        backups.local.as_mut().unwrap().last_success = Some(NOW - 30 * DAY);
    }),
    ("disk_space", false, |it| {
        it.local.disks[0].as_mut().unwrap().free = 0;
    }),
    ("queue", false, |it| {
        let queue = it.local.queue.as_mut().unwrap();
        (queue.waiting, queue.retrying) = (3, 3);
        queue.oldest = Some(NOW - 5 * DAY);
    }),
    ("queue", false, |it| {
        let queue = it.local.queue.as_mut().unwrap();
        (queue.waiting, queue.oldest) = (300, Some(NOW - 5 * DAY));
    }),
    ("queue", false, |it| {
        it.local.queue.as_mut().unwrap().failed = 2;
    }),
];

#[tokio::test]
async fn every_command_is_one_that_works() {
    let mut printed = BTreeSet::new();
    for (id, satisfied, change) in OTHERS {
        let mut machine = Machine::new(&[], &[IP]).await;
        change(&mut machine);
        assert_ne!(machine.check(id).result, Outcome::Ok, "{id}");
        machine.follow(id);
        if *satisfied {
            let still = machine.report().checks.into_iter().find(|it| it.id == *id);
            assert!(
                still
                    .as_ref()
                    .is_none_or(|check| check.result == Outcome::Ok),
                "{still:?}"
            );
        }
        printed.append(&mut machine.printed);
    }

    // Those that change settings, with the ones they are for.
    let settings: &[(&str, &[(&str, serde_json::Value)])] = &[
        (
            "dmarc_enforcement",
            &[("global.enforce_dmarc", false.into())],
        ),
        (
            "sender_alignment",
            &[("security.submission_require_from_alignment", false.into())],
        ),
        (
            "sending_limits",
            &[(
                "security.submission_max_messages_per_user_per_day",
                0.into(),
            )],
        ),
        ("mta_sts", &[("security.mta_sts_mode", "none".into())]),
        (
            "plaintext_sign_in",
            &[("global.tls.web_http_only", true.into())],
        ),
        (
            "host_name",
            &[
                ("global.hostname", "mailserver".into()),
                ("acme.enabled", false.into()),
            ],
        ),
        (
            "backup_offsite",
            &[
                ("backup_upload.target", "sftp".into()),
                ("backup_upload.sftp_host", "backup.example.net".into()),
                ("backup_upload.sftp_user", "rmail".into()),
                (
                    "backup_upload.sftp_key_path",
                    "/etc/rmail/backup_key".into(),
                ),
                ("backup_upload.sftp_path", "rmail".into()),
            ],
        ),
    ];
    for (id, settings) in settings {
        let mut machine = Machine::new(settings, &[IP]).await;
        if *id == "backup_offsite" {
            let backups = machine.local.backups.as_mut().unwrap();
            backups.offsite.as_mut().unwrap().last_success = Some(NOW - 30 * DAY);
        }
        let used = 1234;
        machine.local.busiest_day = used;
        assert_ne!(machine.check(id).result, Outcome::Ok, "{id}");
        machine.follow(id);
        if *id != "mta_sts" {
            assert_eq!(machine.check(id).result, Outcome::Ok, "{id}");
        }
        let limit = machine
            .local
            .config
            .security
            .submission_max_messages_per_user_per_day;
        assert!(
            *id != "sending_limits" || limit >= 2 * used as usize,
            "{limit}"
        );
        printed.append(&mut machine.printed);
    }

    // The policy is in testing.
    let mut machine = Machine::new(&[("security.mta_sts_mode", "testing".into())], &[IP]).await;
    let policy = crate::discovery::mta_sts_policy(MtaStsMode::Testing, HOST, 604_800).unwrap();
    let probe = machine.probes.domains.get_mut(DOMAIN).unwrap();
    probe.policy = Some(super::probe::Policy::Served(policy));
    let id = "mta_sts:example.com";
    machine.follow(id);
    printed.append(&mut machine.printed);
    // Enforced, it would leave out the other server.
    let probe = machine.probes.domains.get_mut(DOMAIN).unwrap();
    let mx = probe.records.iter_mut().find(|it| it.kind == "MX").unwrap();
    mx.published.push("20 backup.example.net.".into());
    machine.local.config.security.mta_sts_mode = MtaStsMode::Testing;
    let fix = machine.check(id).fix.unwrap();
    assert!(fix.commands.is_empty(), "{fix:?}");
    machine
        .server
        .set(&[("security.mta_sts_mode", "enforce".into())]);
    machine.local.config = machine.server.gather().config;
    assert_eq!(machine.check(id).result, Outcome::Advice);
    machine.follow(id);
    let mode = machine.local.config.security.mta_sts_mode;
    assert_eq!(mode, MtaStsMode::Testing);

    // No key, and no domain at all.
    let mut machine = Machine::new(&[], &[IP]).await;
    machine.server.sql("DELETE FROM dkim_keys");
    machine.local.domains.as_mut().unwrap()[0].dkim_keys = 0;
    machine.follow("dkim:example.com");
    assert_eq!(machine.local.domains.as_ref().unwrap()[0].dkim_keys, 1);
    printed.append(&mut machine.printed);
    machine.local.domains = Ok(Vec::new());
    machine.follow("domains");
    printed.append(&mut machine.printed);

    printed.append(&mut certificates_are_requested_so_that_they_come().await);

    for (setting, address) in [
        ("smtp", "127.0.0.1:2525"),
        ("smtps", "127.0.0.1:465"),
        ("imaps", "127.0.0.1:993"),
    ] {
        let key = format!("global.listeners.{setting}");
        let settings = [(key.as_str(), serde_json::json!([address]))];
        let mut machine = Machine::new(&settings, &[IP]).await;
        machine.local.inbound = Ok(None);
        machine.local.ipv6 = has_ipv6();
        let id = match setting {
            "smtp" => "listener_smtp",
            "smtps" => "listener_submission",
            _ => "listener_imap",
        };
        machine.follow(id);
        printed.append(&mut machine.printed);
        machine.local.config.global.listeners.smtp = Some(vec![address.into()]);
        machine.local.others_listening = vec!["0.0.0.0:25".parse().unwrap()];
        machine.follow("listener_smtp");
        printed.append(&mut machine.printed);
    }
    // The commands that change whose files are have tests in access.rs, and
    // are made nowhere else.
    let printed = printed
        .iter()
        .flat_map(|command| command.split(" && "))
        .collect::<BTreeSet<_>>();

    // Nothing can be printed that was not followed: every command that the
    // rules begin somewhere is among them, and so is each setting.
    let rules = [include_str!("server.rs"), include_str!("domains.rs")].concat();
    for command in ["chown", "chgrp", "chmod", "usermod"] {
        assert!(!rules.contains(&format!("sudo {command}")), "{command}");
    }
    let mut begun = 0;
    for start in ["\"sudo ", "\"nc ", "\"timedatectl", "\"resolvectl"] {
        for (at, _) in rules.match_indices(start) {
            let text = &rules[at + 1..];
            let text = &text[..text.find(['{', '"']).unwrap()];
            assert!(
                printed.iter().any(|command| command.starts_with(text)),
                "no test follows {text:?}"
            );
            begun += 1;
        }
    }
    assert!(begun > 35, "{begun}");
    for (at, _) in rules
        .match_indices(" set(\"")
        .chain(rules.match_indices("(set(\""))
    {
        let text = &rules[at + 6..];
        let start = format!(
            "sudo rmail_ctl settings set {} ",
            &text[..text.find('"').unwrap()]
        );
        assert!(
            printed.iter().any(|command| command.starts_with(&start)),
            "no test follows {start:?}"
        );
    }
    let forms = printed
        .iter()
        .filter(|command| command.starts_with("sudo rmail_"))
        .map(|command| form(&shell(command).unwrap()))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        forms.iter().map(String::as_str).collect::<Vec<_>>(),
        PRINTED_COMMANDS
    );
}

/// Port 80 has to be open for the authority, whatever the server has now, and
/// the names of the last certificate stay in the next.
async fn certificates_are_requested_so_that_they_come() -> BTreeSet<String> {
    let mut printed = BTreeSet::new();
    let settings: &[&[(&str, serde_json::Value)]] = &[
        &[("acme.enabled", false.into())],
        &[],
        &[(
            "global.listeners.http",
            serde_json::json!(["0.0.0.0:80", "[::]:80"]),
        )],
        &[("global.listeners.http", serde_json::json!(["127.0.0.1:80"]))],
        &[("global.listeners.http", serde_json::json!(["0.0.0.0:8080"]))],
        &[
            ("acme.enabled", false.into()),
            ("acme.challenge", "dns-01".into()),
            ("acme.dns.provider", "desec".into()),
            ("acme.dns.api_token", "token".into()),
        ],
    ];
    let changes: &[Change] = &[
        |it| {
            it.local.certificate.file = CertificateFile::None;
        },
        |it| {
            if let CertificateFile::Installed(info) = &mut it.local.certificate.file {
                info.not_after = NOW - DAY;
                info.names = vec![
                    "www.example.com".into(),
                    HOST.into(),
                    "*.example.com".into(),
                    "not a name".into(),
                ];
                info.names.truncate(3);
            }
        },
        |it| {
            if let CertificateFile::Installed(info) = &mut it.local.certificate.file {
                info.self_signed = true;
                info.names = vec!["localhost".into()];
            }
        },
    ];
    for settings in settings {
        for change in changes {
            let mut machine = Machine::new(settings, &[IP]).await;
            machine.local.ipv6 = has_ipv6();
            change(&mut machine);
            machine.follow("certificate");
            assert_eq!(machine.check("certificate").result, Outcome::Ok);
            printed.append(&mut machine.printed);

            // With another program there, nothing is said that cannot work.
            let mut machine = Machine::new(settings, &[IP]).await;
            change(&mut machine);
            machine.local.others_listening = vec!["0.0.0.0:80".parse().unwrap()];
            let fix = machine.check("certificate").fix.unwrap();
            let opens = fix.commands.iter().any(|it| it.contains("0.0.0.0:80\""));
            assert!(!opens, "{fix:?}");
        }
    }
    // One whose chain is broken is requested anew, where rMail does that.
    let open = [("global.listeners.http", serde_json::json!(["0.0.0.0:80"]))];
    let mut machine = Machine::new(&open, &[IP]).await;
    machine.local.certificate.chain = Chain::Missing {
        issuer: "R1".into(),
    };
    assert_eq!(machine.check("certificate").result, Outcome::Problem);
    machine.follow("certificate");
    assert_eq!(machine.check("certificate").result, Outcome::Ok);
    printed.append(&mut machine.printed);
    let mut machine = Machine::new(&[("acme.enabled", false.into())], &[IP]).await;
    machine.local.certificate.chain = Chain::Expired {
        name: "R1".into(),
        not_after: NOW - DAY,
    };
    let check = machine.check("certificate");
    assert_eq!(check.result, Outcome::Problem);
    assert!(check.fix.unwrap().text.contains("fullchain"));
    printed
}

/// The record that `text` says to publish.
fn record(text: &str) -> Option<DnsRecord> {
    let text = text
        .rfind("At your DNS provider")
        .map_or(text, |at| &text[at..]);
    let (before, value) = text.rsplit_once(": ")?;
    let mut words = before.split_whitespace();
    let mut kind = "TXT";
    let mut name = None;
    while let Some(word) = words.next() {
        kind = match word {
            "MX" => "MX",
            "CNAME" => "CNAME",
            "SRV" => "SRV",
            _ => kind,
        };
        if word == "record" && name.is_none() {
            name = words
                .next()
                .map(|word| word.trim_end_matches(':').to_string());
        }
        // "Delete all but one of the TXT records of example.com that ..."
        if word == "records" && words.next() == Some("of") {
            name = words.next().map(str::to_string);
        }
    }
    Some(DnsRecord {
        name: name?,
        kind,
        value: value.to_string(),
        purpose: "",
    })
}

async fn judged(local: &Local, zone: &Zone, id: &str) -> Check {
    let probes = probed(local, zone).await;
    let report = evaluate(local, Some(&probes));
    let check = report.checks.into_iter().find(|check| check.id == id);
    check.unwrap_or_else(|| panic!("{id} was not checked"))
}

#[tokio::test]
async fn an_spf_record_keeps_everyone_who_may_send() {
    let id = "spf:example.com";
    // Who else sends for the domain, each in another way.
    let senders: [(&str, &str); 5] = [
        ("newsletter", "198.51.100.20"),
        ("office", "203.0.113.77"),
        ("office over IPv6", "2001:db8:5::9"),
        ("shop", "198.51.100.130"),
        ("backup", "203.0.113.4"),
    ];
    let cases: &[(&[&str], &[&str])] = &[
        (&[], &[IP]),
        (&["v=spf1 include:_spf.news.example -all"], &[IP]),
        (
            &["v=spf1 include:_spf.news.example ip4:203.0.113.0/24 ~all"],
            &[IP, IP6],
        ),
        (
            &["v=spf1 a:shop.example mx:backup.example ip6:2001:db8:5::/48 -all"],
            &[IP],
        ),
        (&["v=spf1 redirect=_spf.news.example"], &[IP]),
        (&["v=spf1 -ip4:203.0.113.5 ip4:203.0.113.0/24 ?all"], &[IP]),
        (&["v=spf1 -all"], &[IP]),
        (&["v=spf1"], &[IP]),
        (&["V=SPF1 IP4:203.0.113.77 -ALL"], &[IP]),
        // Only over one of the two.
        (
            &["v=spf1 ip4:93.184.215.14 include:_spf.news.example -all"],
            &[IP, IP6],
        ),
        (
            &["v=spf1 include:_spf.news.example -all", "v=spf1 mx ~all"],
            &[IP],
        ),
        (
            &[
                "v=spf1 include:_spf.news.example -all",
                "v=spf1 a:shop.example -all",
                "v=spf1 redirect=_spf.office.example",
            ],
            &[IP, IP6],
        ),
    ];
    for (published, ips) in cases {
        let mut local = healthy();
        local.now = NOW;
        let zone = |records: &[String]| {
            let records = records.iter().map(String::as_str).collect::<Vec<_>>();
            super::tests::zone(&local)
                .ips(HOST, ips)
                .txt("_spf.news.example", &["v=spf1 ip4:198.51.100.0/27 -all"])
                .txt(
                    "_spf.office.example",
                    &["v=spf1 ip4:203.0.113.64/27 ip6:2001:db8:5::9 -all"],
                )
                .ips("shop.example", &["198.51.100.130"])
                .ips("mx.backup.example", &["203.0.113.4"])
                .mx("backup.example", &[(10, "mx.backup.example")])
                .txt(DOMAIN, &records)
        };
        let allowed = |zone: &Zone, ip: &str| {
            zone.evaluate_spf(DOMAIN, ip.parse().unwrap(), &mut 0) == "pass"
        };
        let published = published
            .iter()
            .map(|it| it.to_string())
            .collect::<Vec<_>>();
        // Several are ignored together, but each was meant.
        let before = senders
            .iter()
            .filter(|(_, ip)| {
                published
                    .iter()
                    .any(|record| allowed(&zone(std::slice::from_ref(record)), ip))
            })
            .collect::<Vec<_>>();
        let check = judged(&local, &zone(&published), id).await;
        assert!(
            matches!(check.result, Outcome::Problem | Outcome::Warning),
            "{published:?}: {check:?}"
        );
        let fix = check.fix.unwrap();
        let record = record(&fix.text).unwrap_or_else(|| panic!("no record in {fix:?}"));
        assert_eq!((record.name.as_str(), record.kind), (DOMAIN, "TXT"));
        assert_eq!(fix.text.contains("Delete"), published.len() > 1);
        let after = zone(std::slice::from_ref(&record.value));
        assert_eq!(
            judged(&local, &after, id).await.result,
            Outcome::Ok,
            "{published:?} became {}",
            record.value
        );
        for (who, ip) in before {
            assert!(allowed(&after, ip), "{who} is shut out by {}", record.value);
        }
        // Nor does it let in who was not.
        assert!(!allowed(&after, "192.0.2.200"), "{}", record.value);
    }

    // Everybody may send, which is taken back carefully.
    let local = healthy();
    let zone = super::tests::zone(&local).txt(DOMAIN, &["v=spf1 mx +all"]);
    let fix = judged(&local, &zone, id).await.fix.unwrap();
    let record = record(&fix.text).unwrap();
    assert!(record.value.ends_with(" ~all"), "{fix:?}");
    let zone = zone.enter(&[record]);
    assert_eq!(judged(&local, &zone, id).await.result, Outcome::Ok);

    // No record is suggested where only a person can say what is right.
    for published in [
        &[
            "v=spf1 include:a.example -ip4:192.0.2.1 -all",
            "v=spf1 -mx a -all",
        ][..],
        &["v=spf1 includ:_spf.news.example -all"][..],
    ] {
        let zone = super::tests::zone(&local).txt(DOMAIN, published);
        let check = judged(&local, &zone, id).await;
        assert_eq!(check.result, Outcome::Problem);
        let text = check.fix.unwrap().text;
        assert!(!text.contains("mx -all") || published.len() == 2, "{text}");
        assert!(!text.contains("ip4:93.184.215.14"), "{text}");
    }
    // Through a relay, it is the relay's record.
    let mut local = healthy();
    local.smarthost = Ok(Some("relay.example.net".into()));
    for published in [&[][..], &["v=spf1 include:relay.example.net -all"][..]] {
        let zone = super::tests::zone(&local).txt(DOMAIN, published);
        let check = judged(&local, &zone, id).await;
        let text = check.fix.unwrap().text;
        assert!(record_of_spf(&text).is_none(), "{text}");
        assert!(text.contains("operator"), "{text}");
    }
}

fn record_of_spf(text: &str) -> Option<&str> {
    text.find("v=spf1").map(|at| &text[at..])
}

/// The other records, each missing and each wrong.
#[tokio::test]
async fn publishing_what_is_asked_for_satisfies_the_check() {
    let local = healthy();
    let wrong = [
        ("mx:example.com", None),
        (
            "dkim:example.com",
            Some((
                "default._domainkey.example.com",
                "v=DKIM1; k=ed25519; p=AAAA",
            )),
        ),
        ("dmarc:example.com", None),
        ("tls_rpt:example.com", None),
    ];
    for (id, other) in wrong {
        let name = match id {
            "mx:example.com" => DOMAIN,
            "dkim:example.com" => "default._domainkey.example.com",
            "dmarc:example.com" => "_dmarc.example.com",
            _ => "_smtp._tls.example.com",
        };
        let mut zone = zone(&local).without(name);
        if let Some((name, value)) = other {
            zone = zone.txt(name, &[value]);
        }
        let check = judged(&local, &zone, id).await;
        assert_ne!(check.result, Outcome::Ok, "{id}");
        let fix = check.fix.unwrap();
        let record = record(&fix.text).unwrap_or_else(|| panic!("{id}: no record in {fix:?}"));
        let zone = zone.enter(&[record]);
        let check = judged(&local, &zone, id).await;
        // The first DMARC policy only watches, and the next step is advice.
        let fine = if id == "dmarc:example.com" {
            Outcome::Advice
        } else {
            Outcome::Ok
        };
        assert_eq!(check.result, fine, "{check:?}");
    }
    // Mail that goes elsewhere is not to be redirected without a word.
    let zone = zone(&local).mx(DOMAIN, &[(10, "mx.other.example")]);
    let zone = zone.ips("mx.other.example", &["203.0.113.4"]);
    let check = judged(&local, &zone, "mx:example.com").await;
    assert_eq!(check.result, Outcome::Advice);
    assert!(check.fix.unwrap().text.contains("every address"));
}
