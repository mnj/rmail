//! What has to be asked: DNS, this server's own ports, its scanners and the
//! policies it publishes.
//!
//! Everything runs side by side and against a deadline, so one dead name
//! server cannot hold up the rest. Nobody else is contacted: the ports are
//! this machine's, and a policy is fetched only from a name that leads here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::future::join_all;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

use crate::config::Global;
use crate::deliverability::{self, Reverse};
use crate::discovery::MtaStsMode;
use crate::dnscheck::{self, Dns, Host, Lookup, RecordCheck, Status};

use super::local::{Fact, Local, unix_now};
use super::spf;

/// The whole round takes no longer than this.
const DEADLINE: Duration = Duration::from_secs(25);
/// Domains looked up at once; each asks about fifteen questions.
const DOMAINS_AT_ONCE: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const POLICY_TIMEOUT: Duration = Duration::from_secs(10);
/// A policy may be up to 64 KiB (RFC 8461, 3.3).
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: u64 = 4096;
/// Lines of an EHLO reply.
const MAX_REPLY_LINES: usize = 64;
/// Sending addresses whose reverse DNS is looked up.
const MAX_ADDRESSES: usize = 8;

/// What to look at.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Only this domain, and nothing about the server.
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Policy {
    Served(String),
    /// Something answered, but not in a way other servers accept.
    Refused(String),
    /// Nothing answered from here, which may only be so from here.
    Unreachable(String),
}

#[derive(Debug, Clone, Default)]
pub struct DomainProbe {
    /// In the order of the domain's records.
    pub records: Vec<RecordCheck>,
    /// `None` when it was not fetched.
    pub policy: Option<Policy>,
    /// The SPF records that the domain's own ones refer to, by name.
    pub included: BTreeMap<String, String>,
}

impl DomainProbe {
    /// Whether these are the records suggested for `domain` now.
    fn is_about(&self, domain: &super::local::Domain) -> bool {
        self.records
            .iter()
            .map(|record| (&record.name, record.kind, &record.value))
            .eq(domain
                .records
                .iter()
                .map(|record| (&record.name, record.kind, &record.value)))
    }
}

/// How a listener takes connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaks {
    /// It greets, with this.
    Greeting(&'static str),
    /// It greets, and offers STARTTLS.
    Smtp,
    /// TLS from the first byte.
    Tls,
    /// It waits for the client.
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// The setting's last part: `smtp`, `imaps`.
    pub kind: &'static str,
    pub service: &'static str,
    pub address: SocketAddr,
    pub speaks: Speaks,
}

/// How a listener encrypts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encryption {
    /// The server's own certificate.
    pub certificate: Vec<u8>,
    /// The key exchange was the hybrid one ([`crate::tls::provider`]).
    pub hybrid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It works; with how it encrypted, if it did.
    Fine(Option<Encryption>),
    /// It works, but offers no encryption where it could.
    Unencrypted,
    Refused(String),
    /// Connected, but it did not answer as expected.
    Wrong(String),
}

#[derive(Debug, Clone)]
pub struct Probes {
    /// Unix seconds.
    pub at: i64,
    /// Whether DNS was asked about the server at all.
    pub asked: bool,
    pub host: Host,
    /// By domain; one that was not asked about is not in here.
    pub domains: BTreeMap<String, DomainProbe>,
    /// The addresses mail leaves from. Empty with a relay, whose address
    /// counts instead.
    pub reverse: Vec<(IpAddr, Reverse)>,
    pub ports: Ports,
}

impl Probes {
    /// Only `ports`, as DNS has not been asked.
    pub fn without_names(local: &Local, ports: Ports) -> Self {
        Self {
            at: unix_now(),
            asked: false,
            host: Host {
                name: host_name(local),
                addresses: Lookup::Failed(super::NOT_ASKED.to_string()),
                seen_from: Vec::new(),
            },
            domains: BTreeMap::new(),
            reverse: Vec::new(),
            ports,
        }
    }

    /// What of these answers is still about this server: a domain that was
    /// added since, or a new name of the server, takes nothing from the rest.
    pub fn that_apply(&self, local: &Local, ports: Ports) -> Self {
        if self.host.name != host_name(local) {
            return Self::without_names(local, ports);
        }
        let mut kept = self.clone();
        kept.domains.retain(|name, probe| {
            local
                .domains
                .iter()
                .flatten()
                .any(|domain| domain.name == *name && probe.is_about(domain))
        });
        if !matches!(local.smarthost, Ok(None)) {
            kept.reverse.clear();
        }
        kept.ports = ports;
        kept
    }

    /// Whether what DNS said is about the names this server uses now.
    pub fn names_apply(&self, local: &Local) -> bool {
        let same_domains = local.domains.as_ref().is_ok_and(|domains| {
            domains.len() == self.domains.len()
                && domains.iter().all(|domain| {
                    self.domains
                        .get(&domain.name)
                        .is_some_and(|probe| probe.is_about(domain))
                })
        });
        same_domains
            && self.host.name == host_name(local)
            // Reverse DNS is only looked up without a relay.
            && (self.reverse.is_empty() || matches!(local.smarthost, Ok(None)))
    }
}

/// What DNS said, as it is kept for after a restart.
#[derive(Serialize, Deserialize)]
struct KeptNames {
    at: i64,
    host: String,
    addresses: Lookup<IpAddr>,
    seen_from: Vec<IpAddr>,
    reverse: Vec<(IpAddr, Reverse)>,
    domains: BTreeMap<String, KeptDomain>,
}

#[derive(Serialize, Deserialize)]
struct KeptDomain {
    records: Vec<KeptRecord>,
    policy: Option<Policy>,
    included: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct KeptRecord {
    name: String,
    kind: String,
    value: String,
    status: Status,
    published: Vec<String>,
    detail: Option<String>,
}

const NAMES: &str = "names";

impl Probes {
    /// Keep what DNS said for after a restart.
    pub fn save_names(&self, mail_root: &Path) -> anyhow::Result<()> {
        let record = |record: &RecordCheck| KeptRecord {
            name: record.name.clone(),
            kind: record.kind.to_string(),
            value: record.value.clone(),
            status: record.status,
            published: record.published.clone(),
            detail: record.detail.clone(),
        };
        let domain = |probe: &DomainProbe| KeptDomain {
            records: probe.records.iter().map(record).collect(),
            policy: probe.policy.clone(),
            included: probe.included.clone(),
        };
        let names = KeptNames {
            at: self.at,
            host: self.host.name.clone(),
            addresses: self.host.addresses.clone(),
            seen_from: self.host.seen_from.clone(),
            reverse: self.reverse.clone(),
            domains: self
                .domains
                .iter()
                .map(|(name, probe)| (name.clone(), domain(probe)))
                .collect(),
        };
        super::kept::save(mail_root, NAMES, &names)
    }

    /// What DNS said before the restart, if that is known, and as far as it
    /// is about the domains of `local`. [`Probes::at`] says when it was.
    pub fn load_names(local: &Local) -> Option<Self> {
        let kept: KeptNames = super::kept::load(Path::new(&local.config.global.mail_root), NAMES)?;
        let domains = local
            .domains
            .iter()
            .flatten()
            .filter_map(|domain| {
                let kept = kept.domains.get(&domain.name)?;
                if kept.records.len() != domain.records.len() {
                    return None;
                }
                let mut records = dnscheck::unanswered(&domain.records, "");
                for (record, kept) in records.iter_mut().zip(&kept.records) {
                    if (&*record.name, record.kind, &*record.value)
                        != (&*kept.name, &*kept.kind, &*kept.value)
                    {
                        return None;
                    }
                    record.status = kept.status;
                    record.published.clone_from(&kept.published);
                    record.detail.clone_from(&kept.detail);
                }
                let probe = DomainProbe {
                    records,
                    policy: kept.policy.clone(),
                    included: kept.included.clone(),
                };
                Some((domain.name.clone(), probe))
            })
            .collect();
        Some(Self {
            // A clock that was wrong must not make it look new for years.
            at: kept.at.min(local.now),
            asked: true,
            host: Host {
                name: kept.host,
                addresses: kept.addresses,
                seen_from: kept.seen_from,
            },
            domains,
            reverse: kept.reverse,
            ports: Ports::default(),
        })
    }
}

/// What the server's own ports and scanners did when they were tried.
#[derive(Debug, Clone, Default)]
pub struct Ports {
    pub listeners: Vec<(Listener, Answer)>,
    /// The spam and virus scanners that are turned on.
    pub scanners: Vec<(&'static str, Fact<()>)>,
}

impl Ports {
    /// Whether these are the ports this server is set to use now.
    pub fn apply(&self, local: &Local) -> bool {
        self.listeners
            .iter()
            .map(|(listener, _)| listener)
            .eq(listeners(&local.config.global).iter())
            && self
                .scanners
                .iter()
                .map(|(name, _)| *name)
                .eq(scanners(local))
    }
}

fn host_name(local: &Local) -> String {
    server_name(&local.config.global)
}

/// The name of this server, as names are compared.
pub(super) fn server_name(global: &Global) -> String {
    global
        .server_hostname()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Every listener that is configured.
pub(super) fn listeners(global: &Global) -> Vec<Listener> {
    let web = if global.tls.web_http_only {
        Speaks::Nothing
    } else {
        Speaks::Tls
    };
    let imap = Speaks::Greeting("* OK");
    let pop3 = Speaks::Greeting("+OK");
    let sieve = Speaks::Greeting("\"");
    [
        ("smtp", "smtpd", Speaks::Smtp, global.smtp_listeners()),
        (
            "submission",
            "smtpd",
            Speaks::Smtp,
            global.submission_listeners(),
        ),
        ("smtps", "smtpd", Speaks::Tls, global.smtps_listeners()),
        (
            "lmtp",
            "smtpd",
            Speaks::Greeting("220"),
            global.lmtp_listeners(),
        ),
        ("imap", "imapd", imap, global.imap_listeners()),
        ("imaps", "imapd", Speaks::Tls, global.imaps_listeners()),
        ("pop3", "imapd", pop3, global.pop3_listeners()),
        ("pop3s", "imapd", Speaks::Tls, global.pop3s_listeners()),
        (
            "managesieve",
            "imapd",
            sieve,
            global.managesieve_listeners(),
        ),
        ("webmail", "webmail", web, global.webmail_listeners()),
        ("admin", "web", web, global.admin_listeners()),
        ("http", "web", Speaks::Nothing, global.http_listeners()),
    ]
    .into_iter()
    .flat_map(|(kind, service, speaks, addresses)| {
        addresses.into_iter().filter_map(move |address| {
            Some(Listener {
                kind,
                service,
                address: address.parse().ok()?,
                speaks,
            })
        })
    })
    .collect()
}

fn scanners(local: &Local) -> Vec<&'static str> {
    let security = &local.config.security;
    let mut names = Vec::new();
    if security.clamav_enabled {
        names.push("ClamAV");
    }
    if security.rspamd_enabled {
        names.push("rspamd");
    }
    names
}

/// Ask the network everything the checks need to know about `local`.
pub async fn probe(dns: &impl Dns, local: &Local, options: &Options) -> Probes {
    if options.domain.is_some() {
        return look_up(dns, local, options).await;
    }
    let (probes, ports) = tokio::join!(look_up(dns, local, options), try_ports(local));
    Probes { ports, ..probes }
}

/// The part of [`probe`] that asks DNS and fetches policies.
pub async fn look_up(dns: &impl Dns, local: &Local, options: &Options) -> Probes {
    look_up_with(dns, local, options, &Web::default()).await
}

/// The part of [`probe`] that connects to this server's own services.
pub async fn try_ports(local: &Local) -> Ports {
    let name = host_name(local);
    let listeners = listeners(&local.config.global);
    let answers = join_all(
        listeners
            .iter()
            .map(|listener| knock(listener, &name, local)),
    );
    let security = &local.config.security;
    let reached = join_all(scanners(local).into_iter().map(|scanner| async move {
        let reached = match scanner {
            "ClamAV" => reach_clamav(&security.clamav_endpoint).await,
            _ => reach_rspamd(&security.rspamd_url).await,
        };
        (scanner, reached.map_err(|error| format!("{error:#}")))
    }));
    let (answers, scanners) = tokio::join!(answers, reached);
    Ports {
        listeners: listeners.into_iter().zip(answers).collect(),
        scanners,
    }
}

/// How policies are fetched; tests have a port and a certificate of theirs.
pub(super) struct Web {
    pub port: u16,
    pub trusted: Option<reqwest::Certificate>,
}

impl Default for Web {
    fn default() -> Self {
        Self {
            port: 443,
            trusted: None,
        }
    }
}

async fn look_up_domain(
    dns: &impl Dns,
    local: &Local,
    domain: &super::local::Domain,
    host: &Host,
    deadline: Instant,
    web: &Web,
) -> (String, DomainProbe) {
    let look = dnscheck::check_domain(dns, &domain.name, host, &domain.records);
    let records = timeout_at(deadline, look)
        .await
        .unwrap_or_else(|_| dnscheck::unanswered(&domain.records, "DNS gave no answer in time."));
    let policy = if local.config.security.mta_sts_mode == MtaStsMode::None {
        None
    } else {
        timeout_at(deadline, policy(dns, &domain.name, &records, host, web))
            .await
            .unwrap_or_else(|_| Some(Policy::Unreachable("no answer in time".to_string())))
    };
    let published = records
        .iter()
        .filter(|record| record.kind == "TXT" && record.name == domain.name)
        .flat_map(|record| record.published.iter().cloned())
        .collect::<Vec<_>>();
    let included = included(dns, &published, deadline).await;
    (
        domain.name.clone(),
        DomainProbe {
            records,
            policy,
            included,
        },
    )
}

/// Names in SPF records that are looked up for one domain. A record may lead
/// to ten, and there may be a few records.
const MAX_INCLUDED: usize = 40;

/// The records that `published` refer to, and those that these refer to: how
/// many there are decides whether receivers read a record to its end.
pub(super) async fn included(
    dns: &impl Dns,
    published: &[String],
    deadline: Instant,
) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut asked = BTreeSet::new();
    let mut next = published.to_vec();
    while !next.is_empty() {
        let names = next
            .iter()
            .flat_map(|record| spf::targets(record))
            .filter(|name| !asked.contains(name))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_INCLUDED - asked.len())
            .collect::<Vec<_>>();
        asked.extend(names.iter().cloned());
        let answers = join_all(names.into_iter().map(|name| async move {
            let answer = timeout_at(deadline, dns.txt(&name)).await;
            let records = match answer {
                Ok(Lookup::Found(records)) => dnscheck::versioned(&records, "v=spf1"),
                _ => Vec::new(),
            };
            Some((name, records.into_iter().next()?))
        }))
        .await;
        next.clear();
        for (name, record) in answers.into_iter().flatten() {
            next.push(record.clone());
            found.insert(name, record);
        }
    }
    found
}

pub(super) async fn look_up_with(
    dns: &impl Dns,
    local: &Local,
    options: &Options,
    web: &Web,
) -> Probes {
    let deadline = Instant::now() + DEADLINE;
    let wanted = options.domain.as_deref();
    let name = host_name(local);
    let mut host = timeout_at(deadline, Host::resolve(dns, &name))
        .await
        .unwrap_or_else(|_| Host {
            name,
            addresses: Lookup::Failed("no answer in time".to_string()),
            seen_from: Vec::new(),
        });
    host.seen_from = observed(local);

    // A loop and not closures over the domains, which rustc cannot show to be
    // `Send` for every lifetime.
    let mut asked = Vec::new();
    for domain in local.domains.iter().flatten() {
        if wanted.is_none_or(|wanted| domain.name == wanted) {
            asked.push(look_up_domain(dns, local, domain, &host, deadline, web));
        }
    }
    let domains = futures_util::stream::iter(asked)
        .buffer_unordered(DOMAINS_AT_ONCE)
        .collect::<BTreeMap<_, _>>();

    let reverse = async {
        if wanted.is_some() || !matches!(local.smarthost, Ok(None)) {
            return Vec::new();
        }
        join_all(sending_addresses(local, &host).into_iter().map(|ip| {
            let host = &host;
            async move {
                let reverse = timeout_at(deadline, deliverability::check_reverse(dns, host, ip))
                    .await
                    .unwrap_or_else(|_| Reverse {
                        status: dnscheck::Status::Unknown,
                        names: Vec::new(),
                        detail: Some("The reverse lookup got no answer in time.".to_string()),
                    });
                (ip, reverse)
            }
        }))
        .await
    };
    let (domains, reverse) = tokio::join!(domains, reverse);
    Probes {
        at: unix_now(),
        asked: true,
        host,
        domains,
        reverse,
        ports: Ports::default(),
    }
}

/// The addresses others saw this server connect from in the console's test.
fn observed(local: &Local) -> Vec<IpAddr> {
    local
        .outbound
        .as_ref()
        .filter(|observed| super::server::is_recent(local.now, observed.at))
        .map(|observed| observed.addresses.clone())
        .unwrap_or_default()
}

/// The addresses mail leaves from: as seen from outside, if that was tested,
/// or else those of the host name.
fn sending_addresses(local: &Local, host: &Host) -> Vec<IpAddr> {
    let observed = observed(local);
    let mut addresses = match &host.addresses {
        _ if !observed.is_empty() => observed,
        Lookup::Found(addresses) => addresses.clone(),
        _ => Vec::new(),
    };
    addresses.retain(|ip| deliverability::is_public(*ip));
    addresses.truncate(MAX_ADDRESSES);
    addresses
}

// ---------------------------------------------------------------------------
// Listeners

/// Where to reach a listener from this machine.
fn reachable_at(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    SocketAddr::new(ip, address.port())
}

/// Connect to a listener of this server and see whether it answers.
async fn knock(listener: &Listener, hostname: &str, local: &Local) -> Answer {
    let address = reachable_at(listener.address);
    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Answer::Refused(error.to_string()),
        Err(_) => return Answer::Refused("no answer in time".to_string()),
    };
    // Someone who has to introduce the client first gets no greeting.
    let introduces = stream.local_addr().is_ok_and(|own| {
        let trusted = &local.config.security.proxy_protocol_trusted_networks;
        matches!(listener.service, "smtpd" | "imapd")
            && trusted
                .iter()
                .filter_map(|network| crate::proxy::Network::parse(network).ok())
                .any(|network| network.contains(own.ip()))
    });
    if introduces {
        return Answer::Fine(None);
    }
    let talk = async {
        match listener.speaks {
            Speaks::Nothing => Ok(Answer::Fine(None)),
            Speaks::Tls => Ok(Answer::Fine(Some(handshake(stream, hostname).await?))),
            Speaks::Greeting(greeting) => {
                let mut stream = BufReader::new(stream);
                let line = read_line(&mut stream).await?;
                if !line.starts_with(greeting) {
                    anyhow::bail!("it said {line:?}");
                }
                Ok(Answer::Fine(None))
            }
            Speaks::Smtp => starttls(stream, hostname).await,
        }
    };
    // Greetings come after a lookup of the client's name, which may take a
    // while.
    match timeout(3 * CONNECT_TIMEOUT, talk).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(error)) => Answer::Wrong(format!("{error:#}")),
        Err(_) => Answer::Wrong("it did not answer in time".to_string()),
    }
}

async fn read_line(stream: &mut BufReader<TcpStream>) -> anyhow::Result<String> {
    let mut line = Vec::new();
    stream
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', &mut line)
        .await?;
    if line.is_empty() {
        anyhow::bail!("it closed the connection");
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

/// How an SMTP service encrypts after STARTTLS, if it offers that.
async fn starttls(stream: TcpStream, hostname: &str) -> anyhow::Result<Answer> {
    let mut stream = BufReader::new(stream);
    loop {
        let line = read_line(&mut stream).await?;
        if !line.starts_with("220") {
            anyhow::bail!("it said {line:?}");
        }
        if !line.starts_with("220-") {
            break;
        }
    }
    stream
        .get_mut()
        .write_all(format!("EHLO {hostname}\r\n").as_bytes())
        .await?;
    let mut offered = false;
    for _ in 0..MAX_REPLY_LINES {
        let line = read_line(&mut stream).await?;
        offered |= line
            .get(4..)
            .is_some_and(|keyword| keyword.eq_ignore_ascii_case("STARTTLS"));
        if !line.starts_with("250-") {
            break;
        }
    }
    if !offered {
        // Leaving without a word would be logged as a broken connection.
        let _ = stream.get_mut().write_all(b"QUIT\r\n").await;
        let _ = read_line(&mut stream).await;
        return Ok(Answer::Unencrypted);
    }
    stream.get_mut().write_all(b"STARTTLS\r\n").await?;
    let line = read_line(&mut stream).await?;
    if !line.starts_with("220") {
        anyhow::bail!("it refused STARTTLS: {line:?}");
    }
    let encryption = handshake(stream.into_inner(), hostname).await?;
    Ok(Answer::Fine(Some(encryption)))
}

/// Takes any certificate: this is about which one is shown. Nothing is sent
/// over the connection, so nobody has to prove to own it either, and one that
/// this library cannot read is still seen.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::tls::provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn handshake(stream: TcpStream, hostname: &str) -> anyhow::Result<Encryption> {
    let config = ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    let name = ServerName::try_from(hostname.to_string())
        .or_else(|_| ServerName::try_from("localhost"))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await?;
    let connection = stream.get_ref().1;
    let encryption = Encryption {
        certificate: connection
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|certificate| certificate.to_vec())
            .unwrap_or_default(),
        hybrid: crate::tls::is_hybrid(connection.negotiated_key_exchange_group()),
    };
    let _ = stream.shutdown().await;
    Ok(encryption)
}

// ---------------------------------------------------------------------------
// Scanners

/// Whether something listens where ClamAV should be.
pub async fn reach_clamav(endpoint: &str) -> anyhow::Result<()> {
    timeout(Duration::from_secs(2), async {
        if let Some(path) = endpoint.strip_prefix("unix:") {
            tokio::net::UnixStream::connect(path).await?;
        } else if let Some(address) = endpoint.strip_prefix("tcp:") {
            TcpStream::connect(address).await?;
        } else {
            anyhow::bail!("unsupported ClamAV endpoint");
        }
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("ClamAV probe timed out"))?
}

pub async fn reach_rspamd(url: &str) -> anyhow::Result<()> {
    timeout(
        Duration::from_secs(2),
        crate::tls::https_client()
            // As the scanner does, which sends mail to this address.
            .redirect(reqwest::redirect::Policy::none())
            .build()?
            .get(url)
            .send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Rspamd probe timed out"))?
    // The address may have a password in it.
    .map_err(|error| error.without_url())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// MTA-STS

/// Fetch the policy of `domain` as other servers do (RFC 8461, 3.3), if its
/// name leads to this server. Whoever runs the domain's DNS chooses where the
/// name leads, so of its addresses only this server's own are connected to.
async fn policy(
    dns: &impl Dns,
    domain: &str,
    records: &[RecordCheck],
    host: &Host,
    web: &Web,
) -> Option<Policy> {
    let name = format!("mta-sts.{domain}");
    records
        .iter()
        .find(|record| record.name == name)
        .filter(|record| record.status.works())?;
    let Lookup::Found(addresses) = dns.ips(&name).await else {
        return Some(Policy::Unreachable(format!("{name} did not resolve")));
    };
    let addresses = addresses
        .into_iter()
        .filter(|ip| host.has(*ip))
        .map(|ip| SocketAddr::new(ip, web.port))
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Some(Policy::Unreachable(format!(
            "{name} now leads to another server"
        )));
    }
    Some(
        timeout(POLICY_TIMEOUT, fetch(&name, &addresses, web))
            .await
            .unwrap_or_else(|_| Policy::Unreachable("no answer in time".to_string())),
    )
}

async fn fetch(name: &str, addresses: &[SocketAddr], web: &Web) -> Policy {
    let mut client = crate::tls::https_client()
        // Neither a proxy nor a redirect counts for the servers that ask.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .resolve_to_addrs(name, addresses);
    if let Some(certificate) = &web.trusted {
        client = client.add_root_certificate(certificate.clone());
    }
    let client = match client.build() {
        Ok(client) => client,
        Err(error) => return Policy::Unreachable(error.to_string()),
    };
    let url = format!("https://{name}:{}/.well-known/mta-sts.txt", web.port);
    let mut response = match client.get(url).send().await {
        Ok(response) => response,
        Err(error) => {
            let reason = root_cause(&error);
            return if reason.contains("certificate") || reason.contains("handshake") {
                Policy::Refused(format!("its certificate is not accepted ({reason})"))
            } else {
                Policy::Unreachable(reason)
            };
        }
    };
    if response.status() != reqwest::StatusCode::OK {
        return Policy::Refused(format!("it answered with status {}", response.status()));
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() > MAX_POLICY_BYTES => {
                return Policy::Refused("it is far too long".to_string());
            }
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => return Policy::Served(String::from_utf8_lossy(&body).into_owned()),
            Err(error) => return Policy::Unreachable(root_cause(&error)),
        }
    }
}

fn root_cause(error: &dyn std::error::Error) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}
