//! DNS resolvers.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
};
use mail_auth::hickory_resolver::net::runtime::TokioRuntimeProvider;
use mail_auth::hickory_resolver::net::{DnsError, NetError};
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::hickory_resolver::proto::rr::{RData, Record, RecordType};
use mail_auth::hickory_resolver::system_conf::parse_resolv_conf;
use moka::Expiry;
use moka::future::Cache;
use tokio::sync::oneshot;
use tokio_rustls::rustls;

#[cfg(any(test, feature = "test-support"))]
pub mod stub;

/// A resolver that asks the servers in `config`.
///
/// They are asked without encryption, so it does without the machine's root
/// certificates. Left to itself it reads them all, and does not work on a
/// machine that has none.
pub fn resolver(config: ResolverConfig, options: ResolverOpts) -> Result<TokioResolver, NetError> {
    let provider = Arc::new(crate::tls::provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| NetError::from(error.to_string()))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .with_tls_config(tls)
        .build()
}

/// A server that is asked at `port`, over TCP where UDP is too small.
pub fn server(ip: IpAddr, port: u16) -> NameServerConfig {
    let mut connections = vec![ConnectionConfig::udp(), ConnectionConfig::tcp()];
    for connection in &mut connections {
        connection.port = port;
    }
    NameServerConfig::new(ip, true, connections)
}

/// How long a server of several may take to answer before it counts as silent;
/// less if `/etc/resolv.conf` gives it less.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long a question may take that no server answers, whatever
/// `/etc/resolv.conf` says.
const LIMIT: Duration = Duration::from_secs(20);

/// Asks the machine's name servers, and hides a bad one behind a good one.
///
/// The library ends a question with the first server that finds nothing or
/// refuses it. Here the others are asked as well, because one of them may know
/// better: mail for a name that seems not to exist is returned, and a policy
/// that seems not to exist is not followed. The rule is:
///
/// - Records count at once, from whichever server has them.
/// - "Nothing" counts once every other server has said so, has failed, or has
///   had [`PATIENCE`] to answer. A server that has not used it is silent: it
///   is not waited for until it answers a question in time. The others are
///   asked instead, and it only when they all fail. One question at a time
///   still goes to it, so it is back as soon as it does.
/// - "No such name" for a domain's mail hosts returns mail, so there the
///   silent servers get their time too, whenever it is asked.
/// - That there is nothing is kept as long as the answer allows, and what one
///   message asks, others that need it at the same time wait for as well.
///
/// So a silent server costs one wait and not one for each message. What it
/// alone knows is missed while it is silent, as it would be after each wait.
pub struct Resolver(Arc<Servers>);

struct Servers {
    together: TokioResolver,
    /// One for each server, when there are several.
    alone: Vec<Server>,
    /// Questions being asked, and those that there is nothing for.
    answers: Cache<Question, Answer>,
    /// The least and the longest time to keep that there is nothing.
    keep: Option<(Duration, Duration)>,
}

struct Server {
    resolver: TokioResolver,
    state: Mutex<State>,
}

/// What a server did with the questions it was asked last.
#[derive(Default)]
struct State {
    silent: bool,
    /// Some servers answer, but not every kind of question.
    ignores: HashSet<RecordType>,
    being_asked: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Question {
    Records(String, RecordType),
    Addresses(String),
    Name(IpAddr),
}

type Found = Result<Arc<[Record]>, NetError>;

#[derive(Clone)]
struct Answer {
    found: Found,
    keep: Duration,
}

struct Expires;

impl Expiry<Question, Answer> for Expires {
    fn expire_after_create(&self, _: &Question, answer: &Answer, _: Instant) -> Option<Duration> {
        Some(answer.keep)
    }
}

impl Question {
    fn record_type(&self) -> RecordType {
        match self {
            Self::Records(_, record_type) => *record_type,
            Self::Addresses(_) => RecordType::A,
            Self::Name(_) => RecordType::PTR,
        }
    }

    async fn put_to(&self, resolver: &TokioResolver) -> Found {
        let asked = async {
            match self {
                Self::Records(name, record_type) => resolver.lookup(name, *record_type).await,
                Self::Addresses(host) => {
                    let found = resolver.lookup_ip(host).await;
                    found.map(|found| found.as_lookup().clone())
                }
                Self::Name(ip) => resolver.reverse_lookup(*ip).await,
            }
        };
        let answer = tokio::time::timeout(LIMIT, asked).await;
        let answer = checked(answer.unwrap_or(Err(NetError::Timeout)))?;
        Ok(answer.answers().into())
    }
}

/// That there are no records is only said by an answer without an error or for
/// a name that does not exist. The library also reads it from codes that no
/// standard defines; those are failures.
pub fn checked<T>(answer: Result<T, NetError>) -> Result<T, NetError> {
    answer.map_err(|error| match error {
        NetError::Dns(DnsError::NoRecordsFound(none))
            if !matches!(
                none.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            ) =>
        {
            DnsError::ResponseCode(none.response_code).into()
        }
        error => error,
    })
}

impl Resolver {
    pub fn new(config: ResolverConfig, mut options: ResolverOpts) -> Result<Self, NetError> {
        let servers = config.name_servers();
        let several = servers.len() > 1;
        if several {
            options.timeout = options.timeout.min(PATIENCE);
        }
        let alone = if several { servers } else { &[] };
        let alone = alone
            .iter()
            .map(|server| {
                let (domain, search) = (config.domain().cloned(), config.search().to_vec());
                let config = ResolverConfig::from_parts(domain, search, vec![server.clone()]);
                Ok(Server {
                    resolver: resolver(config, options.clone())?,
                    state: Mutex::default(),
                })
            })
            .collect::<Result<_, NetError>>()?;
        let least = options.negative_min_ttl.unwrap_or_default();
        let longest = options.negative_max_ttl.unwrap_or(Duration::MAX);
        Ok(Self(Arc::new(Servers {
            alone,
            answers: Cache::builder()
                .max_capacity(options.cache_size.max(1))
                .expire_after(Expires)
                .build(),
            keep: (options.cache_size > 0).then_some((least, longest.max(least))),
            together: resolver(config, options)?,
        })))
    }

    /// The servers in `/etc/resolv.conf`, with its options as `adjust` leaves
    /// them.
    pub fn system(adjust: impl FnOnce(ResolverOpts) -> ResolverOpts) -> Result<Self, NetError> {
        Self::configured(&std::fs::read("/etc/resolv.conf")?, adjust)
    }

    fn configured(
        resolv_conf: &[u8],
        adjust: impl FnOnce(ResolverOpts) -> ResolverOpts,
    ) -> Result<Self, NetError> {
        let (config, options) = parse_resolv_conf(resolv_conf)?;
        Self::new(config, adjust(options))
    }

    /// The records of this type that `name` or what it is an alias of has.
    pub async fn lookup(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<Vec<Record>, NetError> {
        let question = Question::Records(name.to_string(), record_type);
        let records = self.ask(question).await?;
        Ok(records
            .iter()
            .filter(|record| record.record_type() == record_type)
            .cloned()
            .collect())
    }

    pub async fn lookup_ip(&self, host: &str) -> Result<Vec<IpAddr>, NetError> {
        let records = self.ask(Question::Addresses(host.to_string())).await?;
        Ok(records
            .iter()
            .filter_map(|record| record.data.ip_addr())
            .collect())
    }

    /// The name an address goes by, if it has one.
    pub async fn host_name(&self, ip: IpAddr) -> Option<String> {
        let records = self.ask(Question::Name(ip)).await.ok()?;
        records.iter().find_map(|record| match &record.data {
            RData::PTR(name) => Some(name.to_utf8().trim_end_matches('.').to_string()),
            _ => None,
        })
    }

    async fn ask(&self, question: Question) -> Found {
        let servers = &self.0;
        let asked = servers.clone().answer(question.clone());
        servers.answers.get_with(question, asked).await.found
    }
}

impl Servers {
    async fn answer(self: Arc<Self>, question: Question) -> Answer {
        let found = self.find(&question).await;
        let keep = match (&found, self.keep) {
            // With one server, the library does.
            (Err(NetError::Dns(DnsError::NoRecordsFound(none))), Some((least, longest)))
                if !self.alone.is_empty() =>
            {
                let allowed = Duration::from_secs(none.negative_ttl.unwrap_or_default().into());
                allowed.clamp(least, longest)
            }
            _ => Duration::ZERO,
        };
        Answer { found, keep }
    }

    async fn find(self: &Arc<Self>, question: &Question) -> Found {
        let record_type = question.record_type();
        let (silent, others): (Vec<_>, Vec<_>) = (0..self.alone.len())
            .partition(|server| self.alone[*server].state().is_silent(record_type));
        for server in &silent {
            if self.alone[*server].state().being_asked == 0 {
                drop(self.ask_alone(*server, question));
            }
        }
        let mut error = NetError::Timeout;
        // All at once: the library asks two at a time, in any order, and may
        // spend all of its time on those that are gone.
        if let Some(found) = self.ask_each(&others, question, &mut error).await {
            return Ok(found);
        }
        // One server, or no answer that helps: with every try there is.
        if weight(&error) == 0 {
            error = match question.put_to(&self.together).await {
                Err(error) => error,
                found => return found,
            };
        }
        if record_type == RecordType::MX
            && error.is_nx_domain()
            && let Some(found) = self.ask_each(&silent, question, &mut error).await
        {
            return Ok(found);
        }
        Err(error)
    }

    /// The records one of `servers` has, or in `error` what says most.
    async fn ask_each(
        self: &Arc<Self>,
        servers: &[usize],
        question: &Question,
        error: &mut NetError,
    ) -> Option<Arc<[Record]>> {
        let mut answers = servers
            .iter()
            .map(|server| self.ask_alone(*server, question))
            .collect::<FuturesUnordered<_>>();
        while let Some(answer) = answers.next().await {
            match answer {
                Ok(Ok(found)) => return Some(found),
                Ok(Err(other)) if weight(&other) > weight(error) => *error = other,
                _ => {}
            }
        }
        None
    }

    /// What one server says within [`PATIENCE`]. It keeps being asked after
    /// that, and if it does have records in the end, the next message gets
    /// them.
    fn ask_alone(self: &Arc<Self>, server: usize, question: &Question) -> oneshot::Receiver<Found> {
        let (tell, told) = oneshot::channel();
        let (servers, question) = (self.clone(), question.clone());
        let record_type = question.record_type();
        servers.alone[server].state().being_asked += 1;
        tokio::spawn(async move {
            let server = &servers.alone[server];
            let _asking = Asking(server);
            let answered = |in_time: bool| {
                let mut state = server.state();
                state.silent = !in_time;
                if in_time {
                    state.ignores.remove(&record_type);
                } else {
                    state.ignores.insert(record_type);
                }
            };
            let asked = question.put_to(&server.resolver);
            tokio::pin!(asked);
            let found = match tokio::time::timeout(PATIENCE, &mut asked).await {
                Ok(found) => {
                    answered(!matches!(found, Err(NetError::Timeout)));
                    let _ = tell.send(found.clone());
                    found
                }
                Err(_) => {
                    answered(false);
                    let _ = tell.send(Err(NetError::Timeout));
                    asked.await
                }
            };
            if found.is_ok() {
                let keep = Duration::ZERO;
                let known = async { Answer { found, keep } };
                // Whoever is still looking keeps their answer first.
                servers.answers.get_with(question.clone(), known).await;
                servers.answers.invalidate(&question).await;
            }
        });
        told
    }
}

impl Server {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

/// Counts a question until it is done, however it ends.
struct Asking<'a>(&'a Server);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.state().being_asked -= 1;
    }
}

impl State {
    fn is_silent(&self, record_type: RecordType) -> bool {
        self.silent || self.ignores.contains(&record_type)
    }
}

/// How much an answer without records says: that there are none of this type
/// more than that there is no such name, for which mail is returned, and a
/// failure nothing.
fn weight(error: &NetError) -> u8 {
    match error {
        error if error.is_nx_domain() => 1,
        error if error.is_no_records_found() => 2,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::stub::{Reply, Stub, kind};
    use super::*;

    #[tokio::test]
    async fn the_systems_configuration_is_taken_as_it_is_meant() {
        let text = b"# made by hand\nnameserver 192.0.2.53\nnameserver 2001:db8::53\n\
            nonsense here\nsearch -- example.test\noptions timeout:3 attempts:4 ndots:2 rotate\n";
        let mut seen = None;
        let resolver = Resolver::configured(text, |options| {
            seen = Some((options.timeout.as_secs(), options.attempts, options.ndots));
            options
        })
        .unwrap();
        assert_eq!(seen, Some((3, 4, 2)));
        assert_eq!(resolver.0.alone.len(), 2);

        // An error now, and another look at the file the next time.
        for text in ["", "search example.test\n", "nameserver nonsense\n"] {
            assert!(Resolver::configured(text.as_bytes(), |it| it).is_err());
        }
    }

    #[tokio::test]
    async fn addresses_get_the_names_their_name_server_has() {
        let stub = Stub::start(|name, record_type| {
            assert_eq!(record_type, kind::PTR);
            let named = |name: &str| Some(Reply::records(kind::PTR, [Reply::name(name)]));
            match name {
                "8.2.0.192.in-addr.arpa." => named("mail.xn--bcher-kva.test"),
                name if name.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa.") => named("six.test"),
                "9.2.0.192.in-addr.arpa." => Some(Reply::code(Reply::NXDOMAIN)),
                _ => Some(Reply::code(Reply::SERVFAIL)),
            }
        })
        .await;
        let config = ResolverConfig::from_parts(None, vec![], vec![stub.server()]);
        let resolver = Resolver::new(config, ResolverOpts::default()).unwrap();
        for (ip, name) in [
            ("192.0.2.8", Some("mail.bücher.test")),
            ("2001:db8::1", Some("six.test")),
            ("192.0.2.9", None),
            ("192.0.2.10", None),
        ] {
            let found = resolver.host_name(ip.parse().unwrap()).await;
            assert_eq!(found.as_deref(), name, "{ip}");
        }
    }

    /// Run once more by itself, where there are no certificates to find.
    #[test]
    fn a_machine_without_certificates_can_look_up_names() {
        const ALONE: &str = "RMAIL_TEST_WITHOUT_CERTIFICATES";
        if std::env::var_os(ALONE).is_some() {
            let build = || resolver(ResolverConfig::default(), ResolverOpts::default());
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(async { build().unwrap() });
            return;
        }
        let name = "dns::tests::a_machine_without_certificates_can_look_up_names";
        let alone = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(ALONE, "1")
            .env("SSL_CERT_FILE", "/nonexistent/certificates.pem")
            .env("SSL_CERT_DIR", "/nonexistent")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&alone.stdout);
        assert!(alone.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }
}
