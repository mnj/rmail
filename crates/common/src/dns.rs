//! DNS resolvers.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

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
use tokio::task::JoinHandle;
use tokio::time::Instant;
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

/// How long a server of several may answer nothing at all before it counts as
/// silent; less if `/etc/resolv.conf` gives it less.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long that there is nothing is kept when not every server said so.
const DOUBTFUL: Duration = Duration::from_secs(10);
/// How long a question may take that no server answers, whatever
/// `/etc/resolv.conf` says.
const LIMIT: Duration = Duration::from_secs(20);

/// Asks the machine's name servers, and hides a bad one behind a good one.
///
/// The library ends a question with the first server that finds nothing or
/// refuses it. Here all are asked at once, every time, because one of them may
/// know better: mail for a name that seems not to exist is returned, and a
/// policy that seems not to exist is not followed. The rule is:
///
/// - Records count at once, from whichever server has them.
/// - "Nothing" counts once every other server has said so, has failed, or has
///   not answered in time. How long that is depends on the server alone, never
///   on the name, as anybody can have a name that takes long to look up.
/// - A server that answers anything gets all the time the configuration has
///   for a question.
/// - A server is silent when it has answered nothing at all for [`PATIENCE`],
///   not even which the root's name servers are, which each one knows. From
///   then on it gets a second to answer that or the question. Once it does,
///   and be it after that second, it is waited for as before.
/// - That a domain has no mail hosts sends its mail elsewhere or back, so there
///   a silent server gets [`PATIENCE`] every time. Mail only goes back when no
///   server fails, as one that fails now may know the name a little later.
/// - What was found is kept as long as the answers allow, but that there is
///   nothing only for [`DOUBTFUL`] unless every server said so. What one
///   message asks, others that need it at the same time wait for as well.
///
/// So a server that is gone costs one long wait, and then a second for what the
/// others do not have.
pub struct Resolver(Arc<Servers>);

struct Servers {
    together: TokioResolver,
    /// One for each server, when there are several.
    alone: Vec<Arc<Server>>,
    /// Questions being asked, and what is known.
    answers: Cache<Question, Answer>,
    /// The least and the longest time to keep records, and that there are
    /// none.
    keep: Option<[(Duration, Duration); 2]>,
    /// How long a silent server is waited for, and any other before it is
    /// asked for the root: a second, or less if a try has less than two.
    moment: Duration,
}

struct Server {
    resolver: TokioResolver,
    /// Keeps nothing, so that every answer is one of the server's.
    check: TokioResolver,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// When the server last answered.
    heard: Option<Instant>,
    silent: bool,
    /// See [`Server::check`].
    check: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Question {
    Records(String, RecordType),
    Addresses(String),
    Name(IpAddr),
}

#[derive(Clone)]
struct Records {
    records: Arc<[Record]>,
    until: std::time::Instant,
}

type Found = Result<Records, NetError>;

#[derive(Clone)]
struct Answer {
    found: Found,
    keep: Duration,
}

struct Expires;

impl Expiry<Question, Answer> for Expires {
    fn expire_after_create(
        &self,
        _: &Question,
        answer: &Answer,
        _: std::time::Instant,
    ) -> Option<Duration> {
        Some(answer.keep)
    }
}

impl Question {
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
        Ok(Records {
            records: answer.answers().into(),
            until: answer.valid_until(),
        })
    }
}

/// Whether a server said this. Other errors are of the way to it.
fn is_answer(found: &Found) -> bool {
    matches!(found, Ok(_) | Err(NetError::Dns(_)))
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
                let build = |options| {
                    let (domain, search) = (config.domain().cloned(), config.search().to_vec());
                    let server = vec![server.clone()];
                    resolver(ResolverConfig::from_parts(domain, search, server), options)
                };
                let mut own = options.clone();
                // `answers` keeps what they say. Keys are only kept here.
                if !own.validate {
                    own.cache_size = 0;
                }
                let mut check = own.clone();
                (check.validate, check.cache_size) = (false, 0);
                Ok(Arc::new(Server {
                    resolver: build(own)?,
                    check: build(check)?,
                    state: Mutex::default(),
                }))
            })
            .collect::<Result<_, NetError>>()?;
        let limits = |least: Option<Duration>, longest: Option<Duration>| {
            let least = least.unwrap_or_default();
            (least, longest.unwrap_or(Duration::MAX).max(least))
        };
        let keep = [
            limits(options.positive_min_ttl, options.positive_max_ttl),
            limits(options.negative_min_ttl, options.negative_max_ttl),
        ];
        Ok(Self(Arc::new(Servers {
            alone,
            answers: Cache::builder()
                .max_capacity(options.cache_size.max(1))
                .expire_after(Expires)
                .build(),
            keep: (options.cache_size > 0).then_some(keep),
            moment: options.timeout.min(Duration::from_secs(2)) / 2,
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
            .records
            .iter()
            .filter(|record| record.record_type() == record_type)
            .cloned()
            .collect())
    }

    pub async fn lookup_ip(&self, host: &str) -> Result<Vec<IpAddr>, NetError> {
        let records = self.ask(Question::Addresses(host.to_string())).await?;
        Ok(records
            .records
            .iter()
            .filter_map(|record| record.data.ip_addr())
            .collect())
    }

    /// The name an address goes by, if it has one.
    pub async fn host_name(&self, ip: IpAddr) -> Option<String> {
        let records = self.ask(Question::Name(ip)).await.ok()?;
        records
            .records
            .iter()
            .find_map(|record| match &record.data {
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
        let (found, sure) = self.find(&question).await;
        let keep = match (&found, self.keep) {
            // With one server, the library does.
            _ if self.alone.is_empty() => Duration::ZERO,
            (Ok(found), Some([(least, longest), _])) => found
                .until
                .saturating_duration_since(std::time::Instant::now())
                .clamp(least, longest),
            (Err(NetError::Dns(DnsError::NoRecordsFound(none))), Some([_, (least, longest)])) => {
                let allowed = Duration::from_secs(none.negative_ttl.unwrap_or_default().into());
                let allowed = allowed.clamp(least, longest);
                if sure { allowed } else { allowed.min(DOUBTFUL) }
            }
            _ => Duration::ZERO,
        };
        Answer { found, keep }
    }

    /// The answer, and whether every server that was asked agrees when there
    /// are no records.
    async fn find(&self, question: &Question) -> (Found, bool) {
        let mut silent: Vec<_> = self.alone.iter().filter(|it| it.state().silent).collect();
        let mut error = NetError::Timeout;
        // All at once: the library asks two at a time, in any order, and may
        // spend all of its time on those that are gone.
        let all = self.alone.iter().collect();
        let mut doubtful = match self.ask_each(all, question, false, &mut error).await {
            Ok(found) => return (Ok(found), true),
            Err(doubtful) => doubtful,
        };
        silent.retain(|server| doubtful.iter().any(|(it, _)| Arc::ptr_eq(it, server)));
        // One server, or no answer that helps: with every try there is, unless
        // each of them had all of its time.
        let in_vain = silent.is_empty()
            && !doubtful.is_empty()
            && doubtful
                .iter()
                .all(|(_, error)| matches!(error, NetError::Timeout));
        if weight(&error) == 0 && !in_vain {
            error = match question.put_to(&self.together).await {
                Err(error) => error,
                found => return (found, true),
            };
        }
        if matches!(question, Question::Records(_, RecordType::MX)) && weight(&error) > 0 {
            doubtful.retain(|(server, _)| !silent.iter().any(|it| Arc::ptr_eq(it, server)));
            match self.ask_each(silent, question, true, &mut error).await {
                Ok(found) => return (Ok(found), true),
                Err(later) => doubtful.extend(later),
            }
            let failed = doubtful
                .iter()
                .position(|(_, error)| matches!(error, NetError::Dns(_)));
            if let Some(failed) = failed.filter(|_| error.is_nx_domain()) {
                return (Err(doubtful.swap_remove(failed).1), false);
            }
        }
        (Err(error), doubtful.is_empty())
    }

    /// The records one of `servers` has; or in `error` what says most, and
    /// those that did not say that there is nothing with what they did.
    async fn ask_each<'a>(
        &'a self,
        servers: Vec<&'a Arc<Server>>,
        question: &Question,
        patiently: bool,
        error: &mut NetError,
    ) -> Result<Records, Vec<(&'a Arc<Server>, NetError)>> {
        let ask = async |server: &'a Arc<Server>| {
            let patience = match server.state().silent && !patiently {
                true => self.moment,
                false => PATIENCE,
            };
            (server, server.ask(question, patience, self.moment).await)
        };
        let mut answers: FuturesUnordered<_> = servers.into_iter().map(ask).collect();
        let mut doubtful = Vec::new();
        while let Some((server, answer)) = answers.next().await {
            match answer {
                Ok(found) => return Ok(found),
                Err(other) => {
                    if weight(&other) > weight(error) {
                        *error = other;
                    } else if weight(&other) == 0 {
                        doubtful.push((server, other));
                    }
                }
            }
        }
        Err(doubtful)
    }
}

impl Server {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Takes note of an answer.
    fn heard(&self, found: &Found) {
        if is_answer(found) {
            let mut state = self.state();
            state.heard = Some(Instant::now());
            state.silent = false;
        }
    }

    fn heard_since(&self, moment: Instant) -> bool {
        self.state().heard.is_some_and(|heard| heard >= moment)
    }

    /// Asks for what every server knows at once, and a silent one for `question`
    /// as well: whatever it answers, and however late, it is heard. So this goes
    /// on when nobody waits for it any more, but only once at a time.
    fn check(self: &Arc<Self>, question: &Question) {
        let mut state = self.state();
        if state.check.as_ref().is_some_and(|it| !it.is_finished()) {
            return;
        }
        let root = Question::Records(".".to_string(), RecordType::NS);
        let questions = [Some(root), state.silent.then(|| question.clone())];
        let server = self.clone();
        state.check = Some(tokio::spawn(async move {
            let questions = questions.iter().flatten();
            let mut answers: FuturesUnordered<_> =
                questions.map(|it| it.put_to(&server.check)).collect();
            while let Some(found) = answers.next().await {
                if is_answer(&found) {
                    server.heard(&found);
                    break;
                }
            }
        }));
    }

    /// What the server says, if it says anything at all within `patience`;
    /// then it has all the time there is for a question.
    async fn ask(
        self: &Arc<Self>,
        question: &Question,
        patience: Duration,
        moment: Duration,
    ) -> Found {
        let asked = Instant::now();
        let silent = self.state().silent;
        // Neither of the two is an answer, so neither ends when there is one.
        let is_there = async {
            if !silent {
                tokio::time::sleep(moment).await;
            }
            self.check(question);
            std::future::pending::<()>().await;
        };
        let is_gone = async {
            tokio::time::sleep(patience).await;
            if self.heard_since(asked) {
                std::future::pending::<()>().await;
            }
        };
        let found = tokio::select! {
            found = question.put_to(&self.resolver) => found,
            () = is_gone => Err(NetError::Timeout),
            () = is_there => Err(NetError::Timeout),
        };
        self.heard(&found);
        if matches!(found, Err(NetError::Timeout)) && !self.heard_since(asked) {
            self.state().silent = true;
        }
        found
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
