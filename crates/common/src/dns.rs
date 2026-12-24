//! DNS resolvers.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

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

/// Asks the machine's name servers, and hides a bad one behind a good one.
///
/// The library ends a question with the first server that finds nothing or
/// refuses it. Here the others are asked as well, because one of them may know
/// better, and mail for a name that seems not to exist is returned.
pub struct Resolver {
    together: TokioResolver,
    /// One for each server, when there are several.
    alone: Vec<TokioResolver>,
}

impl Resolver {
    pub fn new(config: ResolverConfig, options: ResolverOpts) -> Result<Self, NetError> {
        let servers = config.name_servers();
        let alone = if servers.len() > 1 { servers } else { &[] };
        let alone = alone
            .iter()
            .map(|server| {
                let (domain, search) = (config.domain().cloned(), config.search().to_vec());
                let config = ResolverConfig::from_parts(domain, search, vec![server.clone()]);
                resolver(config, options.clone())
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            together: resolver(config, options)?,
            alone,
        })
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
        let found = self
            .ask(|resolver| resolver.lookup(name, record_type))
            .await?;
        let records = found.answers().iter();
        Ok(records
            .filter(|record| record.record_type() == record_type)
            .cloned()
            .collect())
    }

    pub async fn lookup_ip(&self, host: &str) -> Result<Vec<IpAddr>, NetError> {
        let found = self.ask(|resolver| resolver.lookup_ip(host)).await?;
        Ok(found.iter().collect())
    }

    /// The name an address goes by, if it has one.
    pub async fn host_name(&self, ip: IpAddr) -> Option<String> {
        let found = self
            .ask(|resolver| resolver.reverse_lookup(ip))
            .await
            .ok()?;
        found
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(name) => Some(name.to_utf8().trim_end_matches('.').to_string()),
                _ => None,
            })
    }

    async fn ask<'a, T, F>(
        &'a self,
        question: impl Fn(&'a TokioResolver) -> F,
    ) -> Result<T, NetError>
    where
        F: Future<Output = Result<T, NetError>>,
    {
        let mut error = match question(&self.together).await {
            // The result only once every server was asked.
            failed @ Err(NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))) => {
                return failed;
            }
            Err(error @ NetError::Dns(_)) => error,
            done => return done,
        };
        let mut answers = self
            .alone
            .iter()
            .map(question)
            .collect::<FuturesUnordered<_>>();
        while let Some(answer) = answers.next().await {
            match answer {
                Ok(found) => return Ok(found),
                Err(other) if weight(&other) > weight(&error) => error = other,
                Err(_) => {}
            }
        }
        Err(error)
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
        assert_eq!(resolver.alone.len(), 2);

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
