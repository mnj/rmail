//! Test helpers shared across the workspace (`test-support` feature).

use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
};

use crate::discovery::DnsRecord;
use crate::dnscheck::{Dns, Lookup, SpfVerdict, Srv};

pub mod start;

/// PEM certificate and key paths for a self-signed `localhost` certificate,
/// generated once per test process so TLS tests need no checked-in keys.
pub fn localhost_cert() -> (&'static str, &'static str) {
    static PATHS: OnceLock<(String, String)> = OnceLock::new();
    let (cert, key) = PATHS.get_or_init(|| {
        let generated = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("generating test certificate");
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "rmail-test-certs-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("creating certificate directory");
        let cert = dir.join("localhost.crt");
        let key = dir.join("localhost.key");
        std::fs::write(&cert, generated.cert.pem()).expect("writing certificate");
        std::fs::write(&key, generated.key_pair.serialize_pem()).expect("writing key");
        (
            cert.to_string_lossy().into_owned(),
            key.to_string_lossy().into_owned(),
        )
    });
    (cert.as_str(), key.as_str())
}

/// The certificate of [`localhost_cert`].
pub fn localhost_cert_der() -> CertificateDer<'static> {
    CertificateDer::from_pem_file(localhost_cert().0).expect("reading the test certificate")
}

/// A TLS client that trusts exactly [`localhost_cert`], stapled with exactly
/// `ocsp` (empty for nothing).
pub fn tls_client_config(ocsp: &[u8]) -> ClientConfig {
    let provider = Arc::new(crate::tls::provider());
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertificate {
            certificate: localhost_cert_der(),
            ocsp: ocsp.to_vec(),
            provider,
        }))
        .with_no_client_auth()
}

#[derive(Debug)]
struct PinnedCertificate {
    certificate: CertificateDer<'static>,
    ocsp: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if *end_entity == self.certificate && ocsp_response == self.ocsp {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(
                "unexpected certificate or OCSP staple".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A service run as its own process, by a stand-in for systemd. Stopped when
/// dropped.
struct Service {
    process: std::process::Child,
    /// Where it says that it has started.
    manager: std::os::unix::net::UnixDatagram,
    /// What it wrote to its standard output and error.
    output: PathBuf,
}

impl Service {
    fn start(binary: &str, root: &std::path::Path) -> Self {
        let name = format!("service-{:08x}", rand::random::<u32>());
        let (socket, output) = (root.join(&name), root.join(format!("{name}.out")));
        let manager =
            std::os::unix::net::UnixDatagram::bind(&socket).expect("standing in for systemd");
        manager.set_nonblocking(true).expect("not blocking");
        let file = std::fs::File::create(&output).expect("creating the output");
        let process = std::process::Command::new(binary)
            .env("RMAIL_CONFIG", root.join("config.toml"))
            .env("RMAIL_MAIL_ROOT", root.join("mail"))
            .env("NOTIFY_SOCKET", &socket)
            .stdout(file.try_clone().expect("one output"))
            .stderr(file)
            .spawn()
            .expect("starting the service");
        Self {
            process,
            manager,
            output,
        }
    }

    /// Its output, and the log it writes to once it knows where.
    fn said(&self) -> String {
        let mut said = std::fs::read_to_string(&self.output).unwrap_or_default();
        let logs = self.output.with_file_name("mail").join("logs");
        for log in std::fs::read_dir(logs).into_iter().flatten().flatten() {
            said += &std::fs::read_to_string(log.path()).unwrap_or_default();
        }
        said
    }

    fn is_running(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(None))
    }

    fn assert_running(&mut self) {
        if !self.is_running() {
            let status = self.process.wait();
            panic!("the service ended: {status:?}: {}", self.said());
        }
    }

    /// Whether it has said that it is ready since this was last asked.
    fn is_ready(&self) -> bool {
        let mut message = [0; 64];
        matches!(self.manager.recv(&mut message), Ok(read) if message[..read] == *b"READY=1")
    }

    /// Fails at once, with what the service said, if it ends instead.
    fn wait_until_ready(&mut self) {
        for _ in 0..6000 {
            if self.is_ready() {
                return;
            }
            self.assert_running();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the service did not become ready: {}", self.said());
    }

    /// Wait until it has ended with an error, and return what it said.
    fn refusal(mut self) -> String {
        for _ in 0..6000 {
            if !self.is_running() {
                let status = self.process.wait().expect("its status");
                assert_eq!(status.code(), Some(1), "{}", self.said());
                return self.said();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the service still runs: {}", self.said());
    }

    fn hang_up(&self) {
        let pid = self.process.id().to_string();
        let sent = std::process::Command::new("kill")
            .args(["-HUP", &pid])
            .status();
        assert!(sent.is_ok_and(|status| status.success()), "kill -HUP {pid}");
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let ended = self.process.try_wait();
            eprintln!("the service ended: {ended:?}; it said: {}", self.said());
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A daemon on a mail root of its own with the mailbox alice@example.test.
pub struct Daemon {
    service: Service,
    root: tempfile::TempDir,
}

/// Ways in which a configured certificate and key cannot be used.
pub const BROKEN_PAIRS: [&str; 6] = [
    "another key",
    "no key file",
    "an empty key file",
    "a key with a passphrase",
    "a key that is no key",
    "an empty certificate file",
];

impl Daemon {
    /// Start `binary` listening on `listeners` (the settings below
    /// `global.listeners` and an address each), with a certificate and key that
    /// are broken in the way `broken` says (one of [`BROKEN_PAIRS`]). Returns
    /// when the daemon says that it has started: until then a SIGHUP may end it.
    pub fn start(binary: &str, listeners: &[(&str, &str)], broken: &str) -> Self {
        let root = prepare_root(listeners, broken);
        let mut service = Service::start(binary, root.path());
        service.wait_until_ready();
        Self { service, root }
    }

    /// Start `binary` and send it SIGHUP while it is still waiting to read
    /// its configuration file, before it can have set anything up.
    #[cfg(unix)]
    pub fn start_with_early_hangup(binary: &str, listeners: &[(&str, &str)]) -> Self {
        use std::io::Write;
        let root = prepare_root(listeners, "another key");
        let config = root.path().join("config.toml");
        let text = std::fs::read(&config).expect("reading the configuration");
        std::fs::remove_file(&config).expect("making room for a pipe");
        let made = std::process::Command::new("mkfifo").arg(&config).status();
        assert!(made.is_ok_and(|status| status.success()), "mkfifo");
        let mut daemon = Self {
            service: Service::start(binary, root.path()),
            root,
        };
        // Opens for writing only once the daemon has it open for reading.
        let mut pipe = loop {
            use std::os::unix::fs::OpenOptionsExt;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).custom_flags(libc::O_NONBLOCK);
            match options.open(&config) {
                Ok(pipe) => break pipe,
                Err(_) => assert!(daemon.is_running(), "ended before reading anything"),
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        daemon.hang_up();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(daemon.is_running(), "ended by SIGHUP");
        // It may read the file again later.
        std::fs::remove_file(&config).expect("removing the pipe");
        std::fs::write(&config, &text).expect("writing the configuration");
        pipe.write_all(&text).expect("sending the configuration");
        drop(pipe);
        daemon.service.wait_until_ready();
        daemon
    }

    /// A file below the mail root.
    pub fn mail_path(&self, name: &str) -> std::path::PathBuf {
        self.root.path().join("mail").join(name)
    }

    /// Put the right certificate and key in place, without telling anyone.
    pub fn repair(&self) {
        let (cert, key) = localhost_cert();
        for (from, to) in [(cert, "cert.pem"), (key, "key.pem")] {
            std::fs::copy(from, self.root.path().join(to)).expect("repairing the pair");
        }
    }

    /// Ask for a reload, which otherwise waits for the next look at the files.
    pub fn hang_up(&self) {
        self.service.hang_up();
    }

    pub fn is_running(&mut self) -> bool {
        self.service.is_running()
    }
}

fn prepare_root(listeners: &[(&str, &str)], broken: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("creating a mail root");
    let path = |name: &str| root.path().join(name).to_string_lossy().into_owned();
    let (cert, key) = (path("cert.pem"), path("key.pem"));
    std::fs::copy(localhost_cert().0, &cert).expect("writing the certificate");
    let written = match broken {
        "another key" => Some(
            rcgen::KeyPair::generate()
                .expect("generating a key")
                .serialize_pem(),
        ),
        "no key file" => None,
        "an empty key file" => Some(String::new()),
        "a key with a passphrase" => Some(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n"
                .to_string(),
        ),
        "a key that is no key" => {
            Some("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n".to_string())
        }
        "an empty certificate file" => {
            std::fs::write(&cert, "").expect("emptying the certificate");
            Some(std::fs::read_to_string(localhost_cert().1).expect("reading the key"))
        }
        other => panic!("unknown way to break a pair: {other}"),
    };
    if let Some(pem) = written {
        std::fs::write(&key, pem).expect("writing the key");
    }
    let (config, db) = (path("config.toml"), path("rmail.db"));
    std::fs::write(
        &config,
        format!(
            "[global]\nmail_root = {:?}\ndb_path = {db:?}\n",
            path("mail")
        ),
    )
    .expect("writing the configuration");
    crate::db::init_db(&db).expect("creating the database");
    crate::db::add_mailbox(&db, "alice@example.test", Some("plain:secret"), None, None)
        .expect("creating a mailbox");
    let mut changes = std::collections::BTreeMap::from([
        ("global.hostname".to_string(), "mail.example.test".into()),
        ("global.tls_cert".to_string(), cert.into()),
        ("global.tls_key".to_string(), key.into()),
    ]);
    changes.extend(
        listeners
            .iter()
            .map(|(name, address)| (format!("global.listeners.{name}"), vec![*address].into())),
    );
    let mut connection = crate::settings::open(&db).expect("opening the settings");
    crate::settings::update(&mut connection, &changes).expect("storing the settings");
    root
}

/// A loopback address for a service that is about to start. Its port is not
/// one of those that the system hands out by itself, normally from 32768 on:
/// another test or program could be given such a one before the service has it.
pub fn free_address() -> String {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut given = GIVEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for _ in 0..1000 {
        let port = rand::Rng::gen_range(&mut rand::thread_rng(), 10_000..32_000);
        if !given.contains(&port) && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            given.push(port);
            return format!("127.0.0.1:{port}");
        }
    }
    panic!("no free port");
}

/// Connect to `address`, waiting for a daemon that is still starting.
pub async fn connect(address: &str) -> tokio::net::TcpStream {
    for _ in 0..600 {
        if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
            return stream;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("nothing listens on {address}");
}

/// A TLS connection to `address` that shows the certificate of
/// [`localhost_cert`], or the error.
pub async fn connect_tls(
    address: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let name = ServerName::try_from("localhost").expect("a server name");
    tokio_rustls::TlsConnector::from(Arc::new(tls_client_config(&[])))
        .connect(name, connect(address).await)
        .await
}

/// Wait until `address` shows the repaired certificate.
pub async fn wait_for_tls(
    daemon: &Daemon,
    address: &str,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    for _ in 0..100 {
        // Repeated: the daemon may not have been listening for it yet.
        daemon.hang_up();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Ok(stream) = connect_tls(address).await {
            return stream;
        }
    }
    panic!("no TLS on {address} after the repair");
}

/// Start a web server with each broken pair: it must answer over HTTPS all
/// the same, never in plaintext, and use the pair once it is repaired.
pub async fn check_web_server_with_broken_pairs(binary: &str, listener: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for broken in BROKEN_PAIRS {
        let address = free_address();
        let mut daemon = Daemon::start(binary, &[(listener, &address)], broken);
        let error = connect_tls(&address).await.err();
        let error = error.map(|error| error.to_string()).unwrap_or_default();
        assert!(
            error.contains("unexpected certificate"),
            "{broken}: a self-signed certificate is expected, not {error:?}"
        );
        let mut plain = connect(&address).await;
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        plain.write_all(request).await.expect("sending");
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer).await;
        assert!(!answer.starts_with(b"HTTP/"), "{broken}: plaintext answer");

        daemon.repair();
        wait_for_tls(&daemon, &address).await;
        assert!(daemon.is_running(), "{broken}");
    }
}

/// DNS answers without a network: what [`Zone::publish`] was given, and
/// nothing else.
#[derive(Default, Clone)]
pub struct Zone {
    txt: HashMap<String, Vec<String>>,
    mx: HashMap<String, Vec<(u16, String)>>,
    cname: HashMap<String, String>,
    srv: HashMap<String, Vec<Srv>>,
    ips: HashMap<String, Vec<IpAddr>>,
    ptr: HashMap<IpAddr, Vec<String>>,
    /// Every question fails, or never gets an answer.
    pub failing: bool,
    pub silent: bool,
}

impl Zone {
    /// A server called `host` at `ip`, with matching reverse DNS.
    pub fn of(host: &str, ip: &str) -> Self {
        let ip: IpAddr = ip.parse().expect("an address");
        let mut zone = Self::default();
        zone.ips.insert(host.to_string(), vec![ip]);
        zone.ptr.insert(ip, vec![host.to_string()]);
        zone
    }

    /// Publish `records` as they were suggested.
    pub fn publish(mut self, records: &[DnsRecord]) -> Self {
        for record in records {
            let name = record.name.clone();
            let mut fields = record.value.split(' ');
            let mut number = || {
                fields
                    .next()
                    .and_then(|field| field.parse().ok())
                    .unwrap_or(0)
            };
            let target = record
                .value
                .rsplit(' ')
                .next()
                .unwrap_or_default()
                .trim_end_matches('.')
                .to_string();
            match record.kind {
                "MX" => self.mx.entry(name).or_default().push((number(), target)),
                "CNAME" => {
                    self.cname.insert(name, target);
                }
                "SRV" => self.srv.entry(name).or_default().push(Srv {
                    priority: number(),
                    weight: number(),
                    port: number(),
                    target,
                }),
                _ => self.txt.entry(name).or_default().push(record.value.clone()),
            }
        }
        self
    }

    /// Replace the TXT records at `name`.
    pub fn txt(mut self, name: &str, values: &[&str]) -> Self {
        let values = values.iter().map(|value| value.to_string()).collect();
        self.txt.insert(name.to_string(), values);
        self
    }

    pub fn mx(mut self, name: &str, values: &[(u16, &str)]) -> Self {
        let values = values
            .iter()
            .map(|(preference, host)| (*preference, host.to_string()))
            .collect();
        self.mx.insert(name.to_string(), values);
        self
    }

    pub fn ips(mut self, name: &str, values: &[&str]) -> Self {
        let values = values
            .iter()
            .map(|ip| ip.parse().expect("an address"))
            .collect();
        self.ips.insert(name.to_string(), values);
        self
    }

    /// Replace the records at the names of `records`, as somebody does who
    /// enters them at a DNS provider.
    pub fn enter(mut self, records: &[DnsRecord]) -> Self {
        for record in records {
            match record.kind {
                "MX" => drop(self.mx.remove(&record.name)),
                "CNAME" => {
                    self.ips.remove(&record.name);
                }
                "SRV" => drop(self.srv.remove(&record.name)),
                _ => {
                    // Only the one that begins the same way.
                    let kind = record.value.split([' ', ';']).next().unwrap_or_default();
                    self.txt
                        .entry(record.name.clone())
                        .or_default()
                        .retain(|have| {
                            !have
                                .to_ascii_lowercase()
                                .starts_with(&kind.to_ascii_lowercase())
                        });
                }
            }
        }
        self.publish(records)
    }

    /// Everything filed under `name` is gone.
    pub fn without(mut self, name: &str) -> Self {
        self.txt.remove(name);
        self.mx.remove(name);
        self.cname.remove(name);
        self.srv.remove(name);
        if let Some(ips) = self.ips.remove(name) {
            for ip in ips {
                self.ptr.remove(&ip);
            }
        }
        self
    }

    async fn answer<T: Clone>(&self, found: Option<Vec<T>>) -> Lookup<T> {
        if self.silent {
            std::future::pending::<()>().await;
        }
        match found {
            _ if self.failing => Lookup::Failed("SERVFAIL".to_string()),
            Some(values) if !values.is_empty() => Lookup::Found(values),
            _ => Lookup::Missing,
        }
    }
}

impl Dns for Zone {
    async fn txt(&self, name: &str) -> Lookup<String> {
        self.answer(self.txt.get(name).cloned()).await
    }
    async fn mx(&self, name: &str) -> Lookup<(u16, String)> {
        self.answer(self.mx.get(name).cloned()).await
    }
    async fn cname(&self, name: &str) -> Lookup<String> {
        self.answer(self.cname.get(name).map(|target| vec![target.clone()]))
            .await
    }
    async fn srv(&self, name: &str) -> Lookup<Srv> {
        self.answer(self.srv.get(name).cloned()).await
    }
    async fn ips(&self, name: &str) -> Lookup<IpAddr> {
        // Like a resolver, follow a CNAME to its target's addresses.
        let name = self.cname.get(name).map_or(name, String::as_str);
        self.answer(self.ips.get(name).cloned()).await
    }
    async fn ptr(&self, ip: IpAddr) -> Lookup<String> {
        self.answer(self.ptr.get(&ip).cloned()).await
    }
    async fn spf(&self, domain: &str, ip: IpAddr, _helo: &str) -> SpfVerdict {
        let result = self.evaluate_spf(domain, ip, &mut 0);
        if result == "pass" {
            SpfVerdict::Pass
        } else {
            SpfVerdict::NotPass(result)
        }
    }
}

/// Every form in which the setup check prints a command of rMail itself. The
/// check's tests print each of them and nothing else, and those of
/// `rmail_ctl` and `rmail_queuectl` see that they understand them.
pub const PRINTED_COMMANDS: &[&str] = &[
    "rmail_ctl acme issue",
    "rmail_ctl acme issue --test",
    "rmail_ctl add-mailbox ACCOUNT",
    "rmail_ctl backup remote",
    "rmail_ctl dkim add DOMAIN SELECTOR",
    "rmail_ctl service paths --allow DIRECTORY",
    "rmail_ctl service restart --unit UNIT",
    "rmail_ctl service start --unit UNIT",
    "rmail_ctl set-password -- ACCOUNT",
    "rmail_ctl settings set KEY VALUE",
    "rmail_ctl setup-code",
    "rmail_queuectl list",
    "rmail_queuectl list --spool failed",
];

/// Whether `ip` is in `network` (`192.0.2.0/24`, or one address).
fn is_in(network: &str, ip: IpAddr) -> bool {
    let (address, length) = network.split_once('/').unwrap_or((network, ""));
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)) << 96, 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let (ours, whole) = bits(address);
    let length = length.parse().unwrap_or(whole);
    address.is_ipv4() == ip.is_ipv4() && (length == 0 || (ours ^ bits(ip).0) >> (128 - length) == 0)
}

impl Zone {
    /// RFC 7208 without macros, `exists` and `ptr`.
    pub fn evaluate_spf(&self, domain: &str, ip: IpAddr, lookups: &mut u32) -> &'static str {
        let records = self
            .txt
            .get(domain)
            .into_iter()
            .flatten()
            .filter(|record| {
                let mut terms = record.split_whitespace();
                terms
                    .next()
                    .is_some_and(|term| term.eq_ignore_ascii_case("v=spf1"))
            })
            .collect::<Vec<_>>();
        let record = match records.as_slice() {
            [] => return "none",
            [record] => record.to_ascii_lowercase(),
            _ => return "permerror",
        };
        let has = |name: &str| self.ips.get(name).is_some_and(|ips| ips.contains(&ip));
        let mut redirect = None;
        for term in record.split_whitespace().skip(1) {
            if let Some(target) = term.strip_prefix("redirect=") {
                redirect = Some(target);
                continue;
            }
            if term.contains('=') {
                continue;
            }
            let (result, term) = match term.as_bytes()[0] {
                b'-' => ("fail", &term[1..]),
                b'~' => ("softfail", &term[1..]),
                b'?' => ("neutral", &term[1..]),
                b'+' => ("pass", &term[1..]),
                _ => ("pass", term),
            };
            let (name, value) = term.split_once(':').unwrap_or((term, domain));
            if matches!(name, "a" | "mx" | "include") {
                *lookups += 1;
                if *lookups > 10 {
                    return "permerror";
                }
            }
            let matches = match name {
                "all" => true,
                "ip4" | "ip6" => is_in(value, ip),
                "a" => has(value),
                "mx" => self
                    .mx
                    .get(value)
                    .into_iter()
                    .flatten()
                    .any(|(_, host)| has(host)),
                "include" => match self.evaluate_spf(value, ip, lookups) {
                    "pass" => true,
                    "none" | "permerror" => return "permerror",
                    _ => false,
                },
                _ => return "permerror",
            };
            if matches {
                return result;
            }
        }
        match redirect {
            Some(target) => match self.evaluate_spf(target, ip, lookups) {
                "none" => "permerror",
                result => result,
            },
            None => "neutral",
        }
    }
}

/// The `checks` of a report without how much space is free, which others who
/// write to the same disk change between two looks.
#[must_use]
pub fn but_free_space(mut checks: serde_json::Value) -> serde_json::Value {
    let all = checks.as_array_mut().expect("a list of checks");
    for check in all.iter_mut().filter(|it| it["id"] == "disk_space") {
        let detail = check["detail"].as_str().expect("a text");
        let detail = detail.replace(|it: char| it.is_ascii_digit() || it == '.', "");
        check["detail"] = detail.into();
    }
    checks
}

/// A database nobody can read while this lives, as during a restore or on a
/// disk that hangs. Connections in use must have been given back.
pub struct Unreadable(rusqlite::Connection);

impl Unreadable {
    pub fn new(path: &std::path::Path) -> Self {
        // Readers of a database in WAL mode never wait. The copy is not in
        // that mode, and the pool opens it once the file is another.
        let copy = path.with_extension("copy");
        rusqlite::Connection::open(path)
            .and_then(|conn| conn.execute("VACUUM INTO ?1", [copy.to_string_lossy()]))
            .unwrap();
        for log in ["-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(log);
            let _ = std::fs::remove_file(name);
        }
        std::fs::rename(&copy, path).unwrap();
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        Self(conn)
    }

    pub fn release(self) {
        self.0.execute_batch("COMMIT").unwrap();
    }
}

/// A column that queries cannot find for now, so that those which need it
/// fail while the rest of the database is read as usual.
pub struct SetAside<'a> {
    path: &'a std::path::Path,
    table: &'a str,
    column: &'a str,
}

impl<'a> SetAside<'a> {
    pub fn new(path: &'a std::path::Path, table: &'a str, column: &'a str) -> Self {
        let this = Self {
            path,
            table,
            column,
        };
        this.rename(column, "set_aside");
        this
    }

    pub fn put_back(self) {
        self.rename("set_aside", self.column);
    }

    fn rename(&self, from: &str, to: &str) {
        let table = self.table;
        crate::sqlite_pool::connection(self.path)
            .unwrap()
            .execute_batch(&format!("ALTER TABLE {table} RENAME COLUMN {from} TO {to}"))
            .unwrap();
    }
}
