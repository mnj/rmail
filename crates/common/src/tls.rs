use crate::config::{Global, TlsMinimumVersion, TlsPolicy};
use anyhow::Context;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{fs, sync::Arc};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig, SupportedCipherSuite,
        crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
        sign::{CertifiedKey, SigningKey, SingleCertAndKey},
    },
};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};

#[derive(Clone)]
pub struct ServerTlsContext {
    pub acceptor: TlsAcceptor,
}

/// A certificate chain, its own certificate first, and the key to it.
pub struct ServerTlsMaterial {
    pub certificates: Vec<CertificateDer<'static>>,
    pub private_key: Arc<dyn SigningKey>,
    pub leaf_der: Vec<u8>,
    pub ocsp_response: Vec<u8>,
}

const MAX_OCSP_RESPONSE_BYTES: u64 = 1024 * 1024;

/// The key exchanges rMail offers and accepts, the preferred one first.
///
/// The first is a hybrid (RFC 10024): X25519 together with ML-KEM-768. Whoever
/// records the connection would have to break both, so a quantum computer that
/// breaks X25519 one day does not open what was recorded before.
const KEY_EXCHANGES: [&dyn SupportedKxGroup; 4] = [
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
    aws_lc_rs::kx_group::SECP384R1,
];

/// The cryptography of every TLS connection that rustls makes for rMail.
///
/// Handed to each configuration rather than left to rustls to choose: it
/// chooses by which crates happen to be compiled in, and panics when there are
/// two.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KEY_EXCHANGES.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// Whether a connection's key exchange was the hybrid one.
pub fn is_hybrid(group: Option<&dyn SupportedKxGroup>) -> bool {
    group.is_some_and(|group| group.name() == aws_lc_rs::kx_group::X25519MLKEM768.name())
}

/// Make [`provider`] the one that libraries find which build their TLS
/// configuration themselves. Only the first call does anything.
pub fn install_provider() {
    let _ = provider().install_default();
}

/// Where every HTTPS client of rMail starts. reqwest takes the installed
/// provider, and panics without one.
#[allow(clippy::disallowed_methods)]
pub fn https_client() -> reqwest::ClientBuilder {
    install_provider();
    reqwest::Client::builder()
}

pub type ServerTlsSender = tokio::sync::watch::Sender<Option<Arc<ServerTlsContext>>>;
pub type ServerTlsReceiver = tokio::sync::watch::Receiver<Option<Arc<ServerTlsContext>>>;

/// TLS for a web server. A configured certificate that cannot be loaded is
/// replaced by the self-signed one: the consoles are where it is repaired and
/// renewed, so they must come up.
pub fn web_tls_channel(
    global: &Global,
    component: &'static str,
) -> anyhow::Result<(ServerTlsSender, ServerTlsReceiver)> {
    let context = if global.tls.web_http_only {
        None
    } else {
        let effect = "HTTPS uses a self-signed certificate, which browsers warn about";
        let configured = load_configured(global, component, effect, |cert, key| {
            load_server_tls_context(cert, key, &global.tls)
        });
        match configured {
            Configured::Loaded(context) => Some(context),
            Configured::Not => Some(self_signed_context(global, &global.tls)?),
            Configured::Broken => {
                // The cipher suites or the OCSP response may be what is wrong.
                let policy = TlsPolicy {
                    cipher_suites: Vec::new(),
                    ocsp_response: None,
                    ..global.tls.clone()
                };
                Some(self_signed_context(global, &policy)?)
            }
        }
    };
    Ok(tokio::sync::watch::channel(context))
}

/// What became of the certificate and key in the settings when a service
/// started.
pub enum Configured<T> {
    /// None are configured.
    Not,
    /// They are configured but cannot be used; the log says why.
    Broken,
    Loaded(T),
}

impl<T> Configured<T> {
    pub fn is_configured(&self) -> bool {
        !matches!(self, Self::Not)
    }

    pub fn loaded(self) -> Option<T> {
        match self {
            Self::Loaded(context) => Some(context),
            Self::Not | Self::Broken => None,
        }
    }
}

/// Load the configured certificate and key with `load` when a service starts.
///
/// A pair that cannot be used must not keep the service from starting: mail
/// would stop arriving. The service then runs without TLS, `effect` says what
/// that means for it, and [`spawn_reloader`] takes the pair into use once it
/// is repaired.
pub fn load_configured<T>(
    global: &Global,
    component: &'static str,
    effect: &str,
    load: impl FnOnce(&str, &str) -> anyhow::Result<T>,
) -> Configured<T> {
    let loaded = match (&global.tls_cert, &global.tls_key) {
        (None, None) => return Configured::Not,
        (Some(cert), Some(key)) => load(cert, key),
        _ => Err(anyhow::anyhow!(
            "global.tls_cert and global.tls_key must be configured together"
        )),
    };
    match loaded {
        Ok(context) => Configured::Loaded(context),
        Err(error) => {
            crate::structured_log!("error", component, "tls_unavailable", {
                "error": format!("{error:#}"),
                "certificate": global.tls_cert,
                "key": global.tls_key,
                "effect": effect,
                "repair": "put a certificate and the private key that belongs to it at these paths, or renew the certificate \
                    in the console; the pair is taken into use within a minute, without a restart, but changed settings need one. These two commands print \
                    the same for a matching pair: `openssl x509 -noout -pubkey -in CERTIFICATE` and `openssl pkey -pubout -in KEY`",
            });
            Configured::Broken
        }
    }
}

/// TLS for the web consoles when no certificate is configured: a self-signed
/// one kept in `<mail_root>/tls` so browsers see the same certificate across
/// restarts. Configure `global.tls_cert`/`tls_key` (or ACME) to replace it.
fn self_signed_context(
    global: &Global,
    policy: &TlsPolicy,
) -> anyhow::Result<Arc<ServerTlsContext>> {
    let dir = std::path::Path::new(&global.mail_root).join("tls");
    let cert = dir.join("selfsigned.pem");
    let key = dir.join("selfsigned.key");
    let (cert_path, key_path) = (cert.to_string_lossy(), key.to_string_lossy());
    if let Ok(context) = load_server_tls_context(&cert_path, &key_path, policy) {
        return Ok(context);
    }
    let mut names = vec![
        global.server_hostname(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    names.dedup();
    let generated = rcgen::generate_simple_self_signed(names)
        .context("generating a self-signed certificate")?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(&cert, generated.cert.pem())
        .with_context(|| format!("writing {}", cert.display()))?;
    let key_pem = generated.key_pair.serialize_pem();
    write_private(&key, key_pem.as_bytes())
        .with_context(|| format!("writing {}", key.display()))?;
    crate::structured_log!("warn", "tls", "self_signed_generated", {
        "certificate": cert_path,
        "hint": "browsers will warn until a real certificate is installed (global.tls_cert)",
    });
    // Not from the files: the other web server may just be writing its own.
    let ocsp = read_ocsp_response(policy.ocsp_response.as_deref())?;
    let pem = generated.cert.pem();
    let material = server_tls_material(pem.as_bytes(), key_pem.as_bytes(), ocsp)?;
    server_tls_context(material, policy)
}

fn write_private(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents)
}

pub fn spawn_web_tls_reloader(
    sender: ServerTlsSender,
    cert_path: Option<String>,
    key_path: Option<String>,
    policy: TlsPolicy,
    component: &'static str,
) {
    if policy.web_http_only {
        return;
    }
    let (Some(cert_path), Some(key_path)) = (cert_path, key_path) else {
        return;
    };
    let Ok(trigger) = ReloadTrigger::new(&cert_path, &key_path, &policy) else {
        crate::structured_log!("error", component, "tls_reload_handler_failed", {});
        return;
    };
    // Until this works, a self-signed certificate is in use for want of it.
    let loaded = reload_server_tls_context(&sender, &cert_path, &key_path, &policy).is_ok();
    spawn_reloader(component, trigger, loaded, move || {
        reload_server_tls_context(&sender, &cert_path, &key_path, &policy)
    });
}

/// Reload a service's certificate whenever `trigger` says so. A pair that
/// cannot be used leaves the one in use alone, and is tried again at every
/// check, as it is when a service starts without one (`loaded` is false):
/// what was wrong may not show on the files, such as their permissions.
pub fn spawn_reloader(
    component: &'static str,
    mut trigger: ReloadTrigger,
    loaded: bool,
    mut reload: impl FnMut() -> anyhow::Result<()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    trigger.retry = !loaded;
    tokio::spawn(async move {
        let mut last_error = None;
        let mut loaded = loaded;
        loop {
            let reason = trigger.next().await;
            match reload() {
                Ok(()) => {
                    trigger.retry = false;
                    loaded = true;
                    crate::structured_log!("info", component, "tls_reloaded", { "reason": reason });
                }
                Err(error) => {
                    trigger.retry = true;
                    let error = Some(format!("{error:#}"));
                    if is_news(reason, &last_error, &error) {
                        let action = if loaded {
                            "keeping current TLS bundle"
                        } else {
                            "still without the configured certificate"
                        };
                        crate::structured_log!("error", component, "tls_reload_failed", { "reason": reason, "error": error, "action": action });
                    }
                    last_error = error;
                }
            }
        }
    })
}

/// Whether to log a failed reload: a retry only when it fails in another way
/// than the attempt before. The first one after a start repeats what
/// `tls_unavailable` has said.
fn is_news(reason: &str, last: &Option<String>, error: &Option<String>) -> bool {
    reason != "retry" || (last.is_some() && last != error)
}

/// How often certificate files are checked for changes.
const TLS_FILE_POLL: std::time::Duration = std::time::Duration::from_secs(30);
/// A change must hold still this long before it is loaded, so a certificate
/// and key replaced one after the other are picked up together.
const TLS_FILE_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

type FileFingerprint = Option<(std::time::SystemTime, u64, u64)>;

fn fingerprint(path: &std::path::Path) -> FileFingerprint {
    let meta = fs::metadata(path).ok()?;
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let inode = 0;
    Some((meta.modified().ok()?, meta.len(), inode))
}

/// Tells a TLS service when to reload its certificate: on SIGHUP, or when
/// the certificate, key or OCSP file changes (for example after an ACME
/// renewal).
pub struct ReloadTrigger {
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
    files: Vec<std::path::PathBuf>,
    seen: Vec<FileFingerprint>,
    poll: tokio::time::Interval,
    /// Trigger at every check, not only when something changed.
    retry: bool,
}

impl ReloadTrigger {
    pub fn new(cert_path: &str, key_path: &str, policy: &TlsPolicy) -> std::io::Result<Self> {
        let files = [
            Some(cert_path),
            Some(key_path),
            policy.ocsp_response.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(std::path::PathBuf::from)
        .collect::<Vec<_>>();
        let seen = files.iter().map(|path| fingerprint(path)).collect();
        let mut poll = tokio::time::interval(TLS_FILE_POLL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Ok(Self {
            #[cfg(unix)]
            hangup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
            files,
            seen,
            poll,
            retry: false,
        })
    }

    fn current(&self) -> Vec<FileFingerprint> {
        self.files.iter().map(|path| fingerprint(path)).collect()
    }

    /// Wait for the next reason to reload: `"signal"`, `"files_changed"` or
    /// `"retry"`.
    pub async fn next(&mut self) -> &'static str {
        loop {
            #[cfg(unix)]
            let signalled = tokio::select! {
                _ = self.hangup.recv() => true,
                _ = self.poll.tick() => false,
            };
            #[cfg(not(unix))]
            let signalled = {
                self.poll.tick().await;
                false
            };
            if signalled {
                self.seen = self.current();
                return "signal";
            }
            let mut current = self.current();
            if current == self.seen {
                if self.retry {
                    return "retry";
                }
                continue;
            }
            loop {
                tokio::time::sleep(TLS_FILE_SETTLE).await;
                let settled = self.current();
                if settled == current {
                    break;
                }
                current = settled;
            }
            self.seen = current;
            return "files_changed";
        }
    }
}

pub fn load_server_tls_context(
    cert_path: &str,
    key_path: &str,
    policy: &TlsPolicy,
) -> anyhow::Result<Arc<ServerTlsContext>> {
    let material = load_server_tls_material(cert_path, key_path, policy.ocsp_response.as_deref())?;
    server_tls_context(material, policy)
}

fn server_tls_context(
    material: ServerTlsMaterial,
    policy: &TlsPolicy,
) -> anyhow::Result<Arc<ServerTlsContext>> {
    let config = build_server_config(material, policy)?;
    Ok(Arc::new(ServerTlsContext {
        acceptor: TlsAcceptor::from(Arc::new(config)),
    }))
}

pub fn load_server_tls_material(
    cert_path: &str,
    key_path: &str,
    ocsp_path: Option<&str>,
) -> anyhow::Result<ServerTlsMaterial> {
    let certificates = fs::read(cert_path).context("opening cert file")?;
    let keys = fs::read(key_path).context("opening key file")?;
    server_tls_material(&certificates, &keys, read_ocsp_response(ocsp_path)?)
}

fn read_ocsp_response(path: Option<&str>) -> anyhow::Result<Vec<u8>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let metadata = fs::metadata(path).context("reading OCSP response metadata")?;
    if metadata.len() == 0 {
        anyhow::bail!("OCSP response file is empty");
    }
    if metadata.len() > MAX_OCSP_RESPONSE_BYTES {
        anyhow::bail!("OCSP response exceeds 1 MiB safety limit");
    }
    fs::read(path).context("reading DER OCSP response")
}

/// What is wrong with a key file that was read but has no key to the
/// certificate in it.
#[derive(Debug)]
struct KeyDefect(&'static str);

impl std::fmt::Display for KeyDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for KeyDefect {}

/// Why the key file has no key to this certificate, as opposed to files that
/// cannot be read or understood. Only a new pair helps.
pub fn key_defect(cert_path: &std::path::Path, key_path: &std::path::Path) -> Option<String> {
    let (certificates, keys) = (fs::read(cert_path).ok()?, fs::read(key_path).ok()?);
    let error = server_tls_material(&certificates, &keys, Vec::new()).err()?;
    error.is::<KeyDefect>().then(|| error.to_string())
}

/// Find the certificate and the key that belong together. Files may hold
/// several keys, and chains with the intermediate certificate first.
fn server_tls_material(
    cert_pem: &[u8],
    key_pem: &[u8],
    ocsp_response: Vec<u8>,
) -> anyhow::Result<ServerTlsMaterial> {
    let mut certificates = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .context("reading certs")?;
    if certificates.is_empty() {
        anyhow::bail!("no certificates found in cert file");
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(key_pem)
        .collect::<Result<Vec<_>, _>>()
        .context("reading the private key")?;
    if keys.is_empty() {
        let encrypted = String::from_utf8_lossy(key_pem).contains("BEGIN ENCRYPTED PRIVATE KEY");
        if encrypted {
            anyhow::bail!(
                "the private key is protected by a passphrase; rMail needs it without one"
            );
        }
        return Err(KeyDefect("no private keys found in key file").into());
    }
    keys.sort_by_key(|key| match key {
        PrivateKeyDer::Pkcs8(_) => 0,
        PrivateKeyDer::Pkcs1(_) => 1,
        _ => 2,
    });
    let mut usable = Vec::new();
    let mut unusable = None;
    for key in keys {
        match aws_lc_rs::sign::any_supported_type(&key) {
            Ok(key) => usable.push(key),
            Err(error) => unusable = Some(error),
        }
    }
    if let (true, Some(error)) = (usable.is_empty(), unusable) {
        return Err(error).context("loading the private key");
    }
    let pair = certificates.iter().enumerate().find_map(|(at, der)| {
        let key = usable.iter().find(|key| belongs_to(key.as_ref(), der))?;
        Some((at, key.clone()))
    });
    let private_key = match pair {
        Some((0, key)) => key,
        Some((at, key)) => {
            certificates = issuing_order(certificates, at);
            key
        }
        // A server only passes certificates on, so one that cannot be read
        // is no reason to refuse it.
        None if public_key(&certificates[0]).is_none() => usable.swap_remove(0),
        None => {
            let defect = KeyDefect("the private key does not belong to the certificate");
            return Err(defect.into());
        }
    };
    Ok(ServerTlsMaterial {
        leaf_der: certificates[0].to_vec(),
        certificates,
        private_key,
        ocsp_response,
    })
}

/// The bits of a certificate's public key.
fn public_key(der: &[u8]) -> Option<Vec<u8>> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    Some(certificate.public_key().subject_public_key.data.to_vec())
}

fn belongs_to(key: &dyn SigningKey, certificate: &[u8]) -> bool {
    let Some(own) = key.public_key() else {
        return false;
    };
    let Ok((_, own)) = SubjectPublicKeyInfo::from_der(own.as_ref()) else {
        return false;
    };
    public_key(certificate).is_some_and(|theirs| theirs == *own.subject_public_key.data)
}

/// The certificate at `leaf` first, then whoever issued each one before.
/// Certificates outside that chain keep their order at the end.
fn issuing_order(
    mut rest: Vec<CertificateDer<'static>>,
    leaf: usize,
) -> Vec<CertificateDer<'static>> {
    let mut chain = vec![rest.remove(leaf)];
    let issues = |issuer: &[u8], issued: &[u8]| match (
        X509Certificate::from_der(issuer),
        X509Certificate::from_der(issued),
    ) {
        (Ok((_, issuer)), Ok((_, issued))) => issuer.subject().as_raw() == issued.issuer().as_raw(),
        _ => false,
    };
    while let Some(next) = rest
        .iter()
        .position(|candidate| issues(candidate, &chain[chain.len() - 1]))
    {
        chain.push(rest.remove(next));
    }
    chain.append(&mut rest);
    chain
}

pub fn build_server_config(
    material: ServerTlsMaterial,
    policy: &TlsPolicy,
) -> anyhow::Result<ServerConfig> {
    let versions = match policy.minimum_version {
        TlsMinimumVersion::Tls12 => vec![
            &tokio_rustls::rustls::version::TLS13,
            &tokio_rustls::rustls::version::TLS12,
        ],
        TlsMinimumVersion::Tls13 => vec![&tokio_rustls::rustls::version::TLS13],
    };
    let provider = CryptoProvider {
        cipher_suites: cipher_suites(policy)?,
        ..provider()
    };
    // Not `with_single_cert`: it refuses certificates that rustls cannot read,
    // such as X.509 v1 ones.
    let mut certified = CertifiedKey::new(material.certificates, material.private_key);
    if !material.ocsp_response.is_empty() {
        certified.ocsp = Some(material.ocsp_response);
    }
    Ok(ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .context("configuring TLS versions and cipher suites")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}

pub fn reload_server_tls_context(
    sender: &tokio::sync::watch::Sender<Option<Arc<ServerTlsContext>>>,
    cert_path: &str,
    key_path: &str,
    policy: &TlsPolicy,
) -> anyhow::Result<()> {
    sender.send_replace(Some(load_server_tls_context(cert_path, key_path, policy)?));
    Ok(())
}

fn cipher_suites(policy: &TlsPolicy) -> anyhow::Result<Vec<SupportedCipherSuite>> {
    if policy.cipher_suites.is_empty() {
        return Ok(aws_lc_rs::DEFAULT_CIPHER_SUITES.to_vec());
    }
    policy
        .cipher_suites
        .iter()
        .map(|name| {
            aws_lc_rs::ALL_CIPHER_SUITES
                .iter()
                .copied()
                .find(|suite| format!("{:?}", suite.suite()) == *name)
                .ok_or_else(|| anyhow::anyhow!("unsupported TLS cipher suite {name:?}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::{CertificateParams, KeyPair};

    fn global(mail_root: &std::path::Path, extra: &str) -> Global {
        let text = format!(
            "mail_root = \"{}\"\ndb_path = \"rmail.db\"\n{extra}",
            mail_root.display()
        );
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn web_tls_falls_back_to_a_persistent_self_signed_certificate() {
        let temp = tempfile::tempdir().unwrap();
        let config = global(temp.path(), "");
        let (_, receiver) = web_tls_channel(&config, "test").unwrap();
        assert!(receiver.borrow().is_some());
        let cert = temp.path().join("tls/selfsigned.pem");
        let first = fs::read_to_string(&cert).unwrap();
        assert!(first.contains("BEGIN CERTIFICATE"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(temp.path().join("tls/selfsigned.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The same certificate is reused on the next start.
        web_tls_channel(&config, "test").unwrap();
        assert_eq!(fs::read_to_string(&cert).unwrap(), first);
    }

    #[test]
    fn web_tls_stays_off_for_proxied_http_only_setups() {
        let temp = tempfile::tempdir().unwrap();
        let config = global(temp.path(), "[tls]\nweb_http_only = true\n");
        let (_, receiver) = web_tls_channel(&config, "test").unwrap();
        assert!(receiver.borrow().is_none());
        assert!(!temp.path().join("tls").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn reload_trigger_fires_once_replaced_files_settle() {
        let temp = tempfile::tempdir().unwrap();
        let cert = temp.path().join("cert.pem");
        let key = temp.path().join("key.pem");
        fs::write(&cert, "one").unwrap();
        fs::write(&key, "one").unwrap();
        let mut trigger = ReloadTrigger::new(
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
            &TlsPolicy::default(),
        )
        .unwrap();
        let unchanged =
            tokio::time::timeout(std::time::Duration::from_secs(95), trigger.next()).await;
        assert!(unchanged.is_err(), "no change must not trigger a reload");

        fs::write(&key, "two, longer").unwrap();
        fs::write(&cert, "two, longer").unwrap();
        let reason = tokio::time::timeout(std::time::Duration::from_secs(60), trigger.next())
            .await
            .expect("changed files trigger a reload");
        assert_eq!(reason, "files_changed");
        let again = tokio::time::timeout(std::time::Duration::from_secs(95), trigger.next()).await;
        assert!(again.is_err(), "a change is reported once");
    }

    #[test]
    fn rejects_unknown_cipher_suite() {
        let policy = TlsPolicy {
            cipher_suites: vec!["TLS_FAKE_SUITE".into()],
            ..TlsPolicy::default()
        };
        assert!(cipher_suites(&policy).is_err());
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    /// The SEC1 form of a P-256 key, as `openssl ecparam -genkey` writes it.
    fn sec1(key: &KeyPair) -> String {
        let der = key.serialize_der();
        let inner = [0x04, 0x6d, 0x30, 0x6b];
        let at = der.windows(4).position(|bytes| bytes == inner).unwrap();
        let parameters = pem("EC PARAMETERS", &[6, 8, 42, 134, 72, 206, 61, 3, 1, 7]);
        parameters + &pem("EC PRIVATE KEY", &der[at + 2..at + 2 + 0x6d])
    }

    fn material(certificates: &str, keys: &str) -> anyhow::Result<ServerTlsMaterial> {
        server_tls_material(certificates.as_bytes(), keys.as_bytes(), Vec::new())
    }

    /// A root, an intermediate and a server certificate, with the last one's key.
    fn chain() -> ([rcgen::Certificate; 3], KeyPair) {
        let named = |name: &str, ca: bool| {
            let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            if ca {
                params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            }
            params
        };
        let keys = [(); 3].map(|()| KeyPair::generate().unwrap());
        let root = named("root.test", true).self_signed(&keys[0]).unwrap();
        let issuing = named("issuing.test", true)
            .signed_by(&keys[1], &root, &keys[0])
            .unwrap();
        let server = named("mail.test", false)
            .signed_by(&keys[2], &issuing, &keys[1])
            .unwrap();
        let [_, _, key] = keys;
        ([root, issuing, server], key)
    }

    #[test]
    fn the_key_that_belongs_to_the_certificate_is_found_in_every_pem_form() {
        let [ours, other] = [(); 2].map(|()| KeyPair::generate().unwrap());
        let certificate = CertificateParams::new(vec!["mail.test".into()])
            .unwrap()
            .self_signed(&ours)
            .unwrap();
        for keys in [
            ours.serialize_pem(),
            sec1(&ours),
            // The first key in the file, or the preferred form, may be another's.
            sec1(&other) + &ours.serialize_pem(),
            other.serialize_pem() + &sec1(&ours),
            other.serialize_pem() + &ours.serialize_pem(),
        ] {
            let found = material(&certificate.pem(), &keys).unwrap();
            assert!(belongs_to(found.private_key.as_ref(), certificate.der()));
        }
        let mismatch = material(&certificate.pem(), &(other.serialize_pem() + &sec1(&other)));
        assert_eq!(
            mismatch.err().unwrap().to_string(),
            "the private key does not belong to the certificate"
        );
    }

    #[test]
    fn a_chain_in_the_wrong_order_is_put_right() {
        let ([root, issuing, server], key) = chain();
        let right = [server.der(), issuing.der(), root.der()];
        for file in [
            [&server, &issuing, &root],
            [&issuing, &server, &root],
            [&root, &issuing, &server],
        ] {
            let certificates = file.map(|one| one.pem()).concat();
            let found = material(&certificates, &key.serialize_pem()).unwrap();
            assert_eq!(found.certificates.iter().collect::<Vec<_>>(), right);
            assert_eq!(found.leaf_der, server.der().to_vec());
        }
        // One that starts right is served as it is, whatever follows.
        let certificates = [&server, &root, &issuing].map(|one| one.pem()).concat();
        let found = material(&certificates, &key.serialize_pem()).unwrap();
        assert_eq!(found.certificates[1], *root.der());
    }

    #[test]
    fn certificates_that_cannot_be_read_are_served_anyway() {
        // Stands for X.509 v1, which rcgen does not write: rustls refuses to
        // read a critical extension it does not know, just like the version.
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let mut extension =
            rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![5, 0]);
        extension.set_criticality(true);
        params.custom_extensions.push(extension);
        let certificate = params.self_signed(&key).unwrap();
        assert!(
            tokio_rustls::rustls::server::ParsedCertificate::try_from(certificate.der()).is_err(),
            "rustls reads it, so this proves nothing"
        );
        for certificate in [certificate.pem(), pem("CERTIFICATE", &[0x30, 0])] {
            let material = material(&certificate, &key.serialize_pem()).unwrap();
            build_server_config(material, &TlsPolicy::default()).unwrap();
        }
    }

    #[test]
    fn keys_that_cannot_be_used_say_why() {
        let certificate = fs::read_to_string(crate::test_support::localhost_cert().0).unwrap();
        for (keys, reason) in [
            (String::new(), "no private keys found"),
            (pem("ENCRYPTED PRIVATE KEY", &[0x30, 0]), "passphrase"),
            (pem("PRIVATE KEY", &[0x30, 0]), "loading the private key"),
        ] {
            let error = material(&certificate, &keys).err().unwrap();
            assert!(error.to_string().contains(reason), "{error:#}");
        }
    }

    #[test]
    fn a_broken_pair_does_not_keep_a_web_server_from_starting() {
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("other.key");
        fs::write(&key, KeyPair::generate().unwrap().serialize_pem()).unwrap();
        let (cert, own_key) = crate::test_support::localhost_cert();
        let mut config = global(temp.path(), "");
        config.tls_cert = Some(cert.to_string());
        config.tls_key = Some(key.to_string_lossy().into_owned());
        let (_, receiver) = web_tls_channel(&config, "test").unwrap();
        assert!(receiver.borrow().is_some(), "never plain HTTP instead");
        assert!(temp.path().join("tls/selfsigned.pem").exists());

        // Nor does a wrong policy; its minimum version still holds.
        config.tls_key = Some(own_key.to_string());
        config.tls.cipher_suites = vec!["TLS_FAKE_SUITE".into()];
        config.tls.ocsp_response = Some("/missing/ocsp.der".into());
        assert!(web_tls_channel(&config, "test").is_ok());

        config.tls_key = None;
        let effect = "";
        let half = load_configured(&config, "test", effect, |_, _| Ok(()));
        assert!(matches!(half, Configured::Broken) && half.is_configured());
    }

    #[tokio::test(start_paused = true)]
    async fn a_broken_pair_is_tried_again_until_it_works() {
        let trigger = ReloadTrigger::new("/missing/c", "/missing/k", &TlsPolicy::default());
        let (tried, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let mut left = 3;
        let task = spawn_reloader("test", trigger.unwrap(), false, move || {
            left -= 1;
            tried.send(left).unwrap();
            anyhow::ensure!(left == 0, "still broken");
            Ok(())
        });
        // Nothing about the files changes, as after a `chmod`.
        for expected in [2, 1, 0] {
            assert_eq!(attempts.recv().await, Some(expected));
        }
        let more = tokio::time::timeout(TLS_FILE_POLL * 5, attempts.recv()).await;
        assert!(
            more.is_err(),
            "a pair in use is only reloaded when it changes"
        );
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_reload_is_tried_again_although_no_file_changes() {
        let temp = tempfile::tempdir().unwrap();
        let cert = temp.path().join("cert.pem");
        fs::write(&cert, "one").unwrap();
        let (cert_path, policy) = (cert.to_str().unwrap(), TlsPolicy::default());
        let trigger = ReloadTrigger::new(cert_path, cert_path, &policy).unwrap();
        let (tried, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let mut left = 3;
        let task = spawn_reloader("test", trigger, true, move || {
            left -= 1;
            tried.send(left).unwrap();
            anyhow::ensure!(left == 0, "not readable");
            Ok(())
        });
        let wait = TLS_FILE_POLL * 5;
        assert!(tokio::time::timeout(wait, attempts.recv()).await.is_err());
        fs::write(&cert, "two, longer").unwrap();
        for expected in [2, 1, 0] {
            assert_eq!(attempts.recv().await, Some(expected));
        }
        assert!(tokio::time::timeout(wait, attempts.recv()).await.is_err());
        task.abort();
    }

    #[test]
    fn a_failure_that_repeats_is_logged_once() {
        let (one, other) = (Some("one".to_string()), Some("other".to_string()));
        assert!(is_news("files_changed", &None, &one));
        assert!(!is_news("retry", &one, &one));
        assert!(is_news("retry", &one, &other));
        assert!(is_news("signal", &one, &one), "somebody asked");
        assert!(!is_news("retry", &None, &one), "the start has logged it");
    }

    #[test]
    fn ocsp_response_is_required_to_be_nonempty_and_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let empty = temp.path().join("empty.der");
        fs::File::create(&empty).unwrap();
        let (cert_path, key_path) = crate::test_support::localhost_cert();
        assert!(load_server_tls_material(cert_path, key_path, empty.to_str()).is_err());

        let oversized = temp.path().join("oversized.der");
        fs::File::create(&oversized)
            .unwrap()
            .set_len(MAX_OCSP_RESPONSE_BYTES + 1)
            .unwrap();
        assert!(load_server_tls_material(cert_path, key_path, oversized.to_str()).is_err());
    }

    use tokio_rustls::rustls::{
        self, ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
        version::{TLS12, TLS13},
    };

    /// What the listeners use, with a certificate for `localhost` of this kind.
    fn listener(key: &KeyPair) -> (ServerConfig, CertificateDer<'static>) {
        let certificate = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(key)
            .unwrap();
        let material = material(&certificate.pem(), &key.serialize_pem()).unwrap();
        let config = build_server_config(material, &TlsPolicy::default()).unwrap();
        (config, certificate.der().clone())
    }

    /// A client that offers `groups` in this order, with a key share for the
    /// first one only.
    fn client(
        trusted: &CertificateDer<'static>,
        version: &'static SupportedProtocolVersion,
        groups: &[&'static dyn SupportedKxGroup],
    ) -> ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(trusted.clone()).unwrap();
        let provider = CryptoProvider {
            kx_groups: groups.to_vec(),
            ..provider()
        };
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    /// Connect, send a byte each way, and say what both ends agreed on. A
    /// resumed TLS 1.2 session has no key exchange.
    async fn agreed(
        server: &Arc<ServerConfig>,
        client: &Arc<ClientConfig>,
    ) -> std::io::Result<(ProtocolVersion, Option<NamedGroup>, HandshakeKind)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, far) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server.clone());
        let connector = tokio_rustls::TlsConnector::from(client.clone());
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let (accepted, connected) =
            tokio::join!(acceptor.accept(far), connector.connect(name, near));
        let (mut accepted, mut connected) = (accepted?, connected?);
        // Session tickets come with the first data.
        accepted.write_all(b"s").await?;
        connected.read_u8().await?;
        connected.write_all(b"c").await?;
        accepted.read_u8().await?;
        let ours = accepted.get_ref().1;
        let theirs = connected.get_ref().1;
        let group = ours.negotiated_key_exchange_group().map(|it| it.name());
        assert_eq!(
            theirs.negotiated_key_exchange_group().map(|it| it.name()),
            group
        );
        let expected = group == Some(NamedGroup::X25519MLKEM768);
        assert_eq!(is_hybrid(theirs.negotiated_key_exchange_group()), expected);
        Ok((
            ours.protocol_version().unwrap(),
            group,
            ours.handshake_kind().unwrap(),
        ))
    }

    fn keys() -> [KeyPair; 2] {
        [&rcgen::PKCS_RSA_SHA256, &rcgen::PKCS_ECDSA_P256_SHA256]
            .map(|kind| KeyPair::generate_for(kind).unwrap())
    }

    #[tokio::test]
    async fn listeners_agree_on_the_hybrid_and_on_every_group_from_before() {
        use NamedGroup::*;
        let [hybrid, x25519, p256, p384] = KEY_EXCHANGES;
        for key in keys() {
            let (server, certificate) = listener(&key);
            let server = Arc::new(server);
            for (groups, on_13, on_12) in [
                // As browsers and mail apps offer them. TLS 1.2 has no hybrid.
                (KEY_EXCHANGES.to_vec(), X25519MLKEM768, Some(X25519)),
                (vec![hybrid], X25519MLKEM768, None),
                (vec![x25519], X25519, Some(X25519)),
                (vec![p256], secp256r1, Some(secp256r1)),
                (vec![p384], secp384r1, Some(secp384r1)),
            ] {
                let modern = Arc::new(client(&certificate, &TLS13, &groups));
                assert_eq!(
                    agreed(&server, &modern).await.unwrap(),
                    (ProtocolVersion::TLSv1_3, Some(on_13), HandshakeKind::Full)
                );
                let old = Arc::new(client(&certificate, &TLS12, &groups));
                let expected =
                    on_12.map(|group| (ProtocolVersion::TLSv1_2, Some(group), HandshakeKind::Full));
                assert_eq!(agreed(&server, &old).await.ok(), expected);
            }
        }
    }

    #[tokio::test]
    async fn a_client_is_asked_again_when_its_key_share_is_for_another_group() {
        let (server, certificate) = listener(&KeyPair::generate().unwrap());
        // Its share is for a group that the server does not know.
        let unknown = aws_lc_rs::kx_group::MLKEM1024;
        for known in KEY_EXCHANGES {
            let client = client(&certificate, &TLS13, &[unknown, known]);
            let (_, group, kind) = agreed(&Arc::new(server.clone()), &Arc::new(client))
                .await
                .unwrap();
            assert_eq!(group, Some(known.name()));
            assert_eq!(kind, HandshakeKind::FullWithHelloRetryRequest);
        }
    }

    #[tokio::test]
    async fn sessions_are_resumed_and_keep_the_hybrid() {
        for key in keys() {
            let (server, certificate) = listener(&key);
            let server = Arc::new(server);
            // TLS 1.3 exchanges new keys each time.
            let hybrid = Some(NamedGroup::X25519MLKEM768);
            for (version, groups) in [
                (&TLS13, [hybrid, hybrid]),
                (&TLS12, [Some(NamedGroup::X25519), None]),
            ] {
                let client = Arc::new(client(&certificate, version, &KEY_EXCHANGES));
                let kinds = [HandshakeKind::Full, HandshakeKind::Resumed];
                for expected in groups.into_iter().zip(kinds) {
                    let (_, group, kind) = agreed(&server, &client).await.unwrap();
                    assert_eq!((group, kind), expected);
                }
            }
        }
    }

    /// rMail's own clients reach servers that know nothing of the hybrid.
    #[tokio::test]
    async fn own_clients_offer_the_hybrid_and_make_do_without() {
        let (server, certificate) = listener(&KeyPair::generate().unwrap());
        let client = Arc::new(client(&certificate, &TLS13, &KEY_EXCHANGES));
        for only in KEY_EXCHANGES {
            let mut server = server.clone();
            server = ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
                kx_groups: vec![only],
                ..provider()
            }))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(server.cert_resolver.clone());
            let (_, group, _) = agreed(&Arc::new(server), &client).await.unwrap();
            assert_eq!(group, Some(only.name()));
        }
    }

    #[test]
    fn every_cipher_suite_that_can_be_set_is_still_known() {
        // As in the description of `global.tls.cipher_suites`' names so far.
        let names = [
            "TLS13_AES_256_GCM_SHA384",
            "TLS13_AES_128_GCM_SHA256",
            "TLS13_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ];
        let set = |names: &[&str]| {
            cipher_suites(&TlsPolicy {
                cipher_suites: names.iter().map(ToString::to_string).collect(),
                ..TlsPolicy::default()
            })
            .unwrap()
        };
        // Without a setting it is these, in this order.
        assert_eq!(set(&names), set(&[]));
        assert_eq!(set(&names[4..5]).len(), 1);
    }
}
