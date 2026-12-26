use crate::net::TcpListenerConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Where the package (and the documented source install) puts the
/// configuration file.
pub const INSTALLED_CONFIG: &str = "/etc/rmail/config.toml";
/// The sample used when running from the source tree without an installation.
const SOURCE_TREE_CONFIG: &str = "config/example.toml";

/// The configuration file the command-line tools use when none is named:
/// `RMAIL_CONFIG`, else the installed one, else the source tree's sample.
pub fn default_config_path() -> String {
    pick_config_path(
        std::env::var("RMAIL_CONFIG").ok(),
        Path::new(INSTALLED_CONFIG),
    )
}

fn pick_config_path(from_env: Option<String>, installed: &Path) -> String {
    match from_env {
        Some(path) => path,
        // One that cannot be looked at is there: reading it then says why,
        // where the sample would quietly name other data.
        None if installed.try_exists().unwrap_or(true) => installed.display().to_string(),
        None => SOURCE_TREE_CONFIG.to_string(),
    }
}

/// The mail root the command-line tools use when none is named:
/// `RMAIL_MAIL_ROOT`, else the configured one, else `./mail` in a source tree.
pub fn default_mail_root() -> anyhow::Result<String> {
    if let Ok(root) = std::env::var("RMAIL_MAIL_ROOT") {
        return Ok(root);
    }
    let path = default_config_path();
    if path == SOURCE_TREE_CONFIG {
        return Ok("./mail".to_string());
    }
    Ok(StoragePaths::read(&path)?.mail_root)
}

/// The storage locations a configuration file names, read without touching
/// the database (which [`Config::load`] creates when it is missing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePaths {
    pub mail_root: String,
    pub db_path: String,
}

impl StoragePaths {
    pub fn read(config_path: &str) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        struct File {
            global: Paths,
        }
        #[derive(Deserialize)]
        struct Paths {
            mail_root: String,
            db_path: String,
        }
        let text = fs::read_to_string(config_path)
            .map_err(|error| anyhow::anyhow!("reading {config_path}: {error}"))?;
        let file: File = toml::from_str(&text)
            .map_err(|error| anyhow::anyhow!("parsing {config_path}: {error}"))?;
        Ok(Self {
            mail_root: file.global.mail_root,
            db_path: file.global.db_path,
        })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Global {
    pub mail_root: String,
    /// Fully qualified domain name this server announces in SMTP/LMTP
    /// greetings, EHLO/HELO and Received headers. Defaults to the system
    /// hostname; see [`Global::server_hostname`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Durable SMTP tracking retention and pruning limits.
    #[serde(default)]
    pub tracking: TrackingConfig,
    /// Process-wide TCP listener behavior. Explicit listen address arrays still
    /// choose IPv4-only, IPv6-only, or combined listeners per service.
    #[serde(default)]
    pub tcp_listener: TcpListenerConfig,
    /// Preferred listener configuration. Each service is a list of complete
    /// socket addresses, such as `["[::]:25"]` or
    /// `["0.0.0.0:25", "[::]:25"]`.
    #[serde(default)]
    pub listeners: ListenerEndpoints,
    /// Secret used to sign webmail session cookies.
    pub webmail_session_secret: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    #[serde(default)]
    pub tls: TlsPolicy,
    /// error, warn, info (default) or debug.
    #[serde(default = "default_log_level")]
    pub log_level: Option<String>,
    /// Daemons that have to be running for this server to count as healthy
    /// once they have been started on it; the rest are optional.
    #[serde(default = "default_expected_services")]
    pub expected_services: Vec<String>,
    /// The SQLite database that holds mailboxes, routing and every setting
    /// other than `mail_root` and `db_path`.
    pub db_path: String,
    /// Optional web admin username for the lightweight web UI
    pub web_admin_user: Option<String>,
    /// Argon2 password hash for administrative web UI access (optional)
    pub web_admin_password_hash: Option<String>,
    /// Base URL that plain-HTTP requests on `listeners.http` are redirected
    /// to. Empty redirects to `https://` on the requested host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_redirect_url: Option<String>,
    /// If true, enforce DMARC policies (reject/quarantine) at SMTP time for inbound mail
    pub enforce_dmarc: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct TlsPolicy {
    #[serde(default)]
    pub minimum_version: TlsMinimumVersion,
    /// Rustls cipher-suite names. Empty uses the safe Rustls defaults.
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    /// DER-encoded OCSP response to staple with the configured certificate.
    pub ocsp_response: Option<String>,
    /// Keep admin web and webmail on HTTP when a reverse proxy terminates TLS.
    #[serde(default)]
    pub web_http_only: bool,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            minimum_version: TlsMinimumVersion::Tls12,
            cipher_suites: Vec::new(),
            ocsp_response: None,
            web_http_only: false,
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
pub enum TlsMinimumVersion {
    #[default]
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy)]
pub struct TrackingConfig {
    /// Remove events older than this many days; zero disables age pruning.
    #[serde(default = "default_tracking_retention_days")]
    pub retention_days: u32,
    /// Retain at most this many events; zero disables count pruning.
    #[serde(default = "default_tracking_max_events")]
    pub max_events: u64,
    /// Retain at most this many events of mail that was not taken, which do
    /// not count towards `max_events`; zero disables this limit.
    #[serde(default = "default_tracking_max_refused_events")]
    pub max_refused_events: u64,
    #[serde(default = "default_tracking_prune_interval_seconds")]
    pub prune_interval_seconds: u64,
    #[serde(default = "default_tracking_prune_batch_size")]
    pub prune_batch_size: u32,
}

impl Default for TrackingConfig {
    fn default() -> Self {
        Self {
            retention_days: default_tracking_retention_days(),
            max_events: default_tracking_max_events(),
            max_refused_events: default_tracking_max_refused_events(),
            prune_interval_seconds: default_tracking_prune_interval_seconds(),
            prune_batch_size: default_tracking_prune_batch_size(),
        }
    }
}

fn default_log_level() -> Option<String> {
    Some("info".to_string())
}

fn default_expected_services() -> Vec<String> {
    ["smtpd", "imapd", "outbound", "webmail"]
        .map(str::to_string)
        .to_vec()
}

fn default_tracking_retention_days() -> u32 {
    30
}
fn default_tracking_max_events() -> u64 {
    2_000_000
}
fn default_tracking_max_refused_events() -> u64 {
    200_000
}
fn default_tracking_prune_interval_seconds() -> u64 {
    3_600
}
fn default_tracking_prune_batch_size() -> u32 {
    10_000
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ListenerEndpoints {
    pub smtp: Option<Vec<String>>,
    /// Local Mail Transfer Protocol endpoints. Empty by default.
    pub lmtp: Option<Vec<String>>,
    pub submission: Option<Vec<String>>,
    pub smtps: Option<Vec<String>>,
    pub imap: Option<Vec<String>>,
    pub imaps: Option<Vec<String>>,
    /// POP3 (STLS) endpoints, usually port 110, served by the IMAP daemon.
    /// Empty (disabled) by default.
    pub pop3: Option<Vec<String>>,
    /// Implicit-TLS POP3 endpoints, usually port 995. Empty by default.
    pub pop3s: Option<Vec<String>>,
    /// ManageSieve (RFC 5804) endpoints, usually port 4190, served by the IMAP
    /// daemon. Empty (disabled) by default.
    pub managesieve: Option<Vec<String>>,
    pub admin: Option<Vec<String>>,
    pub webmail: Option<Vec<String>>,
    /// Plain-HTTP listeners (usually port 80) served by the admin daemon:
    /// ACME http-01 challenges, and a redirect to HTTPS for everything else.
    pub http: Option<Vec<String>>,
}

/// The kernel's hostname, canonicalized as a DNS name, or `localhost` when
/// it cannot be read or is not a valid domain name.
pub fn system_hostname() -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .filter_map(|source| fs::read_to_string(source).ok())
        .find_map(|text| crate::domain::canonicalize_domain(text.trim()).ok())
        .unwrap_or_else(|| "localhost".to_string())
}

impl Global {
    /// Name used for the server's SMTP identity (RFC 5321 sections 4.1.1.1,
    /// 4.2 and 4.4): the configured `hostname`, or the system hostname.
    pub fn server_hostname(&self) -> String {
        self.hostname
            .as_deref()
            .and_then(|name| crate::domain::canonicalize_domain(name.trim()).ok())
            .unwrap_or_else(system_hostname)
    }

    pub fn smtp_listeners(&self) -> Vec<String> {
        self.listeners
            .smtp
            .clone()
            .unwrap_or_else(|| vec!["127.0.0.1:2525".to_string(), "[::1]:2525".to_string()])
    }

    pub fn lmtp_listeners(&self) -> Vec<String> {
        self.listeners.lmtp.clone().unwrap_or_default()
    }

    pub fn submission_listeners(&self) -> Vec<String> {
        self.listeners.submission.clone().unwrap_or_default()
    }

    pub fn smtps_listeners(&self) -> Vec<String> {
        self.listeners.smtps.clone().unwrap_or_default()
    }

    pub fn imap_listeners(&self) -> Vec<String> {
        self.listeners
            .imap
            .clone()
            .unwrap_or_else(|| vec!["0.0.0.0:143".to_string()])
    }

    pub fn imaps_listeners(&self) -> Vec<String> {
        self.listeners.imaps.clone().unwrap_or_default()
    }

    pub fn pop3_listeners(&self) -> Vec<String> {
        self.listeners.pop3.clone().unwrap_or_default()
    }

    pub fn pop3s_listeners(&self) -> Vec<String> {
        self.listeners.pop3s.clone().unwrap_or_default()
    }

    pub fn managesieve_listeners(&self) -> Vec<String> {
        self.listeners.managesieve.clone().unwrap_or_default()
    }

    pub fn admin_listeners(&self) -> Vec<String> {
        self.listeners
            .admin
            .clone()
            .unwrap_or_else(|| vec!["127.0.0.1:8080".to_string()])
    }

    pub fn http_listeners(&self) -> Vec<String> {
        self.listeners.http.clone().unwrap_or_default()
    }

    pub fn webmail_listeners(&self) -> Vec<String> {
        self.listeners
            .webmail
            .clone()
            .unwrap_or_else(|| vec!["127.0.0.1:8081".to_string()])
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Config {
    pub global: Global,
    #[serde(default)]
    pub security: SecurityConfig,
    /// How long outbound mail is retried and delivered copies are kept.
    #[serde(default)]
    pub outbound: OutboundConfig,
    /// Local-model mail organization (the `rmail_classifier` daemon).
    #[serde(default)]
    pub classifier: ClassifierConfig,
    /// Automatic certificates from an ACME CA such as Let's Encrypt.
    #[serde(default)]
    pub acme: AcmeConfig,
    /// AI writing suggestions in webmail's compose window.
    #[serde(default)]
    pub compose_ai: ComposeAiConfig,
    /// Files too large to attach, sent from webmail as download links.
    #[serde(default)]
    pub file_links: FileLinksConfig,
    /// Personal file storage over WebDAV (`/webdav/`) and in webmail.
    #[serde(default)]
    pub files: FilesConfig,
    /// Exchange ActiveSync for phones' built-in mail apps.
    #[serde(default)]
    pub activesync: ActiveSyncConfig,
    /// Webmail sign-in through an OpenID Connect provider.
    #[serde(default)]
    pub oidc: OidcConfig,
    /// Copies of the nightly backups kept off the machine.
    #[serde(default)]
    pub backup_upload: BackupUploadConfig,
    /// Messages to the administrator when something needs attention.
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// How long what administrators did is kept.
    #[serde(default)]
    pub activity: ActivityConfig,
    /// Revision of the database-managed settings this config was built from.
    /// Zero when the config came from a file only.
    #[serde(skip)]
    pub settings_revision: u64,
}

/// A configuration value that must never appear in logs or `Debug` output.
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(transparent)]
pub struct SecretString(pub String);

impl SecretString {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
pub enum AcmeCa {
    #[default]
    #[serde(rename = "letsencrypt")]
    LetsEncrypt,
    #[serde(rename = "letsencrypt-staging")]
    LetsEncryptStaging,
    #[serde(rename = "zerossl")]
    ZeroSsl,
    #[serde(rename = "custom")]
    Custom,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsProviderKind {
    Cloudflare,
    DigitalOcean,
    Desec,
    Gandi,
    Route53,
    Rfc2136,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
pub enum TsigAlgorithm {
    #[default]
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
    #[serde(rename = "hmac-sha512")]
    HmacSha512,
}

/// Automatic certificate management (RFC 8555). Certificates are written to
/// `global.tls_cert` / `global.tls_key`, which every TLS service reloads when
/// the files change.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Names on the certificate. Empty uses the server hostname.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Contact address registered with the CA for account notices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub ca: AcmeCa,
    /// ACME directory URL when `ca` is `custom`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_url: Option<String>,
    /// External account binding (required by ZeroSSL and some private CAs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab_hmac_key: Option<SecretString>,
    #[serde(default)]
    pub challenge: AcmeChallenge,
    #[serde(default)]
    pub dns: AcmeDnsConfig,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AcmeDnsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<DnsProviderKind>,
    /// API token for Cloudflare, DigitalOcean, deSEC and Gandi.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<SecretString>,
    /// Zone holding the challenge records. Empty discovers it from DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_secret_access_key: Option<SecretString>,
    /// Primary name server accepting RFC 2136 updates, as `host` or `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc2136_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsig_key_name: Option<String>,
    /// Base64 TSIG secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsig_secret: Option<SecretString>,
    #[serde(default)]
    pub tsig_algorithm: TsigAlgorithm,
    /// How long to wait for the TXT record to appear on every authoritative
    /// name server before asking the CA to validate.
    #[serde(default = "default_dns_propagation_timeout_seconds")]
    pub propagation_timeout_seconds: u64,
}

impl Default for AcmeDnsConfig {
    fn default() -> Self {
        Self {
            provider: None,
            api_token: None,
            zone: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            rfc2136_server: None,
            tsig_key_name: None,
            tsig_secret: None,
            tsig_algorithm: TsigAlgorithm::default(),
            propagation_timeout_seconds: default_dns_propagation_timeout_seconds(),
        }
    }
}

fn default_dns_propagation_timeout_seconds() -> u64 {
    180
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScannerFailureAction {
    Tempfail,
    Accept,
    Reject,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SecurityConfig {
    #[serde(default = "default_imap_max_concurrent_sessions")]
    pub imap_max_concurrent_sessions: usize,
    #[serde(default = "default_imap_max_connections_per_minute")]
    pub imap_max_connections_per_minute: usize,
    #[serde(default = "default_imap_max_commands_per_minute")]
    pub imap_max_commands_per_minute: usize,
    /// See [`crate::message_size`].
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    #[serde(default = "default_smtp_max_concurrent_sessions")]
    pub smtp_max_concurrent_sessions: usize,
    #[serde(default = "default_smtp_max_connections_per_minute")]
    pub smtp_max_connections_per_minute: usize,
    #[serde(default = "default_smtp_max_commands_per_minute")]
    pub smtp_max_commands_per_minute: usize,
    #[serde(default = "default_smtp_max_recipients")]
    pub smtp_max_recipients: usize,
    #[serde(default = "default_submission_max_recipients")]
    pub submission_max_recipients: usize,
    #[serde(default = "default_submission_max_messages_per_minute")]
    pub submission_max_messages_per_minute: usize,
    /// Messages one account may submit per rolling 24 hours (0 = unlimited).
    #[serde(default)]
    pub submission_max_messages_per_user_per_day: usize,
    /// Messages all accounts of one sending domain may submit per rolling hour (0 = unlimited).
    #[serde(default)]
    pub submission_max_messages_per_domain_per_hour: usize,
    /// Require every RFC 5322 From mailbox on authenticated submission to match the login.
    #[serde(default)]
    pub submission_require_from_alignment: bool,
    #[serde(default = "default_imap_sasl_mechanisms")]
    pub imap_sasl_mechanisms: Vec<String>,
    #[serde(default = "default_smtp_sasl_mechanisms")]
    pub smtp_sasl_mechanisms: Vec<String>,
    /// OAuth 2.0 token introspection authority. Required before an OAuth SASL
    /// mechanism can be enabled.
    #[serde(default)]
    pub oauth: Option<OAuthConfig>,
    /// Rules applied when the admin console password is set or changed.
    #[serde(default)]
    pub admin_password_policy: AdminPasswordPolicy,
    #[serde(default = "default_scanner_failure_action")]
    pub scanner_failure_action: ScannerFailureAction,
    #[serde(default = "default_scanner_timeout_ms")]
    pub scanner_timeout_ms: u64,
    /// Larger messages count as a scanner failure; 0 follows
    /// `max_message_bytes`.
    #[serde(default)]
    pub scanner_max_message_bytes: usize,
    #[serde(default)]
    pub clamav_enabled: bool,
    #[serde(default = "default_clamav_endpoint")]
    pub clamav_endpoint: String,
    #[serde(default)]
    pub rspamd_enabled: bool,
    #[serde(default = "default_rspamd_url")]
    pub rspamd_url: String,
    #[serde(default = "default_rspamd_quarantine_actions")]
    pub rspamd_quarantine_actions: Vec<String>,
    #[serde(default)]
    pub rspamd_reject_actions: Vec<String>,
    /// Publish an MTA-STS policy (RFC 8461) for hosted domains at
    /// `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
    #[serde(default)]
    pub mta_sts_mode: crate::discovery::MtaStsMode,
    #[serde(default = "default_mta_sts_max_age_secs")]
    pub mta_sts_max_age_secs: u64,
    /// Send daily SMTP TLS reports (RFC 8460) to domains that publish a
    /// `_smtp._tls` record.
    #[serde(default = "default_true")]
    pub tls_rpt_enabled: bool,
    /// Authenticate outbound MX hosts with DNSSEC-signed TLSA records
    /// (DANE, RFC 7672). Needs a DNS path that passes DNSSEC records.
    #[serde(default)]
    pub dane_enabled: bool,
    /// Defer the first delivery attempt from unknown (network, sender,
    /// recipient) triples on unauthenticated SMTP sessions.
    #[serde(default)]
    pub greylist_enabled: bool,
    #[serde(default = "default_greylist_delay_secs")]
    pub greylist_delay_secs: u64,
    /// How often changed greylist state is written to SQLite.
    #[serde(default = "default_greylist_persist_interval_secs")]
    pub greylist_persist_interval_secs: u64,
    /// DNS blocklist zones (e.g. "zen.spamhaus.org") checked for unauthenticated
    /// inbound SMTP clients; a listed client is rejected at MAIL FROM. Empty disables.
    #[serde(default)]
    pub dnsbl_zones: Vec<String>,
    /// Load balancer networks whose SMTP, IMAP, POP3 and ManageSieve
    /// connections start with a HAProxy PROXY header carrying the client's
    /// address. Empty disables the PROXY protocol.
    #[serde(default)]
    pub proxy_protocol_trusted_networks: Vec<String>,
    /// Open HTTP connections the admin console and webmail each accept.
    #[serde(default = "default_http_max_connections")]
    pub http_max_connections: usize,
    /// Of those, the most from one client address (IPv6: one /64). Behind a
    /// trusted proxy this limits the client's requests in progress instead.
    #[serde(default = "default_http_max_connections_per_client")]
    pub http_max_connections_per_client: usize,
    /// Reverse proxies in front of the admin console and webmail whose
    /// `X-Forwarded-For` or `Forwarded` header names the client. Empty: the
    /// connection's own address is the client's.
    #[serde(default)]
    pub http_trusted_proxies: Vec<String>,
    /// RFC 9738 MESSAGELIMIT: the most messages one IMAP command may touch.
    /// Zero (the default) means no limit and the extension is not advertised.
    #[serde(default)]
    pub imap_message_limit: usize,
    /// Rewrite the envelope sender of forwarded mail into this domain (SRS),
    /// so SPF passes at the next hop. Its MX and SPF must point at this
    /// server. Empty disables SRS.
    #[serde(default)]
    pub srs_domain: String,
    /// Send DMARC failure reports (RFC 6591) to domains whose policy asks for
    /// them. They carry the failing message's headers.
    #[serde(default)]
    pub dmarc_failure_reports: bool,
    /// Addresses registered with mailbox providers' feedback loops. Mail to
    /// them that is an ARF report (RFC 5965) is also recorded and tied to
    /// the local sender (see feedback.rs). A bare local part matches it in
    /// every hosted domain. Empty disables recording.
    #[serde(default)]
    pub feedback_addresses: Vec<String>,
    /// Log a warning when an account collects this many authenticated
    /// complaints within 24 hours. Zero disables the warning.
    #[serde(default = "default_feedback_complaint_threshold")]
    pub feedback_complaint_threshold: u64,
    #[serde(default = "default_dnsbl_timeout_ms")]
    pub dnsbl_timeout_ms: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            imap_max_concurrent_sessions: default_imap_max_concurrent_sessions(),
            imap_max_connections_per_minute: default_imap_max_connections_per_minute(),
            imap_max_commands_per_minute: default_imap_max_commands_per_minute(),
            max_message_bytes: default_max_message_bytes(),
            smtp_max_concurrent_sessions: default_smtp_max_concurrent_sessions(),
            smtp_max_connections_per_minute: default_smtp_max_connections_per_minute(),
            smtp_max_commands_per_minute: default_smtp_max_commands_per_minute(),
            smtp_max_recipients: default_smtp_max_recipients(),
            submission_max_recipients: default_submission_max_recipients(),
            submission_max_messages_per_minute: default_submission_max_messages_per_minute(),
            submission_max_messages_per_user_per_day: 0,
            submission_max_messages_per_domain_per_hour: 0,
            submission_require_from_alignment: false,
            imap_sasl_mechanisms: default_imap_sasl_mechanisms(),
            smtp_sasl_mechanisms: default_smtp_sasl_mechanisms(),
            oauth: None,
            admin_password_policy: AdminPasswordPolicy::default(),
            scanner_failure_action: default_scanner_failure_action(),
            scanner_timeout_ms: default_scanner_timeout_ms(),
            scanner_max_message_bytes: 0,
            clamav_enabled: false,
            clamav_endpoint: default_clamav_endpoint(),
            rspamd_enabled: false,
            rspamd_url: default_rspamd_url(),
            rspamd_quarantine_actions: default_rspamd_quarantine_actions(),
            rspamd_reject_actions: Vec::new(),
            mta_sts_mode: crate::discovery::MtaStsMode::None,
            mta_sts_max_age_secs: default_mta_sts_max_age_secs(),
            tls_rpt_enabled: true,
            dane_enabled: false,
            greylist_enabled: false,
            greylist_delay_secs: default_greylist_delay_secs(),
            greylist_persist_interval_secs: default_greylist_persist_interval_secs(),
            dnsbl_zones: Vec::new(),
            proxy_protocol_trusted_networks: Vec::new(),
            http_max_connections: default_http_max_connections(),
            http_max_connections_per_client: default_http_max_connections_per_client(),
            http_trusted_proxies: Vec::new(),
            imap_message_limit: 0,
            srs_domain: String::new(),
            dmarc_failure_reports: false,
            feedback_addresses: Vec::new(),
            feedback_complaint_threshold: default_feedback_complaint_threshold(),
            dnsbl_timeout_ms: default_dnsbl_timeout_ms(),
        }
    }
}

/// Rules for the admin console password. Existing passwords are not
/// re-checked; the policy applies when one is set or changed.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct AdminPasswordPolicy {
    #[serde(default = "default_admin_password_min_length")]
    pub min_length: usize,
    /// Upper bound in characters; keeps password hashing work bounded.
    #[serde(default = "default_admin_password_max_length")]
    pub max_length: usize,
    #[serde(default)]
    pub require_lowercase: bool,
    #[serde(default)]
    pub require_uppercase: bool,
    #[serde(default)]
    pub require_digit: bool,
    #[serde(default)]
    pub require_symbol: bool,
    /// Reject passwords that contain the admin username.
    #[serde(default = "default_true")]
    pub forbid_username: bool,
}

fn default_admin_password_min_length() -> usize {
    10
}

fn default_admin_password_max_length() -> usize {
    128
}

fn default_true() -> bool {
    true
}

impl Default for AdminPasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: default_admin_password_min_length(),
            max_length: default_admin_password_max_length(),
            require_lowercase: false,
            require_uppercase: false,
            require_digit: false,
            require_symbol: false,
            forbid_username: true,
        }
    }
}

impl AdminPasswordPolicy {
    /// Describes the first rule `password` breaks, if any.
    pub fn check(&self, username: &str, password: &str) -> Result<(), String> {
        let length = password.chars().count();
        if length < self.min_length {
            return Err(format!(
                "password must be at least {} characters",
                self.min_length
            ));
        }
        if length > self.max_length {
            return Err(format!(
                "password must be at most {} characters",
                self.max_length
            ));
        }
        let rules: [(bool, fn(char) -> bool, &str); 4] = [
            (
                self.require_lowercase,
                char::is_lowercase,
                "a lowercase letter",
            ),
            (
                self.require_uppercase,
                char::is_uppercase,
                "an uppercase letter",
            ),
            (self.require_digit, |c| c.is_ascii_digit(), "a digit"),
            (
                self.require_symbol,
                |c| !c.is_alphanumeric() && !c.is_whitespace(),
                "a symbol",
            ),
        ];
        for (required, test, label) in rules {
            if required && !password.chars().any(test) {
                return Err(format!("password must contain {label}"));
            }
        }
        if self.forbid_username
            && !username.is_empty()
            && password.to_lowercase().contains(&username.to_lowercase())
        {
            return Err("password must not contain the username".to_string());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, Clone)]
pub struct OAuthConfig {
    pub introspection_url: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub required_scopes: Vec<String>,
    #[serde(default = "default_oauth_identity_claim")]
    pub identity_claim: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default = "default_oauth_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl std::fmt::Debug for OAuthConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuthConfig")
            .field("introspection_url", &self.introspection_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("required_scopes", &self.required_scopes)
            .field("identity_claim", &self.identity_claim)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

fn default_oauth_identity_claim() -> String {
    "username".to_string()
}

fn default_oauth_timeout_ms() -> u64 {
    5_000
}

fn default_smtp_max_concurrent_sessions() -> usize {
    1_000
}

fn default_imap_max_concurrent_sessions() -> usize {
    1_000
}

fn default_http_max_connections() -> usize {
    4_096
}

/// Room for an office behind one address: each phone holds an ActiveSync
/// Ping open, each JMAP client an event stream, and browsers open up to six
/// connections.
fn default_http_max_connections_per_client() -> usize {
    512
}

fn default_imap_max_connections_per_minute() -> usize {
    60
}

fn default_imap_max_commands_per_minute() -> usize {
    300
}

fn default_smtp_max_connections_per_minute() -> usize {
    60
}

fn default_smtp_max_commands_per_minute() -> usize {
    120
}

fn default_smtp_max_recipients() -> usize {
    100
}

fn default_submission_max_recipients() -> usize {
    50
}

fn default_submission_max_messages_per_minute() -> usize {
    30
}

fn default_imap_sasl_mechanisms() -> Vec<String> {
    vec![
        "PLAIN".to_string(),
        "LOGIN".to_string(),
        "SCRAM-SHA-256".to_string(),
        "SCRAM-SHA-256-PLUS".to_string(),
    ]
}

fn default_smtp_sasl_mechanisms() -> Vec<String> {
    vec![
        "PLAIN".to_string(),
        "LOGIN".to_string(),
        "SCRAM-SHA-256".to_string(),
        "SCRAM-SHA-256-PLUS".to_string(),
    ]
}

impl SecurityConfig {
    pub fn scanners_enabled(&self) -> bool {
        self.clamav_enabled || self.rspamd_enabled
    }
}

fn default_scanner_failure_action() -> ScannerFailureAction {
    ScannerFailureAction::Tempfail
}

fn default_scanner_timeout_ms() -> u64 {
    5000
}

fn default_max_message_bytes() -> usize {
    crate::message_size::DEFAULT_MAX_MESSAGE_BYTES
}

fn default_clamav_endpoint() -> String {
    "unix:/run/clamav/clamd.ctl".to_string()
}

fn default_mta_sts_max_age_secs() -> u64 {
    604_800
}

fn default_greylist_delay_secs() -> u64 {
    300
}

fn default_greylist_persist_interval_secs() -> u64 {
    300
}

fn default_feedback_complaint_threshold() -> u64 {
    5
}

fn default_dnsbl_timeout_ms() -> u64 {
    2000
}

fn default_rspamd_url() -> String {
    "http://127.0.0.1:11333/checkv2".to_string()
}

fn default_rspamd_quarantine_actions() -> Vec<String> {
    vec![
        "add header".to_string(),
        "rewrite subject".to_string(),
        "reject".to_string(),
    ]
}

/// Settings for the `rmail_classifier` daemon, which suggests folders for new
/// INBOX mail using local GGUF models stored under `<mail_root>/models`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ClassifierConfig {
    #[serde(default)]
    pub enabled: bool,
    /// File name of the embedding model in the models directory; empty disables
    /// classification.
    #[serde(default)]
    pub embed_model: String,
    /// File name of the optional chat model used when the embedding vote is
    /// not confident; empty disables the fallback.
    #[serde(default)]
    pub chat_model: String,
    /// Inference threads; zero picks the number of CPUs.
    #[serde(default)]
    pub threads: u32,
    #[serde(default = "default_classifier_poll_interval_seconds")]
    pub poll_interval_seconds: u64,
    /// Most recent messages per folder learned when an account opts in.
    #[serde(default = "default_classifier_backfill_per_folder")]
    pub backfill_per_folder: u32,
    /// Bytes of message text given to the models.
    #[serde(default = "default_classifier_max_input_bytes")]
    pub max_input_bytes: usize,
    /// Minimum embedding vote (percent) before a folder is suggested without
    /// asking the chat model.
    #[serde(default = "default_classifier_knn_confidence")]
    pub knn_confidence: u32,
    /// Minimum confidence (percent) before a message is moved automatically
    /// into a folder the user enabled auto-move for.
    #[serde(default = "default_classifier_autofile_confidence")]
    pub autofile_confidence: u32,
    /// Folders with fewer learned messages than this defer to the chat model.
    #[serde(default = "default_classifier_min_examples")]
    pub min_examples: u32,
    /// Minimum probability (percent) before a label is applied.
    #[serde(default = "default_classifier_label_confidence")]
    pub label_confidence: u32,
    /// Let models that write text create a new label when none fits.
    #[serde(default = "default_true")]
    pub label_discovery: bool,
    /// Where embeddings are computed. Cloud providers receive the text of
    /// every message learned or classified, and only for accounts whose users
    /// agreed to that provider in webmail.
    #[serde(default)]
    pub embed_provider: EmbedProvider,
    /// Where the fallback for uncertain messages runs.
    #[serde(default)]
    pub chat_provider: ChatProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openrouter_api_key: Option<SecretString>,
    /// OpenAI-compatible API base; any compatible endpoint works.
    #[serde(default = "default_openrouter_base_url")]
    pub openrouter_base_url: String,
    #[serde(default = "default_openrouter_embed_model")]
    pub openrouter_embed_model: String,
    /// Chat model id at the provider; empty disables the cloud fallback.
    #[serde(default)]
    pub openrouter_chat_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typesafe_api_key: Option<SecretString>,
    #[serde(default = "default_jev_model")]
    pub jev_model: String,
    /// OpenAI's own API (api.openai.com), for embeddings and chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_api_key: Option<SecretString>,
    #[serde(default = "default_openai_embed_model")]
    pub openai_embed_model: String,
    #[serde(default = "default_openai_chat_model")]
    pub openai_chat_model: String,
    /// Anthropic's Messages API, for chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anthropic_api_key: Option<SecretString>,
    #[serde(default = "default_anthropic_chat_model")]
    pub anthropic_chat_model: String,
    /// How the background worker's chat calls are billed. Calls a user
    /// waits for in webmail always use the standard tier.
    #[serde(default)]
    pub background_tier: BackgroundTier,
}

/// Processing tier for chat calls nobody is waiting for.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackgroundTier {
    #[default]
    Standard,
    /// OpenAI flex processing: about half price, slower, and sometimes
    /// refused for lack of capacity (retried, then sent at the standard
    /// tier). Other providers ignore it.
    Flex,
    /// The provider's batch API (OpenAI or Anthropic): half price, answers
    /// within 24 hours (usually minutes). Only labels go this way; folder
    /// decisions use the standard tier, since a late suggestion is no use.
    Batch,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EmbedProvider {
    /// A GGUF model run in-process (`embed_model`).
    #[default]
    Local,
    /// Any OpenAI-compatible endpoint (`openrouter_base_url`), OpenRouter by
    /// default.
    OpenRouter,
    #[serde(rename = "openai")]
    OpenAi,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChatProvider {
    /// A GGUF model run in-process (`chat_model`).
    #[default]
    Local,
    OpenRouter,
    #[serde(rename = "openai")]
    OpenAi,
    Anthropic,
    /// TypeSafe's Jev decision model: picks one folder from the list with a
    /// calibrated confidence instead of generating text.
    Jev,
}

/// Third parties that receive message text, named as users see them when
/// they consent in webmail.
pub const CLOUD_OPENROUTER: &str = "openrouter";
pub const CLOUD_TYPESAFE: &str = "typesafe";
pub const CLOUD_OPENAI: &str = "openai";
pub const CLOUD_ANTHROPIC: &str = "anthropic";

impl EmbedProvider {
    pub fn cloud(self) -> Option<&'static str> {
        match self {
            EmbedProvider::Local => None,
            EmbedProvider::OpenRouter => Some(CLOUD_OPENROUTER),
            EmbedProvider::OpenAi => Some(CLOUD_OPENAI),
        }
    }
}

impl ChatProvider {
    pub fn cloud(self) -> Option<&'static str> {
        match self {
            ChatProvider::Local => None,
            ChatProvider::OpenRouter => Some(CLOUD_OPENROUTER),
            ChatProvider::OpenAi => Some(CLOUD_OPENAI),
            ChatProvider::Anthropic => Some(CLOUD_ANTHROPIC),
            ChatProvider::Jev => Some(CLOUD_TYPESAFE),
        }
    }
}

impl ClassifierConfig {
    /// Every third party that may receive message text, sorted.
    pub fn cloud_providers(&self) -> Vec<&'static str> {
        cloud_providers(
            self.embed_provider,
            self.chat_provider,
            !self.chat_model_id().is_empty(),
        )
    }

    /// The chat model the chosen provider runs; empty turns the fallback off
    /// (Jev always has one).
    pub fn chat_model_id(&self) -> &str {
        match self.chat_provider {
            ChatProvider::Local => self.chat_model.trim(),
            ChatProvider::OpenRouter => self.openrouter_chat_model.trim(),
            ChatProvider::OpenAi => self.openai_chat_model.trim(),
            ChatProvider::Anthropic => self.anthropic_chat_model.trim(),
            ChatProvider::Jev => "jev",
        }
    }
}

/// Third parties that receive message text under these settings. A chat
/// fallback without a model id is off and sends nothing.
pub fn cloud_providers(
    embed: EmbedProvider,
    chat: ChatProvider,
    chat_configured: bool,
) -> Vec<&'static str> {
    let chat = chat.cloud().filter(|_| chat_configured);
    let mut providers: Vec<&'static str> = [embed.cloud(), chat].into_iter().flatten().collect();
    providers.sort_unstable();
    providers.dedup();
    providers
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            embed_model: String::new(),
            chat_model: String::new(),
            threads: 0,
            poll_interval_seconds: default_classifier_poll_interval_seconds(),
            backfill_per_folder: default_classifier_backfill_per_folder(),
            max_input_bytes: default_classifier_max_input_bytes(),
            knn_confidence: default_classifier_knn_confidence(),
            autofile_confidence: default_classifier_autofile_confidence(),
            min_examples: default_classifier_min_examples(),
            label_confidence: default_classifier_label_confidence(),
            label_discovery: true,
            embed_provider: EmbedProvider::Local,
            chat_provider: ChatProvider::Local,
            openrouter_api_key: None,
            openrouter_base_url: default_openrouter_base_url(),
            openrouter_embed_model: default_openrouter_embed_model(),
            openrouter_chat_model: String::new(),
            typesafe_api_key: None,
            jev_model: default_jev_model(),
            openai_api_key: None,
            openai_embed_model: default_openai_embed_model(),
            openai_chat_model: default_openai_chat_model(),
            anthropic_api_key: None,
            anthropic_chat_model: default_anthropic_chat_model(),
            background_tier: BackgroundTier::Standard,
        }
    }
}

fn default_classifier_label_confidence() -> u32 {
    70
}
fn default_openrouter_base_url() -> String {
    "https://openrouter.ai/api/v1".to_string()
}
fn default_openrouter_embed_model() -> String {
    "openai/text-embedding-3-small".to_string()
}
fn default_jev_model() -> String {
    "jev-latest".to_string()
}
fn default_openai_embed_model() -> String {
    "text-embedding-3-small".to_string()
}
fn default_openai_chat_model() -> String {
    "gpt-6-luna".to_string()
}
fn default_anthropic_chat_model() -> String {
    "claude-haiku-5-5".to_string()
}
fn default_classifier_poll_interval_seconds() -> u64 {
    15
}
fn default_classifier_backfill_per_folder() -> u32 {
    300
}
fn default_classifier_max_input_bytes() -> usize {
    2048
}
fn default_classifier_knn_confidence() -> u32 {
    60
}
fn default_classifier_autofile_confidence() -> u32 {
    85
}
fn default_classifier_min_examples() -> u32 {
    5
}

/// The outbound queue: how long undelivered mail is retried, how often, and
/// how long a copy of delivered mail is kept.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
pub struct OutboundConfig {
    /// Hours a message is retried before it is returned to its sender.
    /// RFC 5321 section 4.5.4.1 asks for at least 4 to 5 days.
    #[serde(default = "default_outbound_message_lifetime_hours")]
    pub message_lifetime_hours: u32,
    /// The same for mail with a null sender (bounces, reports), which nobody
    /// waits for and which often goes to an address that cannot be reached.
    #[serde(default = "default_outbound_bounce_lifetime_hours")]
    pub bounce_lifetime_hours: u32,
    /// The longest wait between two attempts, in minutes.
    #[serde(default = "default_outbound_max_retry_interval_minutes")]
    pub max_retry_interval_minutes: u32,
    /// Hours before the sender is told that a message is delayed; zero
    /// sends no such notice.
    #[serde(default = "default_outbound_delay_notice_hours")]
    pub delay_notice_hours: u32,
    /// Days a delivered message is kept in `outbound/sent`; zero removes it
    /// at the next cleanup.
    #[serde(default = "default_outbound_sent_retention_days")]
    pub sent_retention_days: u32,
}

fn default_outbound_message_lifetime_hours() -> u32 {
    120
}
fn default_outbound_bounce_lifetime_hours() -> u32 {
    48
}
fn default_outbound_max_retry_interval_minutes() -> u32 {
    120
}
fn default_outbound_delay_notice_hours() -> u32 {
    4
}
fn default_outbound_sent_retention_days() -> u32 {
    3
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            message_lifetime_hours: default_outbound_message_lifetime_hours(),
            bounce_lifetime_hours: default_outbound_bounce_lifetime_hours(),
            max_retry_interval_minutes: default_outbound_max_retry_interval_minutes(),
            delay_notice_hours: default_outbound_delay_notice_hours(),
            sent_retention_days: default_outbound_sent_retention_days(),
        }
    }
}

impl OutboundConfig {
    /// Seconds a message may stay in the queue. A bounce is never kept
    /// longer than ordinary mail.
    pub fn lifetime_seconds(&self, null_sender: bool) -> i64 {
        let hours = if null_sender {
            self.bounce_lifetime_hours.min(self.message_lifetime_hours)
        } else {
            self.message_lifetime_hours
        };
        i64::from(hours) * 3600
    }

    pub fn max_retry_interval_seconds(&self) -> i64 {
        i64::from(self.max_retry_interval_minutes) * 60
    }

    /// Age at which the sender hears about a delay, if at all.
    pub fn delay_notice_seconds(&self) -> Option<i64> {
        (self.delay_notice_hours > 0).then(|| i64::from(self.delay_notice_hours) * 3600)
    }

    pub fn sent_retention_seconds(&self) -> i64 {
        i64::from(self.sent_retention_days) * 86_400
    }
}

/// AI writing suggestions while composing in webmail (ghost-text
/// continuations and rewrites of a selection), from any OpenAI-compatible
/// Chat Completions endpoint. Off until the admin enables it and names a
/// model; each user then opts in. Webmail reads these per request, so
/// changes apply without a restart.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ComposeAiConfig {
    #[serde(default)]
    pub enabled: bool,
    /// API base, e.g. `https://api.openai.com/v1`; `/chat/completions` is
    /// appended.
    #[serde(default = "default_compose_ai_base_url")]
    pub base_url: String,
    /// Bearer token; local servers usually need none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<SecretString>,
    /// Model id at the provider; empty keeps the feature off.
    #[serde(default)]
    pub model: String,
    /// How long one suggestion may take before it is abandoned.
    #[serde(default = "default_compose_ai_timeout_ms")]
    pub timeout_ms: u64,
    /// Suggestions and rewrites one user may request per minute.
    #[serde(default = "default_compose_ai_requests_per_minute")]
    pub requests_per_minute: u32,
}

/// Large files shared from webmail as download links (`/f/<token>`). Off
/// until the admin turns it on, since the server then hosts files anyone
/// with a link can fetch.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct FileLinksConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest file, in MB.
    #[serde(default = "default_file_links_max_file_mb")]
    pub max_file_mb: u64,
    /// Files one user may share at a time, in MB.
    #[serde(default = "default_file_links_per_user_mb")]
    pub per_user_mb: u64,
    /// Days a link works; the file is then deleted.
    #[serde(default = "default_file_links_days")]
    pub days: u64,
}

fn default_file_links_max_file_mb() -> u64 {
    512
}
fn default_file_links_per_user_mb() -> u64 {
    2048
}
fn default_file_links_days() -> u64 {
    30
}

/// Each user's own files, over WebDAV and in webmail's Files view. Off until
/// the admin turns it on.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct FilesConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Storage per user, in MB.
    #[serde(default = "default_files_quota_mb")]
    pub quota_mb: u64,
    /// Largest single file, in MB.
    #[serde(default = "default_files_max_file_mb")]
    pub max_file_mb: u64,
}

fn default_files_quota_mb() -> u64 {
    1024
}
fn default_files_max_file_mb() -> u64 {
    1024
}

/// Exchange ActiveSync (`/Microsoft-Server-ActiveSync`). Off until the
/// admin turns it on.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default)]
pub struct ActiveSyncConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// How much is kept of what administrators did (see `activity`).
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ActivityConfig {
    #[serde(default = "default_activity_days")]
    pub keep_days: u32,
    #[serde(default = "default_activity_entries")]
    pub max_entries: u32,
}

fn default_activity_days() -> u32 {
    365
}

fn default_activity_entries() -> u32 {
    100_000
}

impl Default for ActivityConfig {
    fn default() -> Self {
        Self {
            keep_days: default_activity_days(),
            max_entries: default_activity_entries(),
        }
    }
}

/// Whom to tell when something on the server breaks. Off until the admin
/// says where to.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default)]
pub struct AlertsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub email: Vec<String>,
    /// All of it is secret: with most services, whoever has the address can
    /// write there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<SecretString>,
    #[serde(default)]
    pub about: AlertsAbout,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlertsAbout {
    /// What stops mail or loses it, and whatever the security check calls a
    /// problem.
    #[default]
    Important,
    /// Its warnings as well.
    All,
}

/// Where nightly backups are copied: S3-compatible storage (AWS, Google
/// Cloud Storage, R2, B2, MinIO...), Azure Blob Storage or SFTP. Off until
/// the admin picks a target.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct BackupUploadConfig {
    /// `none`, `s3`, `azure` or `sftp`.
    #[serde(default = "default_upload_target")]
    pub target: String,
    /// Days of which a remote backup is kept (older ones are deleted); 0 keeps
    /// them all.
    #[serde(default)]
    pub keep: u32,
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_region: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default)]
    pub s3_prefix: String,
    #[serde(default)]
    pub s3_access_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_access_key: Option<SecretString>,
    /// `STANDARD_IA`, `GLACIER_IR`, `DEEP_ARCHIVE`, `NEARLINE`, `COLDLINE`,
    /// `ARCHIVE`...; empty uses the bucket's default.
    #[serde(default)]
    pub s3_storage_class: String,
    /// `bucket` in the path rather than the host name (MinIO, Garage).
    #[serde(default)]
    pub s3_path_style: bool,
    #[serde(default)]
    pub azure_account: String,
    #[serde(default)]
    pub azure_container: String,
    #[serde(default)]
    pub azure_prefix: String,
    /// The storage account's access key (base64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_key: Option<SecretString>,
    /// A SAS token for the container, instead of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_sas: Option<SecretString>,
    /// `Hot`, `Cool`, `Cold` or `Archive`; empty uses the account's default.
    #[serde(default)]
    pub azure_tier: String,
    /// Another endpoint than `https://<account>.blob.core.windows.net`
    /// (sovereign clouds, Azurite).
    #[serde(default)]
    pub azure_endpoint: String,
    #[serde(default)]
    pub sftp_host: String,
    #[serde(default = "default_sftp_port")]
    pub sftp_port: u16,
    #[serde(default)]
    pub sftp_user: String,
    /// A private key file the rmail user can read (no passphrase).
    #[serde(default)]
    pub sftp_key_path: String,
    /// The remote directory.
    #[serde(default)]
    pub sftp_path: String,
}

fn default_sftp_port() -> u16 {
    22
}

fn default_upload_target() -> String {
    "none".to_string()
}

impl Default for BackupUploadConfig {
    fn default() -> Self {
        Self {
            target: default_upload_target(),
            keep: 0,
            s3_endpoint: String::new(),
            s3_region: String::new(),
            s3_bucket: String::new(),
            s3_prefix: String::new(),
            s3_access_key_id: String::new(),
            s3_secret_access_key: None,
            s3_storage_class: String::new(),
            s3_path_style: false,
            azure_account: String::new(),
            azure_container: String::new(),
            azure_prefix: String::new(),
            azure_key: None,
            azure_sas: None,
            azure_tier: String::new(),
            azure_endpoint: String::new(),
            sftp_host: String::new(),
            sftp_port: default_sftp_port(),
            sftp_user: String::new(),
            sftp_key_path: String::new(),
            sftp_path: String::new(),
        }
    }
}

/// Webmail single sign-on through an OpenID Connect provider (Google,
/// Microsoft Entra ID, Keycloak, Authentik...). Off until the admin sets it
/// up; the provider's verified email must be an existing mailbox.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    #[serde(default)]
    pub enabled: bool,
    /// The issuer URL; its `/.well-known/openid-configuration` is read.
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<SecretString>,
    /// The sign-in button's text.
    #[serde(default = "default_oidc_button_label")]
    pub button_label: String,
    /// Accept only addresses the provider says are verified
    /// (`email_verified`).
    #[serde(default = "default_true")]
    pub require_verified_email: bool,
}

fn default_oidc_button_label() -> String {
    "Sign in with single sign-on".to_string()
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            client_secret: None,
            button_label: default_oidc_button_label(),
            require_verified_email: true,
        }
    }
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            quota_mb: default_files_quota_mb(),
            max_file_mb: default_files_max_file_mb(),
        }
    }
}

impl Default for FileLinksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_file_mb: default_file_links_max_file_mb(),
            per_user_mb: default_file_links_per_user_mb(),
            days: default_file_links_days(),
        }
    }
}

impl Default for ComposeAiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: default_compose_ai_base_url(),
            api_key: None,
            model: String::new(),
            timeout_ms: default_compose_ai_timeout_ms(),
            requests_per_minute: default_compose_ai_requests_per_minute(),
        }
    }
}

impl ComposeAiConfig {
    /// Enabled, with a model and a usable endpoint.
    pub fn available(&self) -> bool {
        self.enabled && !self.model.trim().is_empty() && self.host().is_some()
    }

    /// The endpoint's host name, shown to users when they opt in so they
    /// know where their draft goes.
    pub fn host(&self) -> Option<String> {
        let url = reqwest::Url::parse(self.base_url.trim()).ok()?;
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        url.host_str().map(str::to_string)
    }
}

fn default_compose_ai_base_url() -> String {
    "https://api.openai.com/v1".to_string()
}
fn default_compose_ai_timeout_ms() -> u64 {
    8_000
}
fn default_compose_ai_requests_per_minute() -> u32 {
    30
}

impl Config {
    /// Directory holding downloaded classifier models.
    pub fn models_dir(&self) -> std::path::PathBuf {
        crate::classifier_models::models_dir(Path::new(&self.global.mail_root))
    }

    /// Unix socket the classifier daemon accepts control commands on.
    pub fn classifier_socket(&self) -> std::path::PathBuf {
        crate::classifier_control::socket_path(Path::new(&self.global.mail_root))
    }

    /// Load the effective configuration for a daemon.
    ///
    /// The file only bootstraps `mail_root` and `db_path`; every other
    /// setting lives in the database (see [`crate::settings`]).
    pub fn load<P: AsRef<Path>>(path: P) -> anyhow::Result<Config> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .map_err(|error| anyhow::anyhow!("reading {}: {error}", path.display()))?;
        let root: toml::Value = toml::from_str(&text)
            .map_err(|error| anyhow::anyhow!("parsing {}: {error}", path.display()))?;
        let file = serde_json::to_value(root)?;
        crate::settings::resolve_config(file, &path.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, ScannerFailureAction, TlsMinimumVersion};

    #[test]
    fn the_installed_configuration_is_the_default_when_there_is_one() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("config.toml");
        let pick = |env: Option<&str>| super::pick_config_path(env.map(str::to_string), &installed);
        assert_eq!(pick(None), "config/example.toml");
        std::fs::write(&installed, "").unwrap();
        assert_eq!(pick(None), installed.display().to_string());
        assert_eq!(pick(Some("mine.toml")), "mine.toml");
    }

    #[test]
    fn storage_paths_are_read_without_creating_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let db = dir.path().join("rmail.db");
        std::fs::write(
            &config,
            format!("[global]\nmail_root = \"m\"\ndb_path = {db:?}\n[acme]\nenabled = true\n"),
        )
        .unwrap();
        let paths = super::StoragePaths::read(config.to_str().unwrap()).unwrap();
        assert_eq!(paths.mail_root, "m");
        assert_eq!(paths.db_path, db.display().to_string());
        assert!(!db.exists());
    }

    #[test]
    fn security_defaults_when_absent() {
        let cfg: Config =
            toml::from_str("[global]\nmail_root = \"mail\"\ndb_path = \"rmail.db\"\n")
                .expect("config");
        assert_eq!(
            cfg.security.scanner_failure_action,
            ScannerFailureAction::Tempfail
        );
        assert_eq!(cfg.security.scanner_timeout_ms, 5000);
        assert_eq!(cfg.security.scanner_max_message_bytes, 0);
        assert_eq!(cfg.security.max_message_bytes, 35 * 1024 * 1024);
        assert_eq!(cfg.security.smtp_max_concurrent_sessions, 1_000);
        assert_eq!(cfg.security.imap_max_concurrent_sessions, 1_000);
        assert_eq!(cfg.security.imap_max_connections_per_minute, 60);
        assert_eq!(cfg.security.imap_max_commands_per_minute, 300);
        assert_eq!(cfg.security.smtp_max_connections_per_minute, 60);
        assert_eq!(cfg.security.smtp_max_commands_per_minute, 120);
        assert_eq!(cfg.security.smtp_max_recipients, 100);
        assert_eq!(cfg.security.submission_max_recipients, 50);
        assert_eq!(cfg.security.submission_max_messages_per_minute, 30);
        assert!(!cfg.security.submission_require_from_alignment);
        assert!(!cfg.security.clamav_enabled);
        assert_eq!(
            cfg.security.imap_sasl_mechanisms,
            ["PLAIN", "LOGIN", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]
        );
        assert_eq!(
            cfg.security.smtp_sasl_mechanisms,
            ["PLAIN", "LOGIN", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]
        );
        assert!(cfg.security.oauth.is_none());
        assert!(!cfg.security.rspamd_enabled);
        assert!(!cfg.security.scanners_enabled());
        assert_eq!(cfg.global.tls.minimum_version, TlsMinimumVersion::Tls12);
        assert!(cfg.global.tls.cipher_suites.is_empty());
        assert!(cfg.global.tls.ocsp_response.is_none());
    }

    #[test]
    fn oauth_introspection_configuration_parses_without_exposing_secret() {
        let cfg: Config = toml::from_str(
            r#"[global]
mail_root = "mail"
db_path = "rmail.db"
[security.oauth]
introspection_url = "https://identity.example.test/oauth/introspect"
client_id = "rmail"
client_secret = "top-secret"
required_scopes = ["mail"]
identity_claim = "email"
issuer = "https://identity.example.test/"
audience = "rmail"
timeout_ms = 2500
"#,
        )
        .expect("OAuth configuration");
        let oauth = cfg.security.oauth.expect("OAuth settings");
        assert_eq!(oauth.identity_claim, "email");
        assert_eq!(oauth.required_scopes, ["mail"]);
        assert_eq!(oauth.timeout_ms, 2500);
        assert!(!format!("{oauth:?}").contains("top-secret"));
    }

    #[test]
    fn tls_policy_parses_ocsp_response_path() {
        let cfg: Config = toml::from_str(
            "[global]\nmail_root = \"mail\"\ndb_path = \"rmail.db\"\n[global.tls]\nocsp_response = \"/etc/rmail/ocsp.der\"\n",
        )
        .expect("config");
        assert_eq!(
            cfg.global.tls.ocsp_response.as_deref(),
            Some("/etc/rmail/ocsp.der")
        );
    }

    #[test]
    fn security_parses_enums_and_values() {
        let cfg: Config = toml::from_str(
            r#"
[global]
mail_root = "mail"
db_path = "rmail.db"

[security]
imap_sasl_mechanisms = ["SCRAM-SHA-256"]
smtp_sasl_mechanisms = ["SCRAM-SHA-256"]
submission_require_from_alignment = true
scanner_failure_action = "reject"
scanner_timeout_ms = 42
scanner_max_message_bytes = 99
clamav_enabled = true
clamav_endpoint = "tcp:127.0.0.1:3310"
rspamd_enabled = true
rspamd_url = "http://localhost:11333/checkv2"
rspamd_quarantine_actions = ["add header"]
rspamd_reject_actions = ["reject"]
"#,
        )
        .expect("config");
        assert_eq!(
            cfg.security.scanner_failure_action,
            ScannerFailureAction::Reject
        );
        assert_eq!(cfg.security.scanner_timeout_ms, 42);
        assert_eq!(cfg.security.imap_sasl_mechanisms, ["SCRAM-SHA-256"]);
        assert_eq!(cfg.security.smtp_sasl_mechanisms, ["SCRAM-SHA-256"]);
        assert_eq!(cfg.security.scanner_max_message_bytes, 99);
        assert!(cfg.security.submission_require_from_alignment);
        assert!(cfg.security.scanners_enabled());
    }

    #[test]
    fn unified_listener_table_supports_concise_dual_stack_configuration() {
        let cfg: Config = toml::from_str(
            r#"
[global]
mail_root = "mail"
db_path = "rmail.db"

[global.tcp_listener]
ipv6_only = false
reuse_port = true
backlog = 256

[global.listeners]
smtp = ["[::]:25"]
lmtp = ["127.0.0.1:24"]
submission = ["127.0.0.1:587"]
imap = ["[::1]:143"]
imaps = []
"#,
        )
        .expect("config");

        assert_eq!(cfg.global.smtp_listeners(), ["[::]:25"]);
        assert_eq!(cfg.global.lmtp_listeners(), ["127.0.0.1:24"]);
        assert_eq!(cfg.global.submission_listeners(), ["127.0.0.1:587"]);
        assert_eq!(cfg.global.imap_listeners(), ["[::1]:143"]);
        assert!(cfg.global.imaps_listeners().is_empty());
        assert!(!cfg.global.tcp_listener.ipv6_only);
        assert!(cfg.global.tcp_listener.reuse_port);
        assert_eq!(cfg.global.tcp_listener.backlog, 256);
    }

    #[test]
    fn the_file_only_bootstraps_and_settings_come_from_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let path = dir.path().join("rmail.toml");
        std::fs::write(
            &path,
            format!(
                "[global]\nmail_root = \"mail\"\ndb_path = {:?}\n[global.listeners]\nsmtp = [\"[::]:25\"]\n",
                db.display().to_string()
            ),
        )
        .unwrap();
        // Values other than mail_root and db_path are ignored.
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.global.smtp_listeners(),
            ["127.0.0.1:2525", "[::1]:2525"]
        );
        let mut conn = crate::settings::open(&db).unwrap();
        crate::settings::update(
            &mut conn,
            &std::collections::BTreeMap::from([(
                "global.listeners.smtp".to_string(),
                serde_json::json!(["[::]:25"]),
            )]),
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.global.smtp_listeners(), ["[::]:25"]);
        assert_eq!(config.settings_revision, 1);

        std::fs::write(&path, "[global]\nmail_root = \"mail\"\n").unwrap();
        let error = Config::load(&path).unwrap_err();
        assert!(format!("{error:#}").contains("db_path"), "{error:#}");
    }

    #[test]
    fn distributed_example_configs_only_bootstrap() {
        for text in [
            include_str!("../../../config/example.toml"),
            include_str!("../../../config/test.toml"),
        ] {
            let file = serde_json::to_value(toml::from_str::<toml::Value>(text).unwrap()).unwrap();
            let keys = crate::settings::flatten(&file)
                .into_keys()
                .collect::<Vec<_>>();
            assert_eq!(keys, ["global.db_path", "global.mail_root"]);
        }
    }
}

#[cfg(test)]
mod admin_password_policy_tests {
    use super::AdminPasswordPolicy;

    #[test]
    fn default_policy_keeps_the_legacy_minimum() {
        let policy = AdminPasswordPolicy::default();
        assert!(policy.check("admin", "short").is_err());
        assert!(policy.check("admin", "long enough pw").is_ok());
    }

    #[test]
    fn enforces_length_bounds_and_character_classes() {
        let policy = AdminPasswordPolicy {
            min_length: 8,
            max_length: 12,
            require_lowercase: true,
            require_uppercase: true,
            require_digit: true,
            require_symbol: true,
            forbid_username: true,
        };
        assert!(policy.check("admin", "Abcdef1!").is_ok());
        assert!(policy.check("admin", "Abc1!").is_err());
        assert!(policy.check("admin", "Abcdefgh1!xyz").is_err());
        assert!(policy.check("admin", "ABCDEF1!").is_err());
        assert!(policy.check("admin", "abcdef1!").is_err());
        assert!(policy.check("admin", "Abcdefg!").is_err());
        assert!(policy.check("admin", "Abcdefg1").is_err());
        assert!(policy.check("admin", "ADMIN-Pw1!").is_err());
    }
}
