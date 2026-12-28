//! Database-managed runtime settings.
//!
//! The configuration file only bootstraps `global.mail_root` and
//! `global.db_path`. Every other setting is stored as a flattened
//! `section.key` → JSON row in the `settings` table, which is the single
//! source of truth that the admin web UI and `rmail_ctl settings` edit. Other
//! values in the file are ignored (a warning names them).
//!
//! Daemons read settings at startup and record the revision they loaded in
//! `service_state`, so the admin UI can show which services need a restart.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
pub use rusqlite::Connection;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::config::Config;
use crate::sqlite_pool;

/// Keys that must stay in the configuration file.
pub const BOOTSTRAP_KEYS: &[&str] = &["global.mail_root", "global.db_path"];

/// Keys managed through dedicated flows rather than the generic settings
/// editor. Their values are never returned by [`describe`].
pub const RESERVED_KEYS: &[&str] = &[
    "global.web_admin_user",
    "global.web_admin_password_hash",
    "global.webmail_session_secret",
];

/// Internal values (session signing keys and similar) live under this prefix
/// and are never part of the [`Config`] tree.
pub const INTERNAL_PREFIX: &str = "internal.";

pub const SERVICES: &[&str] = &["smtpd", "imapd", "outbound", "web", "webmail", "classifier"];

/// What `global.expected_services` can name: everything but the admin
/// console, which cannot report on itself while it is stopped.
const EXPECTABLE_SERVICES: &[&str] = &["smtpd", "imapd", "outbound", "webmail", "classifier"];

const SMTP: &[&str] = &["smtpd"];
const IMAP: &[&str] = &["imapd"];
const MAIL: &[&str] = &["smtpd", "imapd"];
const MESSAGE_SIZE: &[&str] = &["smtpd", "imapd", "webmail"];
const ALL_TLS: &[&str] = &["smtpd", "imapd", "web", "webmail"];
const ALL_LISTENERS: &[&str] = &["smtpd", "imapd", "web", "webmail"];
const TRACKING: &[&str] = &["smtpd", "outbound"];
const SMTP_IDENTITY: &[&str] = &["smtpd", "outbound"];
const WEB: &[&str] = &["web"];
const WEBMAIL: &[&str] = &["webmail"];
const HTTP: &[&str] = &["web", "webmail"];
const CLASSIFIER: &[&str] = &["classifier"];
const OUTBOUND: &[&str] = &["outbound"];
const ALL: &[&str] = &["smtpd", "imapd", "outbound", "web", "webmail", "classifier"];
/// Read on every use; no restart needed.
const LIVE: &[&str] = &[];

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SettingKind {
    Bool,
    Integer {
        min: i64,
        max: i64,
    },
    Text,
    /// Write-only value; reads only report whether it is set.
    Secret,
    List,
    /// List of `ip:port` socket addresses.
    AddressList,
    Choice {
        options: &'static [&'static str],
    },
    MultiChoice {
        options: &'static [&'static str],
        /// Whether choosing none of them makes sense.
        may_be_empty: bool,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct SettingSpec {
    pub key: &'static str,
    pub group: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub kind: SettingKind,
    /// Daemons that read this setting at startup.
    pub services: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct SettingGroup {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

pub const GROUPS: &[SettingGroup] = &[
    SettingGroup {
        id: "identity",
        label: "Server identity",
        description: "How this server names itself to other mail systems.",
    },
    SettingGroup {
        id: "network",
        label: "Listeners",
        description: "Socket addresses each service binds. For every address use both 0.0.0.0:port (IPv4) and [::]:port (IPv6).",
    },
    SettingGroup {
        id: "tls",
        label: "TLS",
        description: "Certificates and protocol policy shared by every TLS listener.",
    },
    SettingGroup {
        id: "acme",
        label: "Certificates (ACME)",
        description: "Automatic certificates from Let's Encrypt or another ACME CA. Managed on the Certificates page; changes apply without a restart.",
    },
    SettingGroup {
        id: "auth",
        label: "Authentication",
        description: "SASL mechanisms offered to IMAP and SMTP clients and submission policy.",
    },
    SettingGroup {
        id: "limits",
        label: "Limits",
        description: "The largest message, and resource-exhaustion controls for the IMAP, SMTP and web listeners.",
    },
    SettingGroup {
        id: "filtering",
        label: "Content filtering",
        description: "Virus and spam scanning for inbound mail.",
    },
    SettingGroup {
        id: "outbound",
        label: "Outbound queue",
        description: "How long undelivered mail is retried, and how long delivered mail is kept.",
    },
    SettingGroup {
        id: "policy",
        label: "Mail policy",
        description: "Inbound authentication policy enforcement.",
    },
    SettingGroup {
        id: "oauth",
        label: "OAuth",
        description: "RFC 7662 token introspection used by OAUTHBEARER and XOAUTH2. Leave the URL empty to disable.",
    },
    SettingGroup {
        id: "classifier",
        label: "Mail organization",
        description: "Folder suggestions from local or cloud models. Pick models and providers on the Organization page; changes apply without a restart.",
    },
    SettingGroup {
        id: "compose_ai",
        label: "Writing suggestions",
        description: "AI continuations and rewrites while composing in webmail, from any OpenAI-compatible Chat Completions endpoint (OpenAI, OpenRouter, Ollama, vLLM). Users opt in in their compose settings; only the draft around the cursor, the subject and a quoted original are sent. Changes apply without a restart.",
    },
    SettingGroup {
        id: "activesync",
        label: "ActiveSync",
        description: "Exchange ActiveSync at https://<webmail host>/Microsoft-Server-ActiveSync, for the mail apps built into phones (iOS Mail, Android, Outlook): mail, contacts and calendars. Users sign in with their address and password, or an app password with two-factor sign-in. Changes apply without a restart.",
    },
    SettingGroup {
        id: "backup_upload",
        label: "Backup upload",
        description: "Copies of the nightly backups (rmail_backup.timer) kept off the machine: S3-compatible storage (AWS S3, Google Cloud Storage with an HMAC key, Cloudflare R2, Backblaze B2, MinIO...), Azure Blob Storage, or a server over SFTP. Backups hold password hashes and keys: use a private bucket or container. Archive storage classes are cheapest but are charged for a minimum time (often 90 to 365 days) and take hours to read back.",
    },
    SettingGroup {
        id: "oidc",
        label: "Single sign-on",
        description: "Webmail sign-in through an OpenID Connect provider (Google, Microsoft Entra ID, Keycloak, Authentik...). Register https://<webmail host>/api/oidc/callback as the redirect URI. The provider's email must be an existing mailbox; mail apps keep using passwords or app passwords. Changes apply without a restart.",
    },
    SettingGroup {
        id: "files",
        label: "File storage",
        description: "Each user's own files, in webmail's Files view and over WebDAV (https://<webmail host>/webdav/) for file managers and sync apps. Changes apply without a restart.",
    },
    SettingGroup {
        id: "file_links",
        label: "Large files",
        description: "Files too large to attach, sent from webmail as download links that expire. Anyone with a link can download the file until then. Changes apply without a restart.",
    },
    SettingGroup {
        id: "alerts",
        label: "Alerts",
        description: "Messages to you when something on the server breaks. Managed on the Alerts page; changes apply without a restart.",
    },
    SettingGroup {
        id: "monitoring",
        label: "Monitoring",
        description: "What counts as a healthy server on the Overview and System pages and in /readyz.",
    },
    SettingGroup {
        id: "logging",
        label: "Logging",
        description: "Structured JSON logs written by every daemon, shown on the Logs page.",
    },
    SettingGroup {
        id: "tracking",
        label: "Message tracking",
        description: "How long the history behind the Messages page is kept. It has senders, recipients and what the servers said, never the content of a message.",
    },
];

const IMAP_SASL: &[&str] = &[
    "PLAIN",
    "LOGIN",
    "SCRAM-SHA-256",
    "SCRAM-SHA-256-PLUS",
    "OAUTHBEARER",
    "XOAUTH2",
];
const SMTP_SASL: &[&str] = &[
    "PLAIN",
    "LOGIN",
    "SCRAM-SHA-256",
    "SCRAM-SHA-256-PLUS",
    "OAUTHBEARER",
    "XOAUTH2",
];
const OAUTH_MECHANISMS: &[&str] = &["OAUTHBEARER", "XOAUTH2"];

const fn int(min: i64, max: i64) -> SettingKind {
    SettingKind::Integer { min, max }
}

const fn spec(
    key: &'static str,
    group: &'static str,
    label: &'static str,
    help: &'static str,
    kind: SettingKind,
    services: &'static [&'static str],
) -> SettingSpec {
    SettingSpec {
        key,
        group,
        label,
        help,
        kind,
        services,
    }
}

pub const SETTINGS: &[SettingSpec] = &[
    spec(
        "global.hostname",
        "identity",
        "Hostname",
        "Fully qualified domain name used in the SMTP/LMTP greeting, EHLO/HELO and Received headers. Empty uses the system hostname.",
        SettingKind::Text,
        SMTP_IDENTITY,
    ),
    spec(
        "global.listeners.smtp",
        "network",
        "SMTP",
        "Inbound MX listeners (port 25).",
        SettingKind::AddressList,
        SMTP,
    ),
    spec(
        "global.listeners.submission",
        "network",
        "Submission",
        "Authenticated submission with STARTTLS (port 587).",
        SettingKind::AddressList,
        SMTP,
    ),
    spec(
        "global.listeners.smtps",
        "network",
        "SMTPS",
        "Implicit-TLS submission (port 465).",
        SettingKind::AddressList,
        SMTP,
    ),
    spec(
        "global.listeners.lmtp",
        "network",
        "LMTP",
        "Local delivery endpoints. Bind loopback or a private address only.",
        SettingKind::AddressList,
        SMTP,
    ),
    spec(
        "global.listeners.imap",
        "network",
        "IMAP",
        "IMAP with STARTTLS (port 143).",
        SettingKind::AddressList,
        IMAP,
    ),
    spec(
        "global.listeners.imaps",
        "network",
        "IMAPS",
        "Implicit-TLS IMAP (port 993).",
        SettingKind::AddressList,
        IMAP,
    ),
    spec(
        "global.listeners.pop3",
        "network",
        "POP3",
        "POP3 with STLS (port 110) for legacy clients. Reads the INBOX; needs a TLS certificate for password login off loopback.",
        SettingKind::AddressList,
        IMAP,
    ),
    spec(
        "global.listeners.pop3s",
        "network",
        "POP3S",
        "Implicit-TLS POP3 (port 995).",
        SettingKind::AddressList,
        IMAP,
    ),
    spec(
        "global.listeners.managesieve",
        "network",
        "ManageSieve",
        "Mail filter script management (RFC 5804), STARTTLS (port 4190). Needs a TLS certificate.",
        SettingKind::AddressList,
        IMAP,
    ),
    spec(
        "global.listeners.admin",
        "network",
        "Admin console",
        "This admin console. Non-loopback addresses require an admin password.",
        SettingKind::AddressList,
        WEB,
    ),
    spec(
        "global.listeners.webmail",
        "network",
        "Webmail",
        "User webmail.",
        SettingKind::AddressList,
        WEBMAIL,
    ),
    spec(
        "global.listeners.http",
        "network",
        "Plain HTTP",
        "Usually 0.0.0.0:80 and [::]:80. Answers ACME http-01 challenges and redirects every other request to HTTPS.",
        SettingKind::AddressList,
        WEB,
    ),
    spec(
        "global.http_redirect_url",
        "network",
        "HTTP redirect target",
        "Base URL plain-HTTP requests are redirected to, e.g. https://mail.example.com. Empty keeps the requested host and switches to https://.",
        SettingKind::Text,
        WEB,
    ),
    spec(
        "global.tcp_listener.ipv6_only",
        "network",
        "IPv6-only wildcards",
        "When off, a [::]:port listener also accepts IPv4, and a 0.0.0.0 listener on the same port fails to start.",
        SettingKind::Bool,
        ALL_LISTENERS,
    ),
    spec(
        "global.tcp_listener.reuse_port",
        "network",
        "SO_REUSEPORT",
        "Allow several processes to bind the same sockets.",
        SettingKind::Bool,
        ALL_LISTENERS,
    ),
    spec(
        "global.tcp_listener.backlog",
        "network",
        "Listen backlog",
        "Pending-connection queue length per socket.",
        int(1, 65_535),
        ALL_LISTENERS,
    ),
    spec(
        "global.tls_cert",
        "tls",
        "Certificate chain",
        "PEM certificate chain path. Reloaded on SIGHUP.",
        SettingKind::Text,
        ALL_TLS,
    ),
    spec(
        "global.tls_key",
        "tls",
        "Private key",
        "PEM private key path. Reloaded on SIGHUP.",
        SettingKind::Text,
        ALL_TLS,
    ),
    spec(
        "global.tls.minimum_version",
        "tls",
        "Minimum TLS version",
        "Oldest protocol version accepted.",
        SettingKind::Choice {
            options: &["1.2", "1.3"],
        },
        ALL_TLS,
    ),
    spec(
        "global.tls.cipher_suites",
        "tls",
        "Cipher suites",
        "Rustls suite names. Empty uses the safe Rustls defaults.",
        SettingKind::List,
        ALL_TLS,
    ),
    spec(
        "global.tls.ocsp_response",
        "tls",
        "OCSP response",
        "Path to a DER OCSP response to staple.",
        SettingKind::Text,
        ALL_TLS,
    ),
    spec(
        "global.tls.web_http_only",
        "tls",
        "Web behind TLS proxy",
        "Serve admin and webmail over plain HTTP because a reverse proxy terminates HTTPS.",
        SettingKind::Bool,
        &["web", "webmail"],
    ),
    spec(
        "acme.enabled",
        "acme",
        "Automatic certificates",
        "Request the TLS certificate from the CA below and renew it automatically. It is written to the certificate and key paths (or <mail_root>/tls/ when unset) and every service reloads it when it changes.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "acme.domains",
        "acme",
        "Certificate names",
        "One name per line; the first becomes the subject. Empty uses the server hostname. Wildcards (*.example.com) need the DNS challenge.",
        SettingKind::List,
        LIVE,
    ),
    spec(
        "acme.email",
        "acme",
        "Contact email",
        "Registered with the CA for account and policy notices. Optional.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.ca",
        "acme",
        "Certificate authority",
        "Let's Encrypt staging issues untrusted test certificates.",
        SettingKind::Choice {
            options: &["letsencrypt", "letsencrypt-staging", "zerossl", "custom"],
        },
        LIVE,
    ),
    spec(
        "acme.directory_url",
        "acme",
        "Directory URL",
        "ACME directory of a custom CA, e.g. https://ca.internal/acme/acme/directory.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.eab_kid",
        "acme",
        "EAB key ID",
        "External account binding key ID. Required by ZeroSSL.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.eab_hmac_key",
        "acme",
        "EAB HMAC key",
        "External account binding HMAC key (base64url), used once when the account is registered.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "acme.challenge",
        "acme",
        "Challenge",
        "http-01 needs port 80 reachable from the internet; dns-01 publishes a TXT record through the DNS provider.",
        SettingKind::Choice {
            options: &["http-01", "dns-01"],
        },
        LIVE,
    ),
    spec(
        "acme.dns.provider",
        "acme",
        "DNS provider",
        "Where the _acme-challenge TXT records are published.",
        SettingKind::Choice {
            options: &[
                "cloudflare",
                "digitalocean",
                "desec",
                "gandi",
                "route53",
                "rfc2136",
            ],
        },
        LIVE,
    ),
    spec(
        "acme.dns.api_token",
        "acme",
        "API token",
        "Cloudflare (Zone:Read and DNS:Edit), DigitalOcean, deSEC or Gandi personal access token.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "acme.dns.zone",
        "acme",
        "DNS zone",
        "Zone that holds the challenge records. Empty finds it from DNS.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.dns.aws_access_key_id",
        "acme",
        "AWS access key ID",
        "Route 53 credentials; the key needs route53:ListHostedZonesByName and route53:ChangeResourceRecordSets.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.dns.aws_secret_access_key",
        "acme",
        "AWS secret access key",
        "",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "acme.dns.rfc2136_server",
        "acme",
        "Update server",
        "Primary name server accepting RFC 2136 updates, as host or host:port.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.dns.tsig_key_name",
        "acme",
        "TSIG key name",
        "",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "acme.dns.tsig_secret",
        "acme",
        "TSIG secret",
        "Base64 secret, as in the BIND key file.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "acme.dns.tsig_algorithm",
        "acme",
        "TSIG algorithm",
        "",
        SettingKind::Choice {
            options: &["hmac-sha256", "hmac-sha512"],
        },
        LIVE,
    ),
    spec(
        "acme.dns.propagation_timeout_seconds",
        "acme",
        "Propagation timeout (s)",
        "How long to wait for the TXT record on every authoritative name server.",
        int(10, 3_600),
        LIVE,
    ),
    spec(
        "security.imap_sasl_mechanisms",
        "auth",
        "IMAP mechanisms",
        "PLAIN and LOGIN are only offered over TLS.",
        SettingKind::MultiChoice {
            options: IMAP_SASL,
            may_be_empty: false,
        },
        IMAP,
    ),
    spec(
        "security.smtp_sasl_mechanisms",
        "auth",
        "SMTP mechanisms",
        "PLAIN and LOGIN are only offered over TLS.",
        SettingKind::MultiChoice {
            options: SMTP_SASL,
            may_be_empty: false,
        },
        SMTP,
    ),
    spec(
        "security.submission_require_from_alignment",
        "auth",
        "Require From alignment",
        "Every From address on submitted mail must match the authenticated mailbox.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.admin_password_policy.min_length",
        "auth",
        "Admin password: minimum length",
        "Applies when the admin password is set or changed.",
        int(1, 1_024),
        LIVE,
    ),
    spec(
        "security.admin_password_policy.max_length",
        "auth",
        "Admin password: maximum length",
        "Upper bound in characters.",
        int(1, 1_024),
        LIVE,
    ),
    spec(
        "security.admin_password_policy.require_lowercase",
        "auth",
        "Admin password: require lowercase",
        "",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "security.admin_password_policy.require_uppercase",
        "auth",
        "Admin password: require uppercase",
        "",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "security.admin_password_policy.require_digit",
        "auth",
        "Admin password: require digit",
        "",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "security.admin_password_policy.require_symbol",
        "auth",
        "Admin password: require symbol",
        "",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "security.admin_password_policy.forbid_username",
        "auth",
        "Admin password: forbid username",
        "Reject passwords that contain the admin username.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "security.max_message_bytes",
        "limits",
        "Largest message (bytes)",
        "For mail received, submitted and appended over IMAP, and for webmail, JMAP and ActiveSync. Attachments grow by 37% on the way: the default of 35 MiB carries 25 MiB of files.",
        int(1024 * 1024, 1024 * 1024 * 1024),
        MESSAGE_SIZE,
    ),
    spec(
        "security.imap_max_concurrent_sessions",
        "limits",
        "IMAP concurrent sessions",
        "",
        int(1, 1_000_000),
        IMAP,
    ),
    spec(
        "security.imap_max_connections_per_minute",
        "limits",
        "IMAP connections / minute / IP",
        "",
        int(1, 1_000_000),
        IMAP,
    ),
    spec(
        "security.imap_max_commands_per_minute",
        "limits",
        "IMAP commands / minute / session",
        "",
        int(1, 1_000_000),
        IMAP,
    ),
    spec(
        "security.smtp_max_concurrent_sessions",
        "limits",
        "SMTP concurrent sessions",
        "",
        int(1, 1_000_000),
        SMTP,
    ),
    spec(
        "security.smtp_max_connections_per_minute",
        "limits",
        "SMTP connections / minute / IP",
        "",
        int(1, 1_000_000),
        SMTP,
    ),
    spec(
        "security.smtp_max_commands_per_minute",
        "limits",
        "SMTP commands / minute / session",
        "",
        int(1, 1_000_000),
        SMTP,
    ),
    spec(
        "security.smtp_max_recipients",
        "limits",
        "SMTP recipients / message",
        "",
        int(1, 100_000),
        SMTP,
    ),
    spec(
        "security.submission_max_recipients",
        "limits",
        "Submission recipients / message",
        "",
        int(1, 100_000),
        SMTP,
    ),
    spec(
        "security.submission_max_messages_per_minute",
        "limits",
        "Submitted messages / minute / user",
        "",
        int(1, 1_000_000),
        SMTP,
    ),
    spec(
        "security.submission_max_messages_per_user_per_day",
        "limits",
        "Messages per account per day",
        "Caps steady sending from one account, e.g. a compromised one. 0 means unlimited.",
        int(0, 10_000_000),
        SMTP,
    ),
    spec(
        "security.submission_max_messages_per_domain_per_hour",
        "limits",
        "Messages per domain per hour",
        "Caps all accounts of one sending domain together. 0 means unlimited.",
        int(0, 10_000_000),
        SMTP,
    ),
    spec(
        "security.clamav_enabled",
        "filtering",
        "ClamAV",
        "Scan inbound mail with clamd.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.clamav_endpoint",
        "filtering",
        "ClamAV endpoint",
        "unix:/path/to/socket or tcp:host:port.",
        SettingKind::Text,
        SMTP,
    ),
    spec(
        "security.rspamd_enabled",
        "filtering",
        "Rspamd",
        "Score inbound mail with rspamd.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.rspamd_url",
        "filtering",
        "Rspamd URL",
        "rspamd /checkv2 endpoint.",
        SettingKind::Text,
        SMTP,
    ),
    spec(
        "security.rspamd_quarantine_actions",
        "filtering",
        "Quarantine actions",
        "Rspamd actions that deliver to Junk.",
        SettingKind::List,
        SMTP,
    ),
    spec(
        "security.rspamd_reject_actions",
        "filtering",
        "Reject actions",
        "Rspamd actions that reject at SMTP time.",
        SettingKind::List,
        SMTP,
    ),
    spec(
        "security.mta_sts_mode",
        "tls",
        "MTA-STS policy",
        "Publish an MTA-STS policy for hosted domains. Needs an mta-sts.<domain> DNS name and a trusted certificate. Start with testing.",
        SettingKind::Choice {
            options: &["none", "testing", "enforce"],
        },
        LIVE,
    ),
    spec(
        "security.mta_sts_max_age_secs",
        "tls",
        "MTA-STS max age (s)",
        "How long senders cache the policy.",
        int(60, 31_557_600),
        LIVE,
    ),
    spec(
        "security.tls_rpt_enabled",
        "tls",
        "SMTP TLS reports",
        "Send daily TLS reports (RFC 8460) to domains that publish a _smtp._tls record, covering sessions checked against their MTA-STS policy.",
        SettingKind::Bool,
        OUTBOUND,
    ),
    spec(
        "security.dane_enabled",
        "tls",
        "Outbound DANE",
        "Authenticate recipient MX hosts with DNSSEC-signed TLSA records (RFC 7672). Requires a resolver that passes DNSSEC records; signed domains are deferred if it strips them.",
        SettingKind::Bool,
        OUTBOUND,
    ),
    spec(
        "outbound.message_lifetime_hours",
        "outbound",
        "Give up after (hours)",
        "How long a message that cannot be delivered is retried before it is returned to its sender. The mail standard asks for at least 4 to 5 days (96 to 120 hours).",
        int(1, 720),
        OUTBOUND,
    ),
    spec(
        "outbound.bounce_lifetime_hours",
        "outbound",
        "Give up on bounces after (hours)",
        "The same for bounces, reports and other mail without a sender. Never longer than ordinary mail.",
        int(1, 720),
        OUTBOUND,
    ),
    spec(
        "outbound.max_retry_interval_minutes",
        "outbound",
        "Longest retry interval (min)",
        "Waits between attempts start at a minute and double up to this.",
        int(5, 1_440),
        OUTBOUND,
    ),
    spec(
        "outbound.delay_notice_hours",
        "outbound",
        "Delay notice after (hours)",
        "When a sender is told that a message is still waiting. Zero sends no notice.",
        int(0, 720),
        OUTBOUND,
    ),
    spec(
        "outbound.sent_retention_days",
        "outbound",
        "Keep delivered mail (days)",
        "Delivered messages stay on disk this long, so they can be inspected or sent again from the queue page. Zero keeps none.",
        int(0, 365),
        OUTBOUND,
    ),
    spec(
        "security.greylist_enabled",
        "filtering",
        "Greylisting",
        "Defer the first delivery from unknown sender/recipient/network triples on inbound SMTP.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.greylist_delay_secs",
        "filtering",
        "Greylist delay (s)",
        "Minimum wait before a deferred triple is accepted.",
        int(1, 86_400),
        SMTP,
    ),
    spec(
        "security.greylist_persist_interval_secs",
        "filtering",
        "Greylist save interval (s)",
        "How often changed greylist state is written to disk. Changes are batched; nothing is written while idle.",
        int(10, 86_400),
        SMTP,
    ),
    spec(
        "security.dmarc_failure_reports",
        "filtering",
        "DMARC failure reports",
        "Send failure reports (RFC 6591) to domains whose DMARC policy asks for them (ruf, fo). Each report includes the failing message's headers but not its body; at most 10 per domain per hour.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.feedback_addresses",
        "filtering",
        "Feedback loop addresses",
        "Addresses you registered with mailbox providers' complaint feedback loops (e.g. fbl@example.com), one per line; a bare local part such as abuse matches it in every hosted domain. Abuse reports (ARF, RFC 5965) sent there are still delivered, and are also recorded and tied to the account that sent the reported message. Empty disables recording.",
        SettingKind::List,
        SMTP,
    ),
    spec(
        "security.feedback_complaint_threshold",
        "filtering",
        "Complaint warning threshold",
        "Log a warning when one account draws this many complaints from authenticated feedback reports within 24 hours. 0 disables the warning.",
        int(0, 1_000_000),
        SMTP,
    ),
    spec(
        "security.srs_domain",
        "filtering",
        "SRS domain",
        "Rewrite the envelope sender of mail forwarded by aliases, catchalls and Sieve redirects into this domain (Sender Rewriting Scheme), so SPF passes at the next hop, and return bounces to the original sender. The domain's MX and SPF must point at this server. Empty disables SRS.",
        SettingKind::Text,
        SMTP,
    ),
    spec(
        "security.imap_message_limit",
        "limits",
        "IMAP message limit",
        "Most messages one IMAP command may touch (RFC 9738 MESSAGELIMIT, at least 1000). Larger FETCH, STORE, SEARCH and MOVE commands handle the newest messages and tell the client where to continue; larger COPY and APPEND are refused. Clients that do not know the extension see partial results, so 0 (no limit) is the default.",
        int(0, 100_000_000),
        IMAP,
    ),
    spec(
        "security.proxy_protocol_trusted_networks",
        "limits",
        "PROXY protocol networks",
        "Load balancer addresses or networks (e.g. 10.0.0.0/8), one per line. Their SMTP, IMAP, POP3 and ManageSieve connections must start with a HAProxy PROXY header (v1 or v2) carrying the client address. Empty disables it.",
        SettingKind::List,
        MAIL,
    ),
    spec(
        "security.http_max_connections",
        "limits",
        "Web connections",
        "Open connections the admin console and webmail each accept, phones waiting for new mail included.",
        int(16, 1_000_000),
        HTTP,
    ),
    spec(
        "security.http_max_connections_per_client",
        "limits",
        "Web connections / client address",
        "Everyone behind one NAT shares an address (IPv6: a /64), and every phone and mail app may hold a connection open, so leave room for a whole office. For clients of a trusted proxy this limits requests in progress.",
        int(8, 1_000_000),
        HTTP,
    ),
    spec(
        "security.http_trusted_proxies",
        "limits",
        "Trusted web proxies",
        "Reverse proxies in front of the admin console and webmail (addresses or networks such as 10.0.0.0/8, one per line). For their connections the client's address is taken from X-Forwarded-For or Forwarded, for sign-in limits, connection limits and logs. Without this everyone behind a proxy shares its address. List only proxies you run: they can claim any address.",
        SettingKind::List,
        HTTP,
    ),
    spec(
        "security.dnsbl_zones",
        "filtering",
        "DNS blocklists",
        "Blocklist zones (e.g. zen.spamhaus.org). Listed clients are rejected at MAIL FROM; lookup failures never block mail.",
        SettingKind::List,
        SMTP,
    ),
    spec(
        "security.dnsbl_timeout_ms",
        "filtering",
        "DNSBL timeout (ms)",
        "",
        int(100, 30_000),
        SMTP,
    ),
    spec(
        "security.scanner_failure_action",
        "filtering",
        "When a scanner fails",
        "tempfail asks the sender to retry later.",
        SettingKind::Choice {
            options: &["tempfail", "accept", "reject"],
        },
        SMTP,
    ),
    spec(
        "security.scanner_timeout_ms",
        "filtering",
        "Scanner timeout (ms)",
        "",
        int(1, 600_000),
        SMTP,
    ),
    spec(
        "security.scanner_max_message_bytes",
        "filtering",
        "Max scanned size (bytes)",
        "Larger messages count as a scanner failure and get the action set for that. 0 follows the largest message the server accepts.",
        int(0, i64::MAX),
        SMTP,
    ),
    spec(
        "global.enforce_dmarc",
        "policy",
        "Enforce DMARC",
        "Refuse mail that fails the sender's DMARC policy when that policy is reject. Off, such mail goes to the Junk folder, as mail failing a quarantine policy always does.",
        SettingKind::Bool,
        SMTP,
    ),
    spec(
        "security.oauth.introspection_url",
        "oauth",
        "Introspection URL",
        "HTTPS RFC 7662 endpoint.",
        SettingKind::Text,
        MAIL,
    ),
    spec(
        "security.oauth.client_id",
        "oauth",
        "Client ID",
        "",
        SettingKind::Text,
        MAIL,
    ),
    spec(
        "security.oauth.client_secret",
        "oauth",
        "Client secret",
        "",
        SettingKind::Secret,
        MAIL,
    ),
    spec(
        "security.oauth.required_scopes",
        "oauth",
        "Required scopes",
        "",
        SettingKind::List,
        MAIL,
    ),
    spec(
        "security.oauth.identity_claim",
        "oauth",
        "Identity claim",
        "Token claim that names the mailbox.",
        SettingKind::Choice {
            options: &["username", "sub", "email"],
        },
        MAIL,
    ),
    spec(
        "security.oauth.issuer",
        "oauth",
        "Issuer",
        "Expected iss claim.",
        SettingKind::Text,
        MAIL,
    ),
    spec(
        "security.oauth.audience",
        "oauth",
        "Audience",
        "Expected aud claim.",
        SettingKind::Text,
        MAIL,
    ),
    spec(
        "security.oauth.timeout_ms",
        "oauth",
        "Timeout (ms)",
        "",
        int(1, 600_000),
        MAIL,
    ),
    spec(
        "security.oauth.allow_insecure_http",
        "oauth",
        "Allow plain HTTP",
        "Only for a loopback identity provider.",
        SettingKind::Bool,
        MAIL,
    ),
    spec(
        "classifier.enabled",
        "classifier",
        "Enabled",
        "Run the classifier for accounts that opt in from webmail.",
        SettingKind::Bool,
        CLASSIFIER,
    ),
    spec(
        "classifier.label_confidence",
        "classifier",
        "Label confidence (%)",
        "Minimum probability before a label is applied. Labels use the fallback model.",
        int(1, 100),
        CLASSIFIER,
    ),
    spec(
        "classifier.label_discovery",
        "classifier",
        "AI-created labels",
        "Let the local or OpenRouter chat model create a new label when none fits (Jev only picks existing labels). Labels users remove are not created again.",
        SettingKind::Bool,
        CLASSIFIER,
    ),
    spec(
        "classifier.embed_provider",
        "classifier",
        "Embedding provider",
        "local runs a model on this server. openrouter (or any OpenAI-compatible endpoint) and openai send the text of every message learned or classified to that provider, only for users who agreed to it in webmail.",
        SettingKind::Choice {
            options: &["local", "openrouter", "openai"],
        },
        CLASSIFIER,
    ),
    spec(
        "classifier.embed_model",
        "classifier",
        "Embedding model",
        "File name in the models directory (local provider).",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.chat_provider",
        "classifier",
        "Fallback provider",
        "Where uncertain messages are decided and labels applied. openrouter takes any OpenAI-compatible endpoint (Claude Haiku 5.5 there is anthropic/claude-haiku-5-5); openai and anthropic call those providers' own APIs. jev is TypeSafe's decision model, which picks one folder with a confidence instead of generating text. Cloud providers only see mail of users who agreed to them in webmail.",
        SettingKind::Choice {
            options: &["local", "openrouter", "openai", "anthropic", "jev"],
        },
        CLASSIFIER,
    ),
    spec(
        "classifier.chat_model",
        "classifier",
        "Chat model",
        "File name in the models directory (local provider). Empty disables the fallback.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.openrouter_api_key",
        "classifier",
        "OpenRouter API key",
        "From openrouter.ai/settings/keys.",
        SettingKind::Secret,
        CLASSIFIER,
    ),
    spec(
        "classifier.openrouter_base_url",
        "classifier",
        "OpenRouter API base",
        "Any OpenAI-compatible endpoint works, such as a self-hosted vLLM or Ollama.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.openrouter_embed_model",
        "classifier",
        "OpenRouter embedding model",
        "Model id, e.g. openai/text-embedding-3-small. Changing it relearns every opted-in mailbox.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.openrouter_chat_model",
        "classifier",
        "OpenRouter chat model",
        "Model id for the fallback, e.g. openai/gpt-4.1-mini. Empty disables it.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.typesafe_api_key",
        "classifier",
        "TypeSafe API key",
        "For the jev fallback provider.",
        SettingKind::Secret,
        CLASSIFIER,
    ),
    spec(
        "classifier.jev_model",
        "classifier",
        "Jev model",
        "jev-latest follows TypeSafe's current release.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.openai_api_key",
        "classifier",
        "OpenAI API key",
        "From platform.openai.com/api-keys, for the openai providers.",
        SettingKind::Secret,
        CLASSIFIER,
    ),
    spec(
        "classifier.openai_embed_model",
        "classifier",
        "OpenAI embedding model",
        "Model id, e.g. text-embedding-3-small. Changing it relearns every opted-in mailbox.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.openai_chat_model",
        "classifier",
        "OpenAI chat model",
        "Model id for the fallback and labels, e.g. gpt-6-luna. Empty disables it.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.anthropic_api_key",
        "classifier",
        "Anthropic API key",
        "From platform.claude.com, for the anthropic provider.",
        SettingKind::Secret,
        CLASSIFIER,
    ),
    spec(
        "classifier.anthropic_chat_model",
        "classifier",
        "Anthropic chat model",
        "Model id for the fallback and labels, e.g. claude-haiku-5-5. Empty disables it.",
        SettingKind::Text,
        CLASSIFIER,
    ),
    spec(
        "classifier.background_tier",
        "classifier",
        "Background tier",
        "flex sends the background worker's OpenAI calls at the flex tier: about half price but slower, and retried (then sent at the standard tier) when OpenAI has no capacity. batch labels new mail through the OpenAI, Anthropic or OpenRouter batch API at half price; labels then arrive within minutes to hours. Calls users wait for in webmail always use the standard tier.",
        SettingKind::Choice {
            options: &["standard", "flex", "batch"],
        },
        CLASSIFIER,
    ),
    spec(
        "classifier.threads",
        "classifier",
        "Inference threads",
        "Zero uses every CPU.",
        int(0, 256),
        CLASSIFIER,
    ),
    spec(
        "classifier.poll_interval_seconds",
        "classifier",
        "Poll interval (s)",
        "How often mailboxes are checked for new mail.",
        int(1, 3_600),
        CLASSIFIER,
    ),
    spec(
        "classifier.backfill_per_folder",
        "classifier",
        "Backfill per folder",
        "Recent messages learned from each folder when an account opts in.",
        int(0, 100_000),
        CLASSIFIER,
    ),
    spec(
        "classifier.max_input_bytes",
        "classifier",
        "Max input (bytes)",
        "Message text given to the models.",
        int(256, 65_536),
        CLASSIFIER,
    ),
    spec(
        "classifier.knn_confidence",
        "classifier",
        "Suggestion confidence (%)",
        "Below this the chat model is asked, when one is configured.",
        int(1, 100),
        CLASSIFIER,
    ),
    spec(
        "classifier.autofile_confidence",
        "classifier",
        "Auto-move confidence (%)",
        "Minimum confidence to move mail into folders users enabled auto-move for.",
        int(1, 100),
        CLASSIFIER,
    ),
    spec(
        "classifier.min_examples",
        "classifier",
        "Minimum examples",
        "Folders with fewer learned messages defer to the chat model.",
        int(1, 1_000),
        CLASSIFIER,
    ),
    spec(
        "compose_ai.enabled",
        "compose_ai",
        "Enabled",
        "Offer writing suggestions to webmail users who opt in.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "compose_ai.base_url",
        "compose_ai",
        "API base",
        "OpenAI-compatible base URL; /chat/completions is appended. E.g. https://openrouter.ai/api/v1 or http://127.0.0.1:11434/v1 for Ollama.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "compose_ai.api_key",
        "compose_ai",
        "API key",
        "Sent as a bearer token by the webmail server only; browsers never see it. Leave empty for local servers without keys.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "compose_ai.model",
        "compose_ai",
        "Model",
        "Model id at the provider. Small, fast models suit suggestions as you type, e.g. gpt-6-luna on OpenAI, openai/gpt-6-luna on OpenRouter, or a 3-8B instruct model such as qwen2.5:7b-instruct on Ollama. Reasoning models (o-series, GPT-5) work but are slower. Empty keeps suggestions off.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "compose_ai.timeout_ms",
        "compose_ai",
        "Timeout (ms)",
        "A suggestion that takes longer is dropped.",
        int(500, 60_000),
        LIVE,
    ),
    spec(
        "compose_ai.requests_per_minute",
        "compose_ai",
        "Requests per user per minute",
        "Suggestions are asked for after a short pause in typing; rewrites count too.",
        int(1, 600),
        LIVE,
    ),
    spec(
        "activesync.enabled",
        "activesync",
        "Enabled",
        "Let phones sync mail over Exchange ActiveSync.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "backup_upload.target",
        "backup_upload",
        "Upload to",
        "Where each nightly backup is copied after it is made.",
        SettingKind::Choice {
            options: &["none", "s3", "azure", "sftp"],
        },
        LIVE,
    ),
    spec(
        "backup_upload.keep",
        "backup_upload",
        "Days of remote backups kept",
        "One from each of this many days is kept, the newest of the day, and older ones are deleted; 0 keeps them all. With archive storage, deleting before the class's minimum time is still charged for it.",
        int(0, 100_000),
        LIVE,
    ),
    spec(
        "backup_upload.s3_endpoint",
        "backup_upload",
        "S3 endpoint",
        "For example https://s3.eu-central-1.amazonaws.com, https://storage.googleapis.com or https://<account>.r2.cloudflarestorage.com.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_region",
        "backup_upload",
        "S3 region",
        "The bucket's region (us-east-1 when the service has none, auto for R2).",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_bucket",
        "backup_upload",
        "S3 bucket",
        "A private bucket.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_prefix",
        "backup_upload",
        "S3 prefix",
        "A folder in the bucket, such as rmail/. Each server needs its own: two with the same prefix in one bucket delete each other's backups. Can be empty when no other server uses the bucket.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_access_key_id",
        "backup_upload",
        "S3 access key ID",
        "For Google Cloud Storage, an HMAC key's access ID.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_secret_access_key",
        "backup_upload",
        "S3 secret key",
        "Allow it to write, list and delete objects in the bucket only.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "backup_upload.s3_storage_class",
        "backup_upload",
        "S3 storage class",
        "Empty for the bucket's default; STANDARD_IA, GLACIER_IR or DEEP_ARCHIVE on AWS; NEARLINE, COLDLINE or ARCHIVE on Google Cloud.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.s3_path_style",
        "backup_upload",
        "S3 path-style addresses",
        "Put the bucket in the path rather than the host name (MinIO, Garage and other self-hosted servers).",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "backup_upload.azure_account",
        "backup_upload",
        "Azure storage account",
        "The account name.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.azure_container",
        "backup_upload",
        "Azure container",
        "A private container.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.azure_prefix",
        "backup_upload",
        "Azure prefix",
        "A folder in the container, such as rmail/. Each server needs its own: two with the same prefix in one container delete each other's backups. Can be empty when no other server uses the container.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.azure_key",
        "backup_upload",
        "Azure account key",
        "The storage account's access key, or leave empty and give a SAS token.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "backup_upload.azure_sas",
        "backup_upload",
        "Azure SAS token",
        "A SAS token for the container with read, write, list and delete permissions.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "backup_upload.azure_tier",
        "backup_upload",
        "Azure access tier",
        "Empty for the account's default; Hot, Cool, Cold or Archive.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.azure_endpoint",
        "backup_upload",
        "Azure endpoint",
        "Only for sovereign clouds or Azurite; empty uses https://<account>.blob.core.windows.net.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.sftp_host",
        "backup_upload",
        "SFTP host",
        "The server's host key is trusted on first connection and checked after that.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.sftp_port",
        "backup_upload",
        "SFTP port",
        "Usually 22.",
        int(1, 65_535),
        LIVE,
    ),
    spec(
        "backup_upload.sftp_user",
        "backup_upload",
        "SFTP user",
        "The account on the server.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.sftp_key_path",
        "backup_upload",
        "SFTP private key file",
        "A key without a passphrase that the rmail user can read, such as /opt/rmail/config/backup_ed25519.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "backup_upload.sftp_path",
        "backup_upload",
        "SFTP directory",
        "Where the backups go on the server. Each rMail server needs its own directory: two with the same one delete each other's backups.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "oidc.enabled",
        "oidc",
        "Enabled",
        "Show the single sign-on button on webmail's sign-in page.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "oidc.issuer",
        "oidc",
        "Issuer URL",
        "For example https://accounts.google.com or https://login.microsoftonline.com/<tenant>/v2.0; must be HTTPS.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "oidc.client_id",
        "oidc",
        "Client ID",
        "From the app registered with the provider.",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "oidc.client_secret",
        "oidc",
        "Client secret",
        "Used by the webmail server only, to exchange the sign-in code.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "oidc.button_label",
        "oidc",
        "Button text",
        "What the sign-in button says, such as \"Sign in with Google\".",
        SettingKind::Text,
        LIVE,
    ),
    spec(
        "oidc.require_verified_email",
        "oidc",
        "Require a verified email",
        "Refuse sign-ins whose email the provider does not mark as verified. Turned off, anyone whose provider account can set its own email address could sign in as that mailbox.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "files.enabled",
        "files",
        "Enabled",
        "Give every user file storage, in webmail and over WebDAV.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "files.quota_mb",
        "files",
        "Storage per user (MB)",
        "Uploads that would go over it are refused.",
        int(1, 1_048_576),
        LIVE,
    ),
    spec(
        "files.max_file_mb",
        "files",
        "Largest file (MB)",
        "Bigger uploads are refused.",
        int(1, 102_400),
        LIVE,
    ),
    spec(
        "file_links.enabled",
        "file_links",
        "Enabled",
        "Let webmail users send files too large to attach as download links.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "file_links.max_file_mb",
        "file_links",
        "Largest file (MB)",
        "Bigger files are refused.",
        int(1, 10_240),
        LIVE,
    ),
    spec(
        "file_links.per_user_mb",
        "file_links",
        "Per user (MB)",
        "How much one user may have shared at a time.",
        int(1, 102_400),
        LIVE,
    ),
    spec(
        "file_links.days",
        "file_links",
        "Days a link works",
        "The file is deleted when its link expires.",
        int(1, 365),
        LIVE,
    ),
    spec(
        "alerts.enabled",
        "alerts",
        "Send alerts",
        "One message when something breaks, a reminder each day while it lasts, and one when it is over.",
        SettingKind::Bool,
        LIVE,
    ),
    spec(
        "alerts.email",
        "alerts",
        "Email to",
        "Name at least one address at another provider. One on this server gets its alerts even when sending is broken, but nobody can read them there while the server is down.",
        SettingKind::List,
        LIVE,
    ),
    spec(
        "alerts.webhook_url",
        "alerts",
        "Webhook",
        "An HTTPS address that takes a JSON message, for a chat or a service that calls you. It does not depend on mail. Addresses in your own network are allowed; the certificate has to be from a public authority, and a redirect is not followed.",
        SettingKind::Secret,
        LIVE,
    ),
    spec(
        "alerts.about",
        "alerts",
        "Tell me about",
        "important: stopped services, a full disk, the certificate, backups, mail that waits, and every problem the security check finds. all: its warnings as well.",
        SettingKind::Choice {
            options: &["important", "all"],
        },
        LIVE,
    ),
    spec(
        "global.expected_services",
        "monitoring",
        "Services that should be running",
        "When one of these stops, the Overview says so and /readyz fails. One that was never started on this server is left out. Remove a service you no longer use, such as webmail.",
        SettingKind::MultiChoice {
            options: EXPECTABLE_SERVICES,
            may_be_empty: true,
        },
        LIVE,
    ),
    spec(
        "global.log_level",
        "logging",
        "Log level",
        "debug adds per-transaction detail such as MAIL FROM and DATA start.",
        SettingKind::Choice {
            options: &["error", "warn", "info", "debug"],
        },
        ALL,
    ),
    spec(
        "global.tracking.retention_days",
        "tracking",
        "Retention (days)",
        "Older events are removed. Zero keeps them however old they are.",
        int(0, 36_500),
        TRACKING,
    ),
    spec(
        "global.tracking.max_events",
        "tracking",
        "Maximum events",
        "The oldest are removed when there are more. Mail that was refused or never finished is not counted here. Zero for no limit.",
        int(0, i64::MAX),
        TRACKING,
    ),
    spec(
        "global.tracking.max_refused_events",
        "tracking",
        "Maximum events of refused mail",
        "In addition to the others, so that a flood of refused mail does not shorten the history of the mail that arrived. Zero for no limit.",
        int(0, i64::MAX),
        TRACKING,
    ),
    spec(
        "global.tracking.prune_interval_seconds",
        "tracking",
        "Prune interval (s)",
        "How often to look for events to remove.",
        int(1, 86_400 * 7),
        TRACKING,
    ),
    spec(
        "global.tracking.prune_batch_size",
        "tracking",
        "Prune batch size",
        "The most that are removed in one step. Steps are also cut short after a fraction of a second, and new events are written in the pauses between them.",
        int(1, 10_000_000),
        TRACKING,
    ),
];

pub fn spec_for(key: &str) -> Option<&'static SettingSpec> {
    SETTINGS.iter().find(|spec| spec.key == key)
}

// ---------------------------------------------------------------------------
// Storage

pub fn open(db_path: impl AsRef<Path>) -> Result<Connection> {
    open_within(db_path.as_ref(), sqlite_pool::BUSY_TIMEOUT)
}

/// [`open`], waiting for other writers no longer than `wait`.
fn open_within(db_path: &Path, wait: Duration) -> Result<Connection> {
    let conn = Connection::open(db_path)
        .with_context(|| format!("opening settings database {}", db_path.display()))?;
    crate::db::restrict_permissions_or_warn(db_path);
    conn.busy_timeout(wait)?;
    ensure_schema(&conn)?;
    Ok(conn)
}

pub fn ensure_schema(conn: &Connection) -> Result<()> {
    sqlite_pool::complete_schema(conn, create_tables)
}

fn create_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS settings (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS settings_meta (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             revision INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS settings_changes (
             revision INTEGER NOT NULL,
             key TEXT NOT NULL,
             PRIMARY KEY (revision, key)
         );
         CREATE TABLE IF NOT EXISTS service_state (
             service TEXT PRIMARY KEY,
             pid INTEGER NOT NULL,
             host TEXT,
             started_at INTEGER NOT NULL,
             settings_revision INTEGER NOT NULL
         );",
    )?;
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

pub fn revision(conn: &Connection) -> Result<u64> {
    let revision: Option<i64> = conn
        .query_row(
            "SELECT revision FROM settings_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(revision.unwrap_or(0) as u64)
}

pub fn load_all(conn: &Connection) -> Result<BTreeMap<String, Value>> {
    let mut stmt = conn.prepare("SELECT key, value FROM settings ORDER BY key")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (key, raw) = row?;
        let value = serde_json::from_str(&raw)
            .with_context(|| format!("setting {key} holds invalid JSON"))?;
        out.insert(key, value);
    }
    Ok(out)
}

pub fn get(conn: &Connection, key: &str) -> Result<Option<Value>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| serde_json::from_str(&raw).map_err(Into::into))
        .transpose()
}

/// The admin password policy stored in the settings database.
/// Where the classifier's models run under the stored settings, for
/// webmail's consent prompt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClassifierModels {
    /// The cloud provider computing embeddings, if any.
    pub embed_cloud: Option<&'static str>,
    /// The cloud provider behind the fallback model (folders and labels).
    pub chat_cloud: Option<&'static str>,
    /// Whether a fallback model is configured at all; labels need one.
    pub chat_configured: bool,
    /// Whether that model writes text (local or OpenRouter chat), which
    /// summaries need; Jev only picks from options.
    pub chat_writes_text: bool,
    /// Whether an embedding model is configured (folder suggestions and
    /// search by meaning need one).
    pub embed_configured: bool,
}

impl ClassifierModels {
    /// Every provider that may receive message text, sorted.
    pub fn cloud_providers(&self) -> Vec<&'static str> {
        let mut providers: Vec<&'static str> = [self.embed_cloud, self.chat_cloud]
            .into_iter()
            .flatten()
            .collect();
        providers.sort_unstable();
        providers.dedup();
        providers
    }
}

pub fn classifier_models(conn: &Connection) -> Result<ClassifierModels> {
    use crate::config::ChatProvider;
    let value = |key: &str| get(conn, key).map(|value| value.unwrap_or(Value::Null));
    let text = |key: &str| -> Result<String> {
        Ok(value(key)?.as_str().unwrap_or_default().trim().to_string())
    };
    let embed: crate::config::EmbedProvider =
        serde_json::from_value(value("classifier.embed_provider")?).unwrap_or_default();
    let chat: ChatProvider =
        serde_json::from_value(value("classifier.chat_provider")?).unwrap_or_default();
    // Unset model settings take the defaults ClassifierConfig gives them.
    let defaults = crate::config::ClassifierConfig::default();
    let model = |key: &str, default: &str| -> Result<bool> {
        Ok(match value(key)? {
            Value::Null => !default.trim().is_empty(),
            set => !set.as_str().unwrap_or_default().trim().is_empty(),
        })
    };
    let chat_configured = match chat {
        ChatProvider::Local => !text("classifier.chat_model")?.is_empty(),
        ChatProvider::OpenRouter => !text("classifier.openrouter_chat_model")?.is_empty(),
        ChatProvider::OpenAi => model("classifier.openai_chat_model", &defaults.openai_chat_model)?,
        ChatProvider::Anthropic => model(
            "classifier.anthropic_chat_model",
            &defaults.anthropic_chat_model,
        )?,
        ChatProvider::Jev => true,
    };
    let embed_configured = match embed {
        crate::config::EmbedProvider::Local => !text("classifier.embed_model")?.is_empty(),
        crate::config::EmbedProvider::OpenRouter => model(
            "classifier.openrouter_embed_model",
            &defaults.openrouter_embed_model,
        )?,
        crate::config::EmbedProvider::OpenAi => model(
            "classifier.openai_embed_model",
            &defaults.openai_embed_model,
        )?,
    };
    Ok(ClassifierModels {
        embed_configured,
        embed_cloud: embed.cloud(),
        chat_cloud: chat.cloud().filter(|_| chat_configured),
        chat_configured,
        chat_writes_text: chat_configured && chat != ChatProvider::Jev,
    })
}

pub fn admin_password_policy(conn: &Connection) -> Result<crate::config::AdminPasswordPolicy> {
    let stored = load_all(conn)?;
    let prefix = "security.admin_password_policy.";
    let tree = unflatten(stored.iter().filter(|(key, _)| key.starts_with(prefix)));
    let policy = tree
        .pointer("/security/admin_password_policy")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(policy).context("invalid admin password policy")
}

/// The writing-suggestion settings, read per request by webmail.
pub fn compose_ai(conn: &Connection) -> Result<crate::config::ComposeAiConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(
        stored
            .iter()
            .filter(|(key, _)| key.starts_with("compose_ai.")),
    );
    let section = tree
        .pointer("/compose_ai")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid writing suggestion settings")
}

pub fn activesync(conn: &Connection) -> Result<crate::config::ActiveSyncConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(
        stored
            .iter()
            .filter(|(key, _)| key.starts_with("activesync.")),
    );
    let section = tree
        .pointer("/activesync")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid ActiveSync settings")
}

pub fn backup_upload(conn: &Connection) -> Result<crate::config::BackupUploadConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(
        stored
            .iter()
            .filter(|(key, _)| key.starts_with("backup_upload.")),
    );
    let section = tree
        .pointer("/backup_upload")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid backup upload settings")
}

pub fn alerts(conn: &Connection) -> Result<crate::config::AlertsConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(stored.iter().filter(|(key, _)| key.starts_with("alerts.")));
    let section = tree
        .pointer("/alerts")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid alert settings")
}

pub fn oidc(conn: &Connection) -> Result<crate::config::OidcConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(stored.iter().filter(|(key, _)| key.starts_with("oidc.")));
    let section = tree
        .pointer("/oidc")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid single sign-on settings")
}

pub fn files(conn: &Connection) -> Result<crate::config::FilesConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(stored.iter().filter(|(key, _)| key.starts_with("files.")));
    let section = tree
        .pointer("/files")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid file storage settings")
}

pub fn file_links(conn: &Connection) -> Result<crate::config::FileLinksConfig> {
    let stored = load_all(conn)?;
    let tree = unflatten(
        stored
            .iter()
            .filter(|(key, _)| key.starts_with("file_links.")),
    );
    let section = tree
        .pointer("/file_links")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(section).context("invalid large file settings")
}

pub fn get_string(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(get(conn, key)?.and_then(|value| value.as_str().map(str::to_string)))
}

/// Write values without registry validation and bump the revision.
/// `None` deletes a key. Used for reserved and internal keys.
pub fn write_raw(conn: &mut Connection, changes: &BTreeMap<String, Option<Value>>) -> Result<u64> {
    let tx = conn.transaction()?;
    let revision = write_in(&tx, changes)?;
    tx.commit()?;
    Ok(revision)
}

fn write_in(tx: &Transaction, changes: &BTreeMap<String, Option<Value>>) -> Result<u64> {
    let now = now();
    tx.execute(
        "INSERT INTO settings_meta(id, revision) VALUES (1, 1)
         ON CONFLICT(id) DO UPDATE SET revision = revision + 1",
        [],
    )?;
    let revision = tx.query_row(
        "SELECT revision FROM settings_meta WHERE id = 1",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    for (key, value) in changes {
        match value {
            Some(value) => {
                tx.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    params![key, value.to_string(), now],
                )?;
            }
            None => {
                tx.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
            }
        }
        tx.execute(
            "INSERT OR IGNORE INTO settings_changes(revision, key) VALUES (?1, ?2)",
            params![revision, key],
        )?;
    }
    Ok(revision as u64)
}

/// Return an internal value, generating and storing it on first use.
pub fn internal_secret(conn: &mut Connection, name: &str) -> Result<String> {
    let key = format!("{INTERNAL_PREFIX}{name}");
    if let Some(existing) = get_string(conn, &key)? {
        return Ok(existing);
    }
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    let secret = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // Another process may have raced us; the INSERT OR IGNORE keeps the first.
    conn.execute(
        "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?1, ?2, ?3)",
        params![key, Value::String(secret).to_string(), now()],
    )?;
    get_string(conn, &key)?.ok_or_else(|| anyhow!("internal secret {name} was not stored"))
}

// ---------------------------------------------------------------------------
// Resolution

fn flatten_into(prefix: &str, value: &Value, out: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten_into(&path, child, out);
            }
        }
        Value::Null => {}
        leaf => {
            out.insert(prefix.to_string(), leaf.clone());
        }
    }
}

pub fn flatten(value: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    flatten_into("", value, &mut out);
    out
}

pub fn unflatten<'a>(entries: impl IntoIterator<Item = (&'a String, &'a Value)>) -> Value {
    let mut root = Map::new();
    for (key, value) in entries {
        let mut parts = key.split('.').peekable();
        let mut cursor = &mut root;
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                cursor.insert(part.to_string(), value.clone());
            } else {
                let child = cursor
                    .entry(part.to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if !child.is_object() {
                    *child = Value::Object(Map::new());
                }
                cursor = child.as_object_mut().expect("object inserted above");
            }
        }
    }
    Value::Object(root)
}

/// Stand-in bootstrap values for building a config that only checks or
/// describes the stored settings.
fn placeholder_bootstrap() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("global.mail_root".to_string(), Value::from("mail")),
        ("global.db_path".to_string(), Value::from("rmail.db")),
    ])
}

fn is_bootstrap(key: &str) -> bool {
    BOOTSTRAP_KEYS.contains(&key)
}

fn is_internal(key: &str) -> bool {
    key.starts_with(INTERNAL_PREFIX)
}

/// Build a [`Config`] from bootstrap values plus stored settings.
pub fn build_config(
    bootstrap: &BTreeMap<String, Value>,
    stored: &BTreeMap<String, Value>,
) -> Result<Config> {
    let tree = unflatten(
        stored
            .iter()
            .filter(|(key, _)| !is_internal(key) && !is_bootstrap(key))
            .chain(bootstrap.iter().filter(|(key, _)| is_bootstrap(key))),
    );
    let config: Config = serde_json::from_value(tree).context("invalid settings")?;
    validate_semantics(&config)?;
    Ok(config)
}

/// Checks that span several keys and would otherwise only fail at daemon
/// startup.
pub fn validate_semantics(config: &Config) -> Result<()> {
    if let Some(hostname) = config.global.hostname.as_deref() {
        crate::domain::canonicalize_domain(hostname.trim()).map_err(|error| {
            anyhow!("global.hostname: {hostname:?} is not a valid domain name ({error})")
        })?;
    }
    if !config.security.srs_domain.is_empty() {
        crate::domain::canonicalize_domain(config.security.srs_domain.trim())
            .map_err(|error| anyhow!("security.srs_domain: {error:#}"))?;
    }
    for entry in &config.security.feedback_addresses {
        let entry = entry.trim();
        let valid = if entry.contains('@') {
            crate::domain::canonicalize_mailbox_address(entry).is_ok()
        } else {
            !entry.is_empty() && !entry.contains(char::is_whitespace)
        };
        if !valid {
            bail!("security.feedback_addresses: {entry:?} is not an address or local part");
        }
    }
    let limit = config.security.imap_message_limit;
    if limit > 0 && limit < 1000 {
        bail!("security.imap_message_limit: use 0 (no limit) or at least 1000 (RFC 9738)");
    }
    for network in &config.security.proxy_protocol_trusted_networks {
        crate::proxy::Network::parse(network)
            .map_err(|error| anyhow!("security.proxy_protocol_trusted_networks: {error:#}"))?;
    }
    crate::http::TrustedProxies::parse(&config.security.http_trusted_proxies)
        .map_err(|error| anyhow!("security.http_trusted_proxies: {error:#}"))?;
    let policy = &config.security.admin_password_policy;
    if policy.min_length > policy.max_length {
        bail!(
            "security.admin_password_policy: min_length ({}) exceeds max_length ({})",
            policy.min_length,
            policy.max_length
        );
    }
    let outbound = &config.outbound;
    if outbound.max_retry_interval_seconds() >= outbound.lifetime_seconds(false) {
        bail!(
            "outbound.max_retry_interval_minutes ({}) must be shorter than outbound.message_lifetime_hours ({} hours)",
            outbound.max_retry_interval_minutes,
            outbound.message_lifetime_hours
        );
    }
    let oauth = config.security.oauth.is_some();
    for (key, mechanisms) in [
        (
            "security.imap_sasl_mechanisms",
            &config.security.imap_sasl_mechanisms,
        ),
        (
            "security.smtp_sasl_mechanisms",
            &config.security.smtp_sasl_mechanisms,
        ),
    ] {
        if mechanisms.is_empty() {
            bail!("{key} must not be empty");
        }
        if !oauth
            && mechanisms.iter().any(|name| {
                OAUTH_MECHANISMS
                    .iter()
                    .any(|oauth| oauth.eq_ignore_ascii_case(name))
            })
        {
            bail!("{key}: OAuth mechanisms require an OAuth introspection URL");
        }
    }
    if let Some(oauth) = &config.security.oauth {
        crate::oauth::validate_config(oauth).context("OAuth settings")?;
    }
    if let Some(url) = config.global.http_redirect_url.as_deref()
        && !(url.starts_with("https://") || url.starts_with("http://"))
    {
        bail!("global.http_redirect_url must start with https://");
    }
    crate::acme::validate_config(config)?;
    crate::compose_ai::validate_config(&config.compose_ai)?;
    crate::oidc::validate_config(&config.oidc)?;
    crate::offsite::validate_config(&config.backup_upload)?;
    crate::alerts::validate_config(&config.alerts)?;
    Ok(())
}

/// Resolve the effective configuration: `mail_root` and `db_path` from the
/// file, everything else from the settings database.
pub fn resolve_config(file: Value, source: &str) -> Result<Config> {
    let db_path = file
        .pointer("/global/db_path")
        .and_then(Value::as_str)
        .map(str::to_string)
        .with_context(|| format!("{source} must set global.db_path"))?;
    let file_flat = flatten(&file);
    let conn = open(&db_path)?;
    let ignored = file_flat
        .keys()
        .filter(|key| !is_bootstrap(key))
        .map(String::as_str)
        .collect::<Vec<_>>();
    if !ignored.is_empty() {
        crate::structured_log!("warn", "settings", "file_settings_ignored", {
            "config_file": source,
            "keys": ignored,
            "hint": "only mail_root and db_path are read from the file; manage settings in the admin console or with `rmail_ctl settings`",
        });
    }
    let stored = load_all(&conn)?;
    let mut config = build_config(&file_flat, &stored)
        .with_context(|| format!("settings stored in {db_path}"))?;
    config.settings_revision = revision(&conn)?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// Editing

/// Validate and normalize a value for a registry setting. `Ok(None)` means
/// the value clears the setting (falls back to the built-in default).
pub fn normalize(spec: &SettingSpec, value: &Value) -> Result<Option<Value>> {
    if value.is_null() {
        return Ok(None);
    }
    let key = spec.key;
    let string_list = |value: &Value| -> Result<Vec<String>> {
        let items = match value {
            Value::Array(items) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(|text| text.trim().to_string())
                        .ok_or_else(|| anyhow!("{key}: list items must be strings"))
                })
                .collect::<Result<Vec<_>>>()?,
            Value::String(text) => text
                .split([',', '\n'])
                .map(|item| item.trim().to_string())
                .collect(),
            _ => bail!("{key}: expected a list"),
        };
        Ok(items.into_iter().filter(|item| !item.is_empty()).collect())
    };
    let normalized = match spec.kind {
        SettingKind::Bool => Value::Bool(
            value
                .as_bool()
                .ok_or_else(|| anyhow!("{key}: expected true or false"))?,
        ),
        SettingKind::Integer { min, max } => {
            let number = match value {
                Value::Number(number) => number.as_i64(),
                Value::String(text) => text.trim().parse::<i64>().ok(),
                _ => None,
            }
            .ok_or_else(|| anyhow!("{key}: expected a whole number"))?;
            if number < min || number > max {
                bail!("{key}: must be between {min} and {max}");
            }
            Value::from(number)
        }
        SettingKind::Text | SettingKind::Secret => {
            let text = value
                .as_str()
                .ok_or_else(|| anyhow!("{key}: expected text"))?
                .trim();
            if text.is_empty() {
                return Ok(None);
            }
            Value::String(text.to_string())
        }
        SettingKind::List => Value::from(string_list(value)?),
        SettingKind::AddressList => {
            let items = string_list(value)?;
            for item in &items {
                item.parse::<std::net::SocketAddr>().map_err(|_| {
                    anyhow!("{key}: {item:?} is not an ip:port socket address (IPv6 as [::1]:port)")
                })?;
            }
            Value::from(items)
        }
        SettingKind::Choice { options } => {
            let text = value
                .as_str()
                .ok_or_else(|| anyhow!("{key}: expected text"))?;
            let option = options
                .iter()
                .find(|option| option.eq_ignore_ascii_case(text.trim()))
                .ok_or_else(|| anyhow!("{key}: must be one of {}", options.join(", ")))?;
            Value::from(*option)
        }
        SettingKind::MultiChoice {
            options,
            may_be_empty,
        } => {
            let mut selected = Vec::new();
            for item in string_list(value)? {
                let option = options
                    .iter()
                    .find(|option| option.eq_ignore_ascii_case(&item))
                    .ok_or_else(|| anyhow!("{key}: unsupported value {item:?}"))?;
                if !selected.contains(option) {
                    selected.push(*option);
                }
            }
            if selected.is_empty() && !may_be_empty {
                bail!("{key}: select at least one value");
            }
            Value::from(selected)
        }
    };
    Ok(Some(normalized))
}

/// Apply user edits: validate every value, check the resulting configuration
/// as a whole, then store it atomically. Returns the new revision.
pub fn update(conn: &mut Connection, changes: &BTreeMap<String, Value>) -> Result<u64> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let revision = update_in(&tx, changes)?;
    tx.commit()?;
    Ok(revision)
}

/// [`update`] as part of a transaction, for a change that was worked out from
/// what the settings are and must not be made to others. The transaction has
/// to be an immediate one.
pub fn update_in(tx: &Transaction, changes: &BTreeMap<String, Value>) -> Result<u64> {
    if changes.is_empty() {
        return revision(tx);
    }
    let mut stored = load_all(tx)?;
    let writes = apply(&mut stored, changes)?;
    build_config(&placeholder_bootstrap(), &stored)?;
    write_in(tx, &writes)
}

/// The configuration as it would be with `changes`, which are not stored.
pub fn config_with(conn: &Connection, changes: &BTreeMap<String, Value>) -> Result<Config> {
    let mut stored = load_all(conn)?;
    apply(&mut stored, changes)?;
    build_config(&placeholder_bootstrap(), &stored)
}

/// Make `changes` to the settings in `stored`, each after a look at whether it
/// may be. Returns what there is to write, `None` for what goes away.
fn apply(
    stored: &mut BTreeMap<String, Value>,
    changes: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Option<Value>>> {
    let mut writes = BTreeMap::new();
    for (key, value) in changes {
        if is_bootstrap(key) {
            bail!("{key} can only be changed in the configuration file");
        }
        if is_internal(key) || RESERVED_KEYS.contains(&key.as_str()) {
            bail!("{key} cannot be changed here");
        }
        let normalized = match spec_for(key) {
            Some(spec) => normalize(spec, value)?,
            None => bail!("unknown setting {key}"),
        };
        match &normalized {
            Some(value) => {
                stored.insert(key.clone(), value.clone());
            }
            None => {
                stored.remove(key);
            }
        }
        writes.insert(key.clone(), normalized);
    }
    // Clearing the introspection URL disables OAuth entirely.
    if !stored.contains_key("security.oauth.introspection_url") {
        let oauth_keys = stored
            .keys()
            .filter(|key| key.starts_with("security.oauth."))
            .cloned()
            .collect::<Vec<_>>();
        for key in oauth_keys {
            stored.remove(&key);
            writes.insert(key, None);
        }
    }
    Ok(writes)
}

/// How much a setting matters to an ordinary installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AdviceLevel {
    /// Worth turning on for nearly every server.
    Recommended,
    /// A feature some servers want; nothing is wrong without it.
    Optional,
}

/// A plain-language note on whether a setting is worth changing, so that
/// optional features do not look like unfinished setup.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Advice {
    pub level: AdviceLevel,
    pub why: &'static str,
}

/// The advice for a setting, for the features an admin is most likely to
/// wonder about. Most settings have none: their defaults are simply fine.
pub fn advice(key: &str) -> Option<Advice> {
    use AdviceLevel::{Optional, Recommended};
    let (level, why) = match key {
        "acme.enabled" => (
            Recommended,
            "Gets a free certificate from Let's Encrypt and renews it by itself. Without a trusted certificate mail apps show warnings.",
        ),
        "security.mta_sts_mode" => (
            Recommended,
            "Tells other servers to insist on encryption when delivering to you. Start with testing, which only reports problems, then move to enforce.",
        ),
        "security.tls_rpt_enabled" => (
            Recommended,
            "A courtesy to other domains that costs nothing: it tells them when delivery to them could not be encrypted.",
        ),
        "security.feedback_addresses" => (
            Recommended,
            "Lets you see which account a spam complaint is about. Worth setting as soon as you register with a mailbox provider's feedback loop.",
        ),
        "security.submission_require_from_alignment" => (
            Recommended,
            "Stops one user sending mail under another user's address. Leave it off only if people legitimately send as shared addresses.",
        ),
        "global.enforce_dmarc" => (
            Recommended,
            "Rejects or junks forged mail when the real sender's domain asks for that, which is how most phishing is stopped.",
        ),
        "security.dane_enabled" => (
            Optional,
            "Extra verification for the few recipient domains that publish DANE records. It needs a resolver that validates DNSSEC; mail is encrypted without it too.",
        ),
        "security.greylist_enabled" => (
            Optional,
            "Cuts some spam by making unknown senders try twice, at the price of delaying first-time legitimate mail by a few minutes.",
        ),
        "security.clamav_enabled" => (
            Optional,
            "Virus scanning. Needs ClamAV installed and running separately.",
        ),
        "security.rspamd_enabled" => (
            Optional,
            "Spam scoring. Needs rspamd installed and running separately.",
        ),
        "security.dnsbl_zones" => (
            Optional,
            "Refuses mail from addresses on a blocklist. Effective against spam, but a list's mistakes become your rejected mail.",
        ),
        "security.dmarc_failure_reports" => (
            Optional,
            "Helps other domains debug their mail. Few domains ask for these reports, and nothing of yours depends on sending them.",
        ),
        "security.oauth.introspection_url" => (
            Optional,
            "Only for sign-in through an identity provider. Passwords work without it.",
        ),
        "classifier.enabled" => (
            Optional,
            "Automatic sorting of mail into folders for users who opt in. Uses noticeable memory and CPU.",
        ),
        "compose_ai.enabled" => (
            Optional,
            "Writing help in webmail, using a language model you choose. Drafts are sent to that model's provider.",
        ),
        _ => return None,
    };
    Some(Advice { level, why })
}

#[derive(Debug, Serialize)]
pub struct SettingView {
    #[serde(flatten)]
    pub spec: SettingSpec,
    pub advice: Option<Advice>,
    /// Stored value, or `null` when the built-in default applies. Secrets are
    /// never returned.
    pub value: Option<Value>,
    pub default: Option<Value>,
    pub is_set: bool,
}

#[derive(Debug, Serialize)]
pub struct ServiceState {
    pub service: String,
    pub pid: i64,
    pub host: Option<String>,
    pub started_at: i64,
    pub settings_revision: u64,
    pub restart_required: bool,
    /// Settings this service reads that changed after it started.
    pub pending_changes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SettingsView {
    pub revision: u64,
    pub groups: &'static [SettingGroup],
    pub settings: Vec<SettingView>,
    pub services: Vec<ServiceState>,
}

fn default_values() -> BTreeMap<String, Value> {
    let bootstrap = placeholder_bootstrap();
    build_config(&bootstrap, &BTreeMap::new())
        .ok()
        .and_then(|config| serde_json::to_value(config).ok())
        .map(|tree| flatten(&tree))
        .unwrap_or_default()
}

pub fn describe(conn: &Connection) -> Result<SettingsView> {
    let stored = load_all(conn)?;
    let defaults = default_values();
    let settings = SETTINGS
        .iter()
        .map(|spec| {
            let stored_value = stored.get(spec.key).cloned();
            let secret = matches!(spec.kind, SettingKind::Secret);
            SettingView {
                spec: *spec,
                advice: advice(spec.key),
                is_set: stored_value.is_some(),
                value: if secret { None } else { stored_value },
                default: if secret {
                    None
                } else {
                    defaults.get(spec.key).cloned()
                },
            }
        })
        .collect();
    Ok(SettingsView {
        revision: revision(conn)?,
        groups: GROUPS,
        settings,
        services: service_states(conn)?,
    })
}

// ---------------------------------------------------------------------------
// Service state

/// [`record_service_start`] for a service, which does not wait for it: while
/// the database is busy that goes on in the background. Called again when the
/// service reads its settings again.
pub fn note_service_start(config: &Config, service: &'static str) {
    /// Counts the calls for each database. Held while one writes, so that an
    /// earlier one that had to wait does not replace what a later one wrote.
    static NEWEST: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
    const BRIEFLY: Duration = Duration::from_millis(500);
    let newest = || NEWEST.lock().unwrap_or_else(PoisonError::into_inner);
    let done = move |config: &Config, wait| match record_start_within(config, service, wait) {
        Err(error) if sqlite_pool::is_busy(&error) => false,
        Err(error) => {
            crate::structured_log!("warn", service, "service_state_failed", { "error": format!("{error:#}") });
            true
        }
        Ok(()) => true,
    };
    let this = {
        let mut newest = newest();
        let count = newest.entry(config.global.db_path.clone()).or_default();
        *count += 1;
        if done(config, BRIEFLY) {
            return;
        }
        *count
    };
    let config = config.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let newest = newest();
            if newest.get(&config.global.db_path) != Some(&this)
                || done(&config, sqlite_pool::BUSY_TIMEOUT)
            {
                return;
            }
        }
    });
}

/// Record that `service` started with the settings revision in `config`.
pub fn record_service_start(config: &Config, service: &str) -> Result<()> {
    record_start_within(config, service, sqlite_pool::BUSY_TIMEOUT)
}

fn record_start_within(config: &Config, service: &str, wait: Duration) -> Result<()> {
    let conn = open_within(config.global.db_path.as_ref(), wait)?;
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|host| host.trim().to_string());
    conn.execute(
        "INSERT INTO service_state(service, pid, host, started_at, settings_revision)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(service) DO UPDATE SET pid = excluded.pid, host = excluded.host,
             started_at = excluded.started_at, settings_revision = excluded.settings_revision",
        params![
            service,
            std::process::id() as i64,
            host,
            now(),
            config.settings_revision as i64
        ],
    )?;
    Ok(())
}

pub fn service_states(conn: &Connection) -> Result<Vec<ServiceState>> {
    let mut stmt = conn.prepare(
        "SELECT service, pid, host, started_at, settings_revision FROM service_state ORDER BY service",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)? as u64,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut changes =
        conn.prepare("SELECT DISTINCT key FROM settings_changes WHERE revision > ?1 ORDER BY key")?;
    let mut out = Vec::with_capacity(rows.len());
    for (service, pid, host, started_at, settings_revision) in rows {
        let changed = changes
            .query_map(params![settings_revision as i64], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let pending_changes = changed
            .into_iter()
            .filter(|key| affects_service(key, &service))
            .collect::<Vec<_>>();
        out.push(ServiceState {
            restart_required: !pending_changes.is_empty(),
            pending_changes,
            service,
            pid,
            host,
            started_at,
            settings_revision,
        });
    }
    Ok(out)
}

fn affects_service(key: &str, service: &str) -> bool {
    match spec_for(key) {
        Some(spec) => spec.services.contains(&service),
        // Admin credentials are read per request; the webmail secret at start.
        None if key == "global.webmail_session_secret" => service == "webmail",
        None if RESERVED_KEYS.contains(&key) || is_internal(key) => false,
        // Unknown legacy keys: assume every daemon may read them.
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file(db: &Path, extra: &str) -> Value {
        let text = format!(
            "[global]\nmail_root = \"mail\"\ndb_path = \"{}\"\n{extra}",
            db.display()
        );
        serde_json::to_value(toml::from_str::<toml::Value>(&text).unwrap()).unwrap()
    }

    #[test]
    fn update_validates_values_and_whole_config() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        resolve_config(file(&db, ""), "test").unwrap();
        let mut conn = open(&db).unwrap();
        let change = |key: &str, value: Value| BTreeMap::from([(key.to_string(), value)]);

        assert!(update(&mut conn, &change("security.smtp_max_recipients", json!(0))).is_err());
        assert!(update(&mut conn, &change("global.listeners.smtp", json!(["nope"]))).is_err());
        assert!(update(&mut conn, &change("global.mail_root", json!("x"))).is_err());
        assert!(
            update(
                &mut conn,
                &change("global.web_admin_password_hash", json!("x"))
            )
            .is_err()
        );
        assert!(update(&mut conn, &change("made.up", json!(1))).is_err());
        let error = update(
            &mut conn,
            &change("security.smtp_sasl_mechanisms", json!(["PLAIN", "XOAUTH2"])),
        )
        .unwrap_err();
        assert!(error.to_string().contains("OAuth"), "{error:#}");

        update(
            &mut conn,
            &change(
                "security.smtp_sasl_mechanisms",
                json!("plain, scram-sha-256"),
            ),
        )
        .unwrap();
        let stored = get(&conn, "security.smtp_sasl_mechanisms")
            .unwrap()
            .unwrap();
        assert_eq!(stored, json!(["PLAIN", "SCRAM-SHA-256"]));

        // null resets to the default.
        update(
            &mut conn,
            &change("security.smtp_sasl_mechanisms", Value::Null),
        )
        .unwrap();
        assert!(
            get(&conn, "security.smtp_sasl_mechanisms")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn outbound_retry_settings_are_validated_and_reach_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let mut conn = open(&db).unwrap();
        let defaults = resolve_config(file(&db, ""), "test").unwrap().outbound;
        assert_eq!(defaults.lifetime_seconds(false), 5 * 86_400);
        assert_eq!(defaults.lifetime_seconds(true), 2 * 86_400);
        assert_eq!(defaults.delay_notice_seconds(), Some(4 * 3600));

        for (key, value) in [
            ("outbound.message_lifetime_hours", 0),
            ("outbound.message_lifetime_hours", 721),
            ("outbound.max_retry_interval_minutes", 1),
            ("outbound.sent_retention_days", -1),
            // Shorter than the default retry interval of two hours.
            ("outbound.message_lifetime_hours", 2),
        ] {
            assert!(
                update(
                    &mut conn,
                    &BTreeMap::from([(key.to_string(), json!(value))])
                )
                .is_err(),
                "{key}={value}"
            );
        }
        update(
            &mut conn,
            &BTreeMap::from([
                ("outbound.message_lifetime_hours".to_string(), json!(24)),
                ("outbound.delay_notice_hours".to_string(), json!(0)),
            ]),
        )
        .unwrap();
        let config = resolve_config(file(&db, ""), "test").unwrap().outbound;
        assert_eq!(config.lifetime_seconds(false), 86_400);
        // Bounces are never kept longer than ordinary mail.
        assert_eq!(config.lifetime_seconds(true), 86_400);
        assert_eq!(config.delay_notice_seconds(), None);
    }

    #[test]
    fn expected_services_can_be_none_but_sign_in_methods_cannot() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let config = resolve_config(file(&db, ""), "test").unwrap();
        assert!(!config.global.expected_services.is_empty());
        let mut conn = open(&db).unwrap();
        let none = |key: &str| BTreeMap::from([(key.to_string(), json!([]))]);
        let error = update(&mut conn, &none("security.imap_sasl_mechanisms")).unwrap_err();
        assert!(error.to_string().contains("at least one"), "{error:#}");
        update(&mut conn, &none("global.expected_services")).unwrap();
        assert_eq!(
            get(&conn, "global.expected_services").unwrap(),
            Some(json!([]))
        );
        // The services read it as none, not as the default.
        let config = resolve_config(file(&db, ""), "test").unwrap();
        assert!(config.global.expected_services.is_empty());
    }

    #[test]
    fn clearing_oauth_url_removes_the_whole_section() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        resolve_config(file(&db, ""), "test").unwrap();
        let mut conn = open(&db).unwrap();
        update(
            &mut conn,
            &BTreeMap::from([
                (
                    "security.oauth.introspection_url".to_string(),
                    json!("https://idp.example/introspect"),
                ),
                ("security.oauth.identity_claim".to_string(), json!("email")),
            ]),
        )
        .unwrap();
        update(
            &mut conn,
            &BTreeMap::from([("security.oauth.introspection_url".to_string(), json!(""))]),
        )
        .unwrap();
        assert!(
            get(&conn, "security.oauth.identity_claim")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn advice_marks_real_settings_as_recommended_or_optional() {
        // Every key with advice must be a setting, or the advice is never shown.
        let advised = SETTINGS
            .iter()
            .filter(|spec| advice(spec.key).is_some())
            .count();
        assert_eq!(advised, 15);
        assert_eq!(
            advice("acme.enabled").unwrap().level,
            AdviceLevel::Recommended
        );
        assert_eq!(
            advice("compose_ai.enabled").unwrap().level,
            AdviceLevel::Optional
        );
        assert!(advice("global.hostname").is_none());

        let dir = tempfile::tempdir().unwrap();
        let conn = open(dir.path().join("rmail.db")).unwrap();
        let view = serde_json::to_value(describe(&conn).unwrap()).unwrap();
        let setting = |key: &str| {
            view["settings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|setting| setting["key"] == key)
                .unwrap()
                .clone()
        };
        assert_eq!(
            setting("security.dane_enabled")["advice"]["level"],
            "optional"
        );
        assert!(setting("global.hostname")["advice"].is_null());
    }

    #[test]
    fn describe_hides_secrets_and_reports_restart_needs() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let mut conn = open(&db).unwrap();
        update(
            &mut conn,
            &BTreeMap::from([
                (
                    "security.oauth.introspection_url".to_string(),
                    json!("https://idp.example/i"),
                ),
                ("security.oauth.client_id".to_string(), json!("c")),
                ("security.oauth.client_secret".to_string(), json!("s3cret")),
            ]),
        )
        .unwrap();
        let config = resolve_config(file(&db, ""), "test").unwrap();
        record_service_start(&config, "smtpd").unwrap();
        update(
            &mut conn,
            &BTreeMap::from([("security.smtp_max_recipients".to_string(), json!(5))]),
        )
        .unwrap();
        let view = describe(&conn).unwrap();
        let rendered = serde_json::to_string(&view).unwrap();
        assert!(!rendered.contains("s3cret"));
        let secret = view
            .settings
            .iter()
            .find(|setting| setting.spec.key == "security.oauth.client_secret")
            .unwrap();
        assert!(secret.is_set && secret.value.is_none());
        let recipients = view
            .settings
            .iter()
            .find(|setting| setting.spec.key == "security.smtp_max_recipients")
            .unwrap();
        assert_eq!(recipients.default, Some(json!(100)));
        assert!(view.services[0].restart_required);
        assert_eq!(
            view.services[0].pending_changes,
            ["security.smtp_max_recipients"]
        );

        // A change that smtpd does not read does not require restarting it.
        let config = resolve_config(file(&db, ""), "test").unwrap();
        record_service_start(&config, "smtpd").unwrap();
        update(
            &mut conn,
            &BTreeMap::from([(
                "security.imap_max_commands_per_minute".to_string(),
                json!(50),
            )]),
        )
        .unwrap();
        assert!(!describe(&conn).unwrap().services[0].restart_required);
    }

    #[test]
    fn hostname_setting_is_validated_and_defaults_to_the_system_name() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let config = resolve_config(file(&db, ""), "test").unwrap();
        assert_eq!(config.global.hostname, None);
        assert_eq!(
            config.global.server_hostname(),
            crate::config::system_hostname()
        );
        let mut conn = open(&db).unwrap();
        let change = |value: Value| BTreeMap::from([("global.hostname".to_string(), value)]);
        assert!(update(&mut conn, &change(json!("not a host"))).is_err());
        assert!(update(&mut conn, &change(json!("-bad.example"))).is_err());
        update(&mut conn, &change(json!("MX1.Example.TEST"))).unwrap();
        let config = resolve_config(file(&db, ""), "test").unwrap();
        assert_eq!(config.global.server_hostname(), "mx1.example.test");
        assert!(
            describe(&conn)
                .unwrap()
                .settings
                .iter()
                .any(|setting| setting.spec.key == "global.hostname" && setting.is_set)
        );
    }

    #[test]
    fn a_start_is_noted_once_the_database_is_free_and_the_newest_wins() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let conn = open(&db).unwrap();
        let mut config = resolve_config(file(&db, ""), "test").unwrap();
        let other = Connection::open(&db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = std::time::Instant::now();
        for revision in [1, 2] {
            config.settings_revision = revision;
            note_service_start(&config, "smtpd");
        }
        assert!(started.elapsed() < sqlite_pool::BUSY_TIMEOUT);
        assert!(service_states(&conn).unwrap().is_empty());
        other.execute_batch("COMMIT").unwrap();
        let mut noted = service_states(&conn).unwrap();
        for _ in 0..600 {
            if !noted.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            noted = service_states(&conn).unwrap();
        }
        assert_eq!(noted[0].settings_revision, 2);
        // Long enough for the first call to try again: it has given up.
        std::thread::sleep(Duration::from_millis(1500));
        let noted = service_states(&conn).unwrap();
        assert_eq!(noted[0].settings_revision, 2);
    }

    #[test]
    fn internal_secrets_are_generated_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open(dir.path().join("rmail.db")).unwrap();
        let first = internal_secret(&mut conn, "session").unwrap();
        let second = internal_secret(&mut conn, "session").unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn writing_suggestions_are_off_until_configured_and_hide_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        resolve_config(file(&db, ""), "test").unwrap();
        let mut conn = open(&db).unwrap();
        assert!(!compose_ai(&conn).unwrap().available());
        assert!(
            update(
                &mut conn,
                &BTreeMap::from([("compose_ai.base_url".to_string(), json!("ftp://x"))]),
            )
            .is_err()
        );
        update(
            &mut conn,
            &BTreeMap::from([
                ("compose_ai.enabled".to_string(), json!(true)),
                ("compose_ai.model".to_string(), json!("small")),
                ("compose_ai.api_key".to_string(), json!("sk-hidden")),
                (
                    "compose_ai.base_url".to_string(),
                    json!("http://127.0.0.1:11434/v1"),
                ),
            ]),
        )
        .unwrap();
        let config = compose_ai(&conn).unwrap();
        assert!(config.available());
        assert_eq!(config.api_key.as_ref().unwrap().expose(), "sk-hidden");
        assert_eq!(config.timeout_ms, 8_000);
        assert!(!format!("{config:?}").contains("sk-hidden"));
        let view = serde_json::to_string(&describe(&conn).unwrap()).unwrap();
        assert!(!view.contains("sk-hidden"));
    }

    #[test]
    fn every_registry_key_round_trips_through_config() {
        let defaults = default_values();
        for spec in SETTINGS {
            if spec.key.starts_with("security.oauth.")
                || matches!(
                    spec.key,
                    "global.tls_cert"
                        | "global.hostname"
                        | "global.tls_key"
                        | "global.tls.ocsp_response"
                        | "global.http_redirect_url"
                        | "global.enforce_dmarc"
                        | "acme.email"
                        | "acme.directory_url"
                        | "acme.eab_kid"
                        | "acme.eab_hmac_key"
                        | "acme.dns.provider"
                        | "acme.dns.api_token"
                        | "acme.dns.zone"
                        | "acme.dns.aws_access_key_id"
                        | "acme.dns.aws_secret_access_key"
                        | "acme.dns.rfc2136_server"
                        | "acme.dns.tsig_key_name"
                        | "acme.dns.tsig_secret"
                        | "classifier.openrouter_api_key"
                        | "classifier.typesafe_api_key"
                        | "classifier.openai_api_key"
                        | "classifier.anthropic_api_key"
                        | "compose_ai.api_key"
                        | "oidc.client_secret"
                        | "backup_upload.s3_secret_access_key"
                        | "backup_upload.azure_key"
                        | "backup_upload.azure_sas"
                        | "alerts.webhook_url"
                )
                || spec.key.starts_with("global.listeners.")
            {
                continue;
            }
            assert!(
                defaults.contains_key(spec.key),
                "{} has no default",
                spec.key
            );
        }
    }
}
