//! Automatic TLS certificates from an ACME CA (RFC 8555) such as Let's
//! Encrypt, without an external client.
//!
//! * Account keys, pending http-01 responses and run status live in the
//!   settings database, so the admin daemon's HTTP listeners can answer
//!   challenges for runs started by any process (`rmail_ctl acme issue`).
//! * dns-01 records are published through a provider API or RFC 2136 and
//!   checked on every authoritative name server before validation.
//! * Certificates are written atomically to `global.tls_cert` /
//!   `global.tls_key` (or `<mail_root>/tls/` when unset); every TLS service
//!   notices the changed files and reloads them (see [`crate::tls`]).
//! * Renewal follows the CA's ACME Renewal Information (RFC 9773) when
//!   offered, otherwise it starts after two thirds of the lifetime.

pub mod cert;
mod dns;
mod rfc2136;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, CertificateIdentifier,
    ChallengeType, ExternalAccountKey, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus,
    RetryPolicy, ZeroSsl,
};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub use cert::CertificateInfo;

use crate::config::{AcmeCa, AcmeChallenge, AcmeConfig, Config};

macro_rules! acme_log {
    ($level:expr, $event:expr, $fields:tt) => {
        $crate::structured_log!($level, "acme", $event, $fields)
    };
}

const MAX_LOG_LINES: usize = 200;
const CHALLENGE_TTL_SECS: i64 = 3600;
/// Retry a failed run after this long, doubling per consecutive failure.
const FAILURE_BACKOFF_SECS: i64 = 3600;
const MAX_FAILURE_BACKOFF_SECS: i64 = 24 * 3600;
/// Ask the CA for renewal information at most this often.
const ARI_REFRESH_SECS: i64 = 6 * 3600;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Configuration

/// Names to put on the certificate: `acme.domains`, or the server hostname.
pub fn certificate_names(config: &Config) -> Result<Vec<String>> {
    let wanted = if config.acme.domains.is_empty() {
        vec![config.global.server_hostname()]
    } else {
        config.acme.domains.clone()
    };
    let mut names = Vec::new();
    for name in wanted {
        let name = name.trim();
        let (wildcard, base) = match name.strip_prefix("*.") {
            Some(base) => (true, base),
            None => (false, name),
        };
        let base = crate::domain::canonicalize_domain(base)
            .map_err(|error| anyhow!("acme.domains: {name:?} is not a valid domain ({error})"))?;
        if !base.contains('.') {
            bail!(
                "acme.domains: {name:?} is not a public domain name; set acme.domains or global.hostname"
            );
        }
        let name = if wildcard { format!("*.{base}") } else { base };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

pub fn directory_url(acme: &AcmeConfig) -> Result<String> {
    Ok(match acme.ca {
        AcmeCa::LetsEncrypt => LetsEncrypt::Production.url().to_string(),
        AcmeCa::LetsEncryptStaging => LetsEncrypt::Staging.url().to_string(),
        AcmeCa::ZeroSsl => ZeroSsl::Production.url().to_string(),
        AcmeCa::Custom => acme
            .directory_url
            .clone()
            .filter(|url| !url.trim().is_empty())
            .ok_or_else(|| anyhow!("acme.directory_url is required for a custom CA"))?,
    })
}

/// Directory used for a test run: Let's Encrypt staging when the configured
/// CA is Let's Encrypt, otherwise the configured CA itself.
fn test_directory_url(acme: &AcmeConfig) -> Result<String> {
    match acme.ca {
        AcmeCa::LetsEncrypt => Ok(LetsEncrypt::Staging.url().to_string()),
        _ => directory_url(acme),
    }
}

/// Checks run whenever settings are saved. Incomplete settings are allowed
/// while ACME is disabled.
pub fn validate_config(config: &Config) -> Result<()> {
    let acme = &config.acme;
    if !acme.enabled {
        return Ok(());
    }
    let names = certificate_names(config)?;
    if acme.challenge != AcmeChallenge::Dns01 && names.iter().any(|name| name.starts_with("*.")) {
        bail!("acme.domains: wildcard names need the dns-01 challenge");
    }
    if let Some(email) = acme.email.as_deref()
        && !email.trim().is_empty()
        && crate::domain::canonicalize_mailbox_address(email.trim()).is_err()
    {
        bail!("acme.email: {email:?} is not an email address");
    }
    let url = directory_url(acme)?;
    if !url.starts_with("https://") {
        bail!("acme.directory_url must be an https:// URL");
    }
    let has_kid = acme
        .eab_kid
        .as_deref()
        .is_some_and(|kid| !kid.trim().is_empty());
    if has_kid != acme.eab_hmac_key.is_some() {
        bail!("acme.eab_kid and acme.eab_hmac_key must be set together");
    }
    if acme.ca == AcmeCa::ZeroSsl && !has_kid {
        bail!("ZeroSSL needs external account binding: set acme.eab_kid and acme.eab_hmac_key");
    }
    // Validation only checks secrets are well formed; it never keeps them.
    if acme
        .eab_hmac_key
        .as_ref()
        .is_some_and(|key| decode_eab_key(key.expose()).is_err())
    {
        bail!("acme.eab_hmac_key must be base64url, as issued by the CA");
    }
    if acme.challenge == AcmeChallenge::Dns01 {
        dns::check_config(&acme.dns)?;
    }
    if config.global.tls.ocsp_response.is_some() {
        bail!(
            "global.tls.ocsp_response cannot be combined with ACME: a stapled response would not match renewed certificates"
        );
    }
    Ok(())
}

fn decode_eab_key(key: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let key = key.trim().trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| anyhow!("acme.eab_hmac_key must be base64url, as issued by the CA"))
}

/// Where certificates are installed: the configured TLS paths, or
/// `<mail_root>/tls/` when they are unset. The flag reports whether the
/// settings need to point at the managed location.
pub fn certificate_paths(config: &Config) -> (PathBuf, PathBuf, bool) {
    match (&config.global.tls_cert, &config.global.tls_key) {
        (Some(cert), Some(key)) => (PathBuf::from(cert), PathBuf::from(key), false),
        _ => {
            let dir = Path::new(&config.global.mail_root).join("tls");
            (dir.join("fullchain.pem"), dir.join("privkey.pem"), true)
        }
    }
}

/// Directories outside the managed one that renewals install into, going by
/// the settings in `db_path` alone and by what this process may write.
pub fn own_certificate_directories(db_path: &Path) -> Result<Vec<PathBuf>> {
    // Not `settings::open`, which would create a missing database or schema.
    let conn = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let settings = crate::settings::load_all(&conn)?;
    let text = |key: &str| settings.get(key).and_then(|value| value.as_str());
    let (true, Some(cert), Some(key)) = (
        settings
            .get("acme.enabled")
            .and_then(|value| value.as_bool())
            == Some(true),
        text("global.tls_cert"),
        text("global.tls_key"),
    ) else {
        return Ok(Vec::new());
    };
    let mut directories: Vec<PathBuf> = [cert, key]
        .into_iter()
        .filter_map(|path| Path::new(path).parent().map(Path::to_path_buf))
        // Missing ones are not made just to find out.
        .filter(|dir| dir.is_dir() && write_temporary(&dir.join("probe"), b"", true).is_ok())
        .collect();
    directories.dedup();
    Ok(directories)
}

fn lock_path(config: &Config) -> PathBuf {
    Path::new(&config.global.mail_root)
        .join("tls")
        .join(".acme.lock")
}

// ---------------------------------------------------------------------------
// Storage

pub fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS acme_accounts (
             directory TEXT PRIMARY KEY,
             credentials TEXT NOT NULL,
             contact TEXT,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS acme_challenges (
             token TEXT PRIMARY KEY,
             key_authorization TEXT NOT NULL,
             expires_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS acme_state (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             value TEXT NOT NULL
         );",
    )?;
    Ok(())
}

fn open(db_path: &str) -> Result<Connection> {
    let conn = crate::settings::open(db_path)?;
    ensure_schema(&conn)?;
    Ok(conn)
}

/// Key authorization for an http-01 `token`, if a run is waiting for it.
pub fn challenge_response(db_path: &str, token: &str) -> Result<Option<String>> {
    let conn = open(db_path)?;
    Ok(conn
        .query_row(
            "SELECT key_authorization FROM acme_challenges WHERE token = ?1 AND expires_at > ?2",
            params![token, now()],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn put_challenge(db_path: &str, token: &str, key_authorization: &str) -> Result<()> {
    let conn = open(db_path)?;
    conn.execute(
        "DELETE FROM acme_challenges WHERE expires_at <= ?1",
        params![now()],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO acme_challenges(token, key_authorization, expires_at) VALUES (?1, ?2, ?3)",
        params![token, key_authorization, now() + CHALLENGE_TTL_SECS],
    )?;
    Ok(())
}

fn delete_challenge(db_path: &str, token: &str) -> Result<()> {
    open(db_path)?.execute(
        "DELETE FROM acme_challenges WHERE token = ?1",
        params![token],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub at: i64,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunRecord {
    /// `manual`, `renewal` or `cli`.
    pub trigger: String,
    /// Test runs issue from staging and install nothing.
    pub dry_run: bool,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub names: Vec<String>,
    pub log: Vec<LogLine>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcmeStatus {
    pub last_run: Option<RunRecord>,
    pub last_success_at: Option<i64>,
    /// Directory URL of the CA that issued the installed certificate.
    pub issued_by: Option<String>,
    pub consecutive_failures: u32,
    /// Earliest time the renewal task retries after a failure.
    pub retry_after: Option<i64>,
    /// Renewal window suggested by the CA (RFC 9773), as Unix timestamps.
    pub renewal_window: Option<(i64, i64)>,
    pub renewal_window_checked_at: Option<i64>,
}

pub fn load_status(db_path: &str) -> Result<AcmeStatus> {
    load_status_in(&open(db_path)?)
}

pub(crate) fn load_status_in(conn: &Connection) -> Result<AcmeStatus> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM acme_state WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(raw
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default())
}

fn save_status(db_path: &str, status: &AcmeStatus) -> Result<()> {
    open(db_path)?.execute(
        "INSERT INTO acme_state(id, value) VALUES (1, ?1)
         ON CONFLICT(id) DO UPDATE SET value = excluded.value",
        params![serde_json::to_string(status)?],
    )?;
    Ok(())
}

fn update_status(db_path: &str, change: impl FnOnce(&mut AcmeStatus)) -> Result<AcmeStatus> {
    let mut status = load_status(db_path)?;
    change(&mut status);
    save_status(db_path, &status)?;
    Ok(status)
}

// ---------------------------------------------------------------------------
// Run lock

/// Exclusive lock held for the duration of a run, shared across processes.
struct RunLock {
    _file: fs::File,
}

/// How long a run waits for the lock: `run_in_progress` holds it for a moment
/// each time a page asks, and a request must not be lost to that.
const LOCK_PATIENCE: Duration = Duration::from_secs(1);

impl RunLock {
    /// The lock for a run, or `None` when another run holds it.
    async fn acquire(path: &Path) -> Result<Option<Self>> {
        let deadline = tokio::time::Instant::now() + LOCK_PATIENCE;
        loop {
            let lock = Self::try_lock(path, libc::LOCK_EX)?;
            if lock.is_some() || tokio::time::Instant::now() >= deadline {
                return Ok(lock);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn try_lock(path: &Path, kind: libc::c_int) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: flock on a descriptor we own; released when it closes.
            if unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) } != 0 {
                return Ok(None);
            }
        }
        Ok(Some(Self { _file: file }))
    }
}

/// Whether a run (in any process) currently holds the lock. Asks with a shared
/// lock, so that two pages asking at once do not take each other for a run.
pub fn run_in_progress(config: &Config) -> bool {
    let path = lock_path(config);
    if !path.exists() {
        return false;
    }
    matches!(RunLock::try_lock(&path, libc::LOCK_SH), Ok(None))
}

// ---------------------------------------------------------------------------
// Progress reporting

struct Progress {
    db_path: String,
    record: RunRecord,
    echo: bool,
}

impl Progress {
    fn step(&mut self, message: impl Into<String>) {
        let message = message.into();
        acme_log!("info", "acme_progress", { "message": message });
        if self.echo {
            // It may quote the certificate authority.
            println!("{}", crate::terminal::printable(&message));
        }
        self.record.log.push(LogLine { at: now(), message });
        if self.record.log.len() > MAX_LOG_LINES {
            self.record.log.remove(0);
        }
        self.flush();
    }

    fn warn(&mut self, message: impl Into<String>) {
        self.step(format!("Warning: {}", message.into()));
    }

    fn flush(&self) {
        let record = self.record.clone();
        if let Err(error) = update_status(&self.db_path, |status| status.last_run = Some(record)) {
            acme_log!("warn", "acme_status_write_failed", { "error": format!("{error:#}") });
        }
    }
}

// ---------------------------------------------------------------------------
// Runs

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub trigger: String,
    pub dry_run: bool,
    /// Print progress to standard output (for the CLI).
    pub echo: bool,
}

/// Said wherever a run has changed the TLS settings.
pub const RESTART_NEEDED: &str = "smtpd, imapd, web and webmail do not use them before a restart: `sudo rmail_ctl service restart`, or Restart in the console. Until then they keep the certificate they have, or stay without TLS. Later renewals need no restart";

#[derive(Debug, Clone, Serialize)]
pub struct RunOutcome {
    pub names: Vec<String>,
    pub not_after: i64,
    pub installed: bool,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    /// The TLS settings were pointed at the managed certificate location;
    /// services need one restart to use it.
    pub settings_updated: bool,
}

/// Request a certificate now and install it (unless `dry_run`). Only one
/// run can be active at a time across all processes.
pub async fn run(config: &Config, options: RunOptions) -> Result<RunOutcome> {
    let db_path = config.global.db_path.clone();
    let Some(_lock) = RunLock::acquire(&lock_path(config)).await? else {
        bail!("another certificate request is already running");
    };
    let names = certificate_names(config).unwrap_or_default();
    let mut progress = Progress {
        db_path: db_path.clone(),
        record: RunRecord {
            trigger: options.trigger.clone(),
            dry_run: options.dry_run,
            started_at: now(),
            names: names.clone(),
            ..RunRecord::default()
        },
        echo: options.echo,
    };
    progress.step(if options.dry_run {
        format!(
            "Test run for {} (nothing will be installed)",
            names.join(", ")
        )
    } else {
        format!("Requesting a certificate for {}", names.join(", "))
    });
    let result = issue(config, &db_path, &options, &mut progress)
        .await
        .map_err(in_plain_words);
    progress.record.finished_at = Some(now());
    progress.record.ok = Some(result.is_ok());
    match &result {
        Ok(outcome) => {
            progress.step(if outcome.installed {
                format!(
                    "Done. Certificate valid until {}",
                    format_time(outcome.not_after)
                )
            } else {
                "Test run succeeded; the CA issued a certificate for every name".to_string()
            });
        }
        Err(error) => {
            progress.record.error = Some(format!("{error:#}"));
            progress.step(format!("Failed: {error:#}"));
        }
    }
    let record = progress.record.clone();
    let directory = directory_url(&config.acme).ok();
    update_status(&db_path, |status| {
        status.last_run = Some(record);
        if options.dry_run {
            return;
        }
        match &result {
            Ok(_) => {
                status.last_success_at = Some(now());
                status.issued_by = directory;
                status.consecutive_failures = 0;
                status.retry_after = None;
                status.renewal_window = None;
                status.renewal_window_checked_at = None;
            }
            Err(_) => {
                status.consecutive_failures += 1;
                let backoff = (FAILURE_BACKOFF_SECS
                    << status.consecutive_failures.saturating_sub(1).min(5))
                .min(MAX_FAILURE_BACKOFF_SECS);
                status.retry_after = Some(now() + backoff);
            }
        }
    })?;
    match &result {
        Ok(outcome) => {
            acme_log!("info", "acme_run_succeeded", { "names": outcome.names, "installed": outcome.installed, "not_after": outcome.not_after })
        }
        Err(error) => {
            acme_log!("error", "acme_run_failed", { "error": format!("{error:#}") })
        }
    }
    result
}

/// An authority that is broken, or an address where there is none, answers
/// with something else than the protocol's JSON. Where in it a parser gave up
/// tells nobody anything.
fn in_plain_words(error: anyhow::Error) -> anyhow::Error {
    let garbled = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<instant_acme::Error>(),
            Some(instant_acme::Error::Json(_))
        )
    });
    if !garbled {
        return error;
    }
    acme_log!("warn", "acme_answer_not_understood", { "error": format!("{error:#}") });
    anyhow::anyhow!(
        "the certificate authority gave an answer that makes no sense. That is usually trouble on its side that passes; try again in an hour or so, and if it stays, check which authority is chosen in the settings"
    )
}

pub fn format_time(timestamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .map(|at| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                at.year(),
                u8::from(at.month()),
                at.day(),
                at.hour(),
                at.minute()
            )
        })
        .unwrap_or_else(|_| timestamp.to_string())
}

/// Its connections to the authority use rMail's own choice of cryptography.
fn account_builder() -> Result<AccountBuilder, instant_acme::Error> {
    crate::tls::install_provider();
    Account::builder()
}

async fn load_account(
    db_path: &str,
    directory: &str,
    acme: &AcmeConfig,
    progress: &mut Progress,
) -> Result<Account> {
    let contact = acme
        .email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(|email| format!("mailto:{email}"));
    let stored: Option<(String, Option<String>)> = open(db_path)?
        .query_row(
            "SELECT credentials, contact FROM acme_accounts WHERE directory = ?1",
            params![directory],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((credentials, stored_contact)) = stored {
        let credentials: AccountCredentials =
            serde_json::from_str(&credentials).context("stored ACME account is unreadable")?;
        let account = account_builder()?
            .from_credentials(credentials)
            .await
            .context("loading the ACME account")?;
        if stored_contact != contact {
            let contacts = contact.iter().map(String::as_str).collect::<Vec<_>>();
            match account.update_contacts(&contacts).await {
                Ok(()) => {
                    open(db_path)?.execute(
                        "UPDATE acme_accounts SET contact = ?1 WHERE directory = ?2",
                        params![contact, directory],
                    )?;
                    progress.step("Updated the account contact address");
                }
                Err(error) => {
                    progress.warn(format!("could not update the account contact: {error}"))
                }
            }
        }
        return Ok(account);
    }
    progress.step(format!("Registering a new account with {directory}"));
    let contacts = contact.iter().map(String::as_str).collect::<Vec<_>>();
    let eab = match (&acme.eab_kid, &acme.eab_hmac_key) {
        (Some(kid), Some(key)) if !kid.trim().is_empty() => Some(ExternalAccountKey::new(
            kid.trim().to_string(),
            &decode_eab_key(key.expose())?,
        )),
        _ => None,
    };
    let (account, credentials) = account_builder()?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            eab.as_ref(),
        )
        .await
        .context("registering the ACME account")?;
    open(db_path)?.execute(
        "INSERT OR REPLACE INTO acme_accounts(directory, credentials, contact, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![directory, serde_json::to_string(&credentials)?, contact, now()],
    )?;
    Ok(account)
}

/// Pending challenge material, removed once the order is done.
enum Pending {
    Http { token: String },
    Dns { fqdn: String, value: String },
}

async fn issue(
    config: &Config,
    db_path: &str,
    options: &RunOptions,
    progress: &mut Progress,
) -> Result<RunOutcome> {
    let acme = &config.acme;
    let names = certificate_names(config)?;
    if acme.challenge != AcmeChallenge::Dns01 && names.iter().any(|name| name.starts_with("*.")) {
        bail!("wildcard names need the dns-01 challenge");
    }
    if config.global.tls.ocsp_response.is_some() && !options.dry_run {
        bail!("global.tls.ocsp_response cannot be combined with ACME certificates");
    }
    let directory = if options.dry_run {
        test_directory_url(acme)?
    } else {
        directory_url(acme)?
    };
    // Fail before the CA issues a certificate we could not save.
    let (install_cert, install_key, repoint) = if options.dry_run {
        let (cert, key, _) = certificate_paths(config);
        (cert, key, false)
    } else {
        choose_install_paths(config, progress)?
    };
    let provider = match acme.challenge {
        AcmeChallenge::Dns01 => Some(dns::Provider::from_config(&acme.dns)?),
        AcmeChallenge::Http01 => None,
    };
    let account = load_account(db_path, &directory, acme, progress).await?;

    let identifiers = names
        .iter()
        .map(|name| Identifier::Dns(name.clone()))
        .collect::<Vec<_>>();
    // The certificate currently in service, wherever the new one is installed.
    let (cert_path, _, _) = certificate_paths(config);
    // Mark the order as replacing the current certificate (RFC 9773) when it
    // came from the same CA; the CA may exempt it from rate limits.
    let status = load_status(db_path).unwrap_or_default();
    let replaces = (!options.dry_run && status.issued_by.as_deref() == Some(directory.as_str()))
        .then(|| current_certificate_id(&cert_path))
        .flatten();
    let mut order = match &replaces {
        Some(id) => match account
            .new_order(&NewOrder::new(&identifiers).replaces(id.clone()))
            .await
        {
            Ok(order) => order,
            Err(error) => {
                progress.warn(format!(
                    "the CA did not accept a replacement order ({error}); requesting a new one"
                ));
                account.new_order(&NewOrder::new(&identifiers)).await?
            }
        },
        None => account.new_order(&NewOrder::new(&identifiers)).await?,
    };
    progress.step(if order.state().replaces.is_some() {
        "Order created (replacing the installed certificate)"
    } else {
        "Order created"
    });

    let challenge_type = match acme.challenge {
        AcmeChallenge::Http01 => ChallengeType::Http01,
        AcmeChallenge::Dns01 => ChallengeType::Dns01,
    };
    let mut pending = Vec::new();
    let mut prepared = async {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            let identifier = authorization.identifier().to_string();
            match authorization.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => {
                    progress.step(format!("{identifier} is already authorized"));
                    continue;
                }
                other => bail!("authorization for {identifier} is {other:?}"),
            }
            let challenge = authorization
                .challenge(challenge_type.clone())
                .ok_or_else(|| {
                    anyhow!("the CA offers no {challenge_type:?} challenge for {identifier}")
                })?;
            let key_authorization = challenge.key_authorization();
            match acme.challenge {
                AcmeChallenge::Http01 => {
                    put_challenge(db_path, &challenge.token, key_authorization.as_str())?;
                    pending.push((
                        identifier,
                        Pending::Http {
                            token: challenge.token.clone(),
                        },
                    ));
                }
                AcmeChallenge::Dns01 => {
                    let base = identifier.trim_start_matches("*.");
                    pending.push((
                        identifier.clone(),
                        Pending::Dns {
                            fqdn: format!("_acme-challenge.{base}"),
                            value: key_authorization.dns_value(),
                        },
                    ));
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;

    // Publish DNS records grouped per name: a name and its wildcard share one.
    let mut records: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, item) in &pending {
        if let Pending::Dns { fqdn, value } = item {
            records.entry(fqdn.clone()).or_default().push(value.clone());
        }
    }
    let mut published = Vec::new();
    if prepared.is_ok()
        && let Some(provider) = &provider
    {
        for (fqdn, values) in &records {
            let zone = match acme.dns.zone.as_deref().map(str::trim) {
                Some(zone) if !zone.is_empty() => zone.trim_end_matches('.').to_string(),
                _ => match dns::find_zone(fqdn).await {
                    Ok(zone) => zone,
                    Err(error) => {
                        prepared = Err(error);
                        break;
                    }
                },
            };
            progress.step(format!(
                "Publishing TXT {fqdn} in zone {zone} via {}",
                provider.name()
            ));
            match provider.present(&zone, fqdn, values).await {
                Ok(handle) => published.push((zone, fqdn.clone(), values.clone(), handle)),
                Err(error) => {
                    prepared = Err(error.context(format!("publishing {fqdn}")));
                    break;
                }
            }
        }
    }

    let result = match prepared {
        Ok(()) => {
            complete_order(
                &mut order,
                &challenge_type,
                &pending,
                &published,
                acme,
                progress,
            )
            .await
        }
        Err(error) => Err(error),
    };

    // Clean up challenge material whatever happened.
    for (_, item) in &pending {
        if let Pending::Http { token } = item
            && let Err(error) = delete_challenge(db_path, token)
        {
            progress.warn(format!("could not remove challenge {token}: {error:#}"));
        }
    }
    if let Some(provider) = &provider {
        for (zone, fqdn, values, handle) in &published {
            match provider.cleanup(zone, fqdn, values, handle).await {
                Ok(()) => progress.step(format!("Removed TXT {fqdn}")),
                Err(error) => progress.warn(format!("could not remove TXT {fqdn}: {error:#}")),
            }
        }
    }
    let (private_key_pem, chain_pem) = result?;

    let info = cert::inspect_pem(chain_pem.as_bytes())?;
    if options.dry_run {
        return Ok(RunOutcome {
            names: info.names,
            not_after: info.not_after,
            installed: false,
            cert_path: None,
            key_path: None,
            settings_updated: false,
        });
    }
    let notes = install(
        &install_cert,
        &install_key,
        &chain_pem,
        &private_key_pem,
        config,
    )?;
    progress.step(if install_cert == install_key {
        format!("Installed {} (certificate and key)", install_cert.display())
    } else {
        format!(
            "Installed {} and {}",
            install_cert.display(),
            install_key.display()
        )
    });
    for note in notes {
        progress.warn(note);
    }
    let settings_updated =
        point_settings_at(config, &install_cert, &install_key, repoint, progress)?;
    Ok(RunOutcome {
        names: info.names,
        not_after: info.not_after,
        installed: true,
        cert_path: Some(install_cert.display().to_string()),
        key_path: Some(install_key.display().to_string()),
        settings_updated,
    })
}

async fn complete_order(
    order: &mut instant_acme::Order,
    challenge_type: &ChallengeType,
    pending: &[(String, Pending)],
    published: &[(String, String, Vec<String>, dns::Published)],
    acme: &AcmeConfig,
    progress: &mut Progress,
) -> Result<(String, String)> {
    if pending.is_empty() {
        progress.step("Every name is already authorized");
    }
    // Check the challenges are visible before asking the CA to look.
    for (identifier, item) in pending {
        if let Pending::Http { token } = item {
            match self_check_http(identifier, token).await {
                Ok(()) => progress.step(format!("{identifier}: challenge reachable over HTTP")),
                Err(error) => progress.warn(format!(
                    "{identifier}: could not fetch the challenge from here ({error:#}). \
                     The CA needs to reach http://{identifier}/.well-known/acme-challenge/ on port 80 \
                     (a plain HTTP listener in rmail_web, or a proxy forwarding that path to it)"
                )),
            }
        }
    }
    let mut by_zone: BTreeMap<&str, Vec<(String, Vec<String>)>> = BTreeMap::new();
    for (zone, fqdn, values, _) in published {
        by_zone
            .entry(zone.as_str())
            .or_default()
            .push((fqdn.clone(), values.clone()));
    }
    for (zone, records) in by_zone {
        progress.step(format!(
            "Waiting for the TXT records to reach every name server of {zone}"
        ));
        match dns::wait_for_propagation(
            zone,
            &records,
            Duration::from_secs(acme.dns.propagation_timeout_seconds.max(10)),
        )
        .await
        {
            Ok(()) => progress.step("TXT records visible on every name server"),
            Err(missing) => progress.warn(format!(
                "records not visible everywhere yet ({missing}); asking the CA anyway"
            )),
        }
    }

    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        if authorization.status != AuthorizationStatus::Pending {
            continue;
        }
        let identifier = authorization.identifier().to_string();
        let mut challenge = authorization
            .challenge(challenge_type.clone())
            .ok_or_else(|| anyhow!("challenge for {identifier} disappeared"))?;
        challenge.set_ready().await?;
    }
    progress.step("Waiting for the CA to validate");
    let status = order
        .poll_ready(
            &RetryPolicy::new()
                .initial_delay(Duration::from_secs(2))
                .backoff(1.5)
                .timeout(Duration::from_secs(180)),
        )
        .await?;
    if status != OrderStatus::Ready {
        let mut reasons = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let Ok(mut authorization) = authorization else {
                continue;
            };
            let identifier = authorization.identifier().to_string();
            if let Ok(state) = authorization.refresh().await {
                for challenge in &state.challenges {
                    if let Some(error) = &challenge.error {
                        reasons.push(format!("{identifier}: {error}"));
                    }
                }
            }
        }
        if reasons.is_empty() {
            bail!("the CA marked the order {status:?}");
        }
        bail!("validation failed: {}", reasons.join("; "));
    }
    progress.step("Validated; finalizing the order");
    let private_key_pem = order.finalize().await?;
    let chain_pem = order
        .poll_certificate(
            &RetryPolicy::new()
                .initial_delay(Duration::from_secs(1))
                .backoff(1.5)
                .timeout(Duration::from_secs(120)),
        )
        .await?;
    Ok((private_key_pem, chain_pem))
}

async fn self_check_http(identifier: &str, token: &str) -> Result<()> {
    let client = crate::tls::https_client()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;
    let response = client
        .get(format!(
            "http://{identifier}/.well-known/acme-challenge/{token}"
        ))
        .send()
        .await
        .map_err(|error| anyhow!("{}", error.without_url()))?;
    if !response.status().is_success() {
        bail!("HTTP {}", response.status());
    }
    let body = response.text().await?;
    if !body.starts_with(token) {
        bail!("a different server answered");
    }
    Ok(())
}

fn current_certificate_id(cert_path: &Path) -> Option<CertificateIdentifier<'static>> {
    let pem = fs::read(cert_path).ok()?;
    let der = cert::leaf_der(&pem).ok()?;
    let der = rustls_pki_types::CertificateDer::from(der);
    CertificateIdentifier::try_from(&der)
        .ok()
        .map(CertificateIdentifier::into_owned)
}

// ---------------------------------------------------------------------------
// Installation

/// A file on its way to its place. What was not renamed goes when this does.
#[derive(Debug)]
struct Temporary(PathBuf);

impl Temporary {
    fn install(&self, path: &Path) -> Result<()> {
        fs::rename(&self.0, path).with_context(|| format!("installing {}", path.display()))
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Write `contents` next to `path` and fsync.
fn write_temporary(path: &Path, contents: &[u8], private: bool) -> Result<Temporary> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let temporary = parent.join(format!(".{name}.acme.{}", rand::random::<u64>()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut file = options.open(&temporary).map_err(|error| {
        let hint = match error.raw_os_error() {
            // EROFS / EACCES: the systemd units only let the daemons write under the
            // mail root, so a certificate directory elsewhere (such as /etc/letsencrypt) is refused.
            Some(30) | Some(13) => {
                let own = "; the rMail services may only write under their mail root. Unset global.tls_cert and \
                     global.tls_key to keep certificates in <mail_root>/tls";
                crate::shell::path(parent).map_or_else(
                    || own.to_string(),
                    |parent| {
                        format!(
                            "{own}, or give {parent} to the rmail user (chown) and run: \
                             sudo rmail_ctl service paths --allow {parent}"
                        )
                    },
                )
            }
            _ => String::new(),
        };
        anyhow::Error::new(error).context(format!(
            "writing {} (is the directory writable?){hint}",
            temporary.display()
        ))
    })?;
    let temporary = Temporary(temporary);
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", temporary.0.display()))?;
    Ok(temporary)
}

/// Where `path` leads. The file may not exist yet: then its directory does,
/// or that of the file which a symbolic link names.
fn resolve(path: &Path) -> PathBuf {
    let in_directory = |path: &Path| {
        let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        let parent = fs::canonicalize(parent.unwrap_or(Path::new("."))).ok()?;
        Some(parent.join(path.file_name()?))
    };
    let mut found = path.to_path_buf();
    // As many links as Linux follows.
    for _ in 0..40 {
        if let Ok(path) = fs::canonicalize(&found) {
            return path;
        }
        let Ok(target) = fs::read_link(&found) else {
            break;
        };
        match in_directory(&found.with_file_name(target)) {
            Some(next) => found = next,
            None => break,
        }
    }
    in_directory(&found).unwrap_or(found)
}

#[cfg(unix)]
fn same_file(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |path: &Path| fs::metadata(path).ok().map(|meta| (meta.dev(), meta.ino()));
    id(one).is_some_and(|one| Some(one) == id(other))
}

#[cfg(not(unix))]
fn same_file(_: &Path, _: &Path) -> bool {
    false
}

/// The file itself when both TLS settings lead to one that holds certificate
/// and key together. The second path is its other name if they are hard links,
/// or the other file if both hold both, which `install_combined` may have made
/// of hard links. Symbolic links are followed, so that they still lead there
/// after a renewal.
fn combined_file(cert_path: &Path, key_path: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let holds_both = |path: &Path| {
        let labels = fs::read(path).map(|pem| pem_labels(&pem));
        labels.is_ok_and(|labels| {
            labels.iter().any(|label| label == "CERTIFICATE")
                && labels.iter().any(|label| label.ends_with("PRIVATE KEY"))
        })
    };
    let (cert, key) = (resolve(cert_path), resolve(key_path));
    if cert == key {
        Some((cert, None))
    } else if same_file(&cert, &key) || (holds_both(&cert) && holds_both(&key)) {
        Some((cert, Some(key)))
    } else {
        None
    }
}

/// What the blocks of a PEM file say they are.
fn pem_labels(pem: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(pem)
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("-----BEGIN ")?
                .strip_suffix("-----")
        })
        .map(str::to_string)
        .collect()
}

/// What is lost when a new certificate and key replace the combined file at
/// `path`, for the log.
fn lost_by_replacing(path: &Path) -> Vec<String> {
    let mut lost = Vec::new();
    let labels = pem_labels(&fs::read(path).unwrap_or_default());
    let (keys, others): (Vec<_>, Vec<_>) = labels
        .iter()
        // The parameters of an EC key are in the key as well.
        .filter(|label| !matches!(label.as_str(), "CERTIFICATE" | "EC PARAMETERS"))
        .partition(|label| label.ends_with("PRIVATE KEY"));
    let mut gone = others.into_iter().cloned().collect::<BTreeSet<_>>();
    if keys.len() > 1 {
        gone.insert("further private keys".into());
    }
    if !gone.is_empty() {
        lost.push(format!(
            "{} now holds only the new certificate chain and key; the old file also held: {}",
            path.display(),
            Vec::from_iter(gone).join(", ")
        ));
    }
    #[cfg(unix)]
    if let Ok(old) = fs::metadata(path) {
        use std::os::unix::fs::MetadataExt;
        let readers = match (old.mode() & 0o040 != 0, old.mode() & 0o004 != 0) {
            (_, true) => "every user".to_string(),
            (true, false) => format!("group {}", old.gid()),
            (false, false) => return lost,
        };
        lost.push(format!(
            "{} holds the private key and now has mode 0600; {readers} could read the old file",
            path.display()
        ));
    }
    lost
}

/// Refuse to install anything the TLS services would reject.
fn check_installable(cert_path: &Path, key_path: &Path, config: &Config) -> Result<()> {
    let material = crate::tls::load_server_tls_material(
        &cert_path.to_string_lossy(),
        &key_path.to_string_lossy(),
        None,
    )?;
    crate::tls::build_server_config(material, &config.global.tls)
        .context("the issued certificate does not satisfy the TLS policy")?;
    Ok(())
}

fn sync_directories(paths: &[&Path]) {
    for dir in paths.iter().filter_map(|path| path.parent()) {
        if let Ok(dir) = fs::File::open(dir) {
            let _ = dir.sync_all();
        }
    }
}

/// Replace a file that holds the certificate chain and the key. It gets the
/// permissions of a key. Where `link` cannot give the new file the other name
/// of the old one, as across mounts, a second complete file gets it, so that a
/// program reading either finds both. The two names are not replaced in one
/// step: in between, or if the second rename fails, one leads to the new pair
/// and the other to the old one, each complete. Returns what to log.
fn install_combined(
    path: &Path,
    second_name: Option<&Path>,
    chain_pem: &str,
    key_pem: &str,
    config: &Config,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<Vec<String>> {
    let contents = format!("{}\n{key_pem}", chain_pem.trim_end());
    let temporary = write_temporary(path, contents.as_bytes(), true)?;
    check_installable(&temporary.0, &temporary.0, config)?;
    let mut notes = lost_by_replacing(path);
    if let Some(name) = second_name {
        let mut second = write_temporary(name, contents.as_bytes(), true)?;
        if same_file(path, name) {
            let mut linked = second.0.clone().into_os_string();
            linked.push(".link");
            let linked = Temporary(linked.into());
            match link(&temporary.0, &linked.0) {
                Ok(()) => second = linked,
                Err(error) => notes.push(format!(
                    "{} and {} are now two files with certificate and key: linking them failed: {error}",
                    path.display(),
                    name.display()
                )),
            }
        } else {
            notes.extend(lost_by_replacing(name));
        }
        second.install(name)?;
    }
    temporary.install(path)?;
    sync_directories(&[path, second_name.unwrap_or(path)]);
    Ok(notes)
}

/// Returns what to log.
fn install(
    cert_path: &Path,
    key_path: &Path,
    chain_pem: &str,
    key_pem: &str,
    config: &Config,
) -> Result<Vec<String>> {
    if let Some((path, second_name)) = combined_file(cert_path, key_path) {
        let second_name = second_name.as_deref();
        let link = |from: &Path, to: &Path| fs::hard_link(from, to);
        return install_combined(&path, second_name, chain_pem, key_pem, config, link);
    }
    let cert_tmp = write_temporary(cert_path, chain_pem.as_bytes(), false)?;
    let key_tmp = write_temporary(key_path, key_pem.as_bytes(), true)?;
    check_installable(&cert_tmp.0, &key_tmp.0, config)?;
    key_tmp.install(key_path)?;
    cert_tmp.install(cert_path)?;
    sync_directories(&[cert_path, key_path]);
    Ok(Vec::new())
}

/// More than a certificate chain and a key take.
const PROBE_BYTES: usize = 32 * 1024;

/// Where to install: the configured TLS paths when rMail can write there,
/// otherwise the managed `<mail_root>/tls` (the services are sandboxed to the
/// mail root, so certbot-era paths under /etc are read-only to them). The flag
/// says the TLS settings must be pointed at the returned files. The old
/// certificate keeps serving until they are, so there is no gap without TLS.
fn choose_install_paths(
    config: &Config,
    progress: &mut Progress,
) -> Result<(PathBuf, PathBuf, bool)> {
    let probe = |cert: &Path, key: &Path| -> Result<()> {
        // Where a link leads is where the new file goes.
        let (cert, key) = match combined_file(cert, key) {
            Some((path, second_name)) => (path.clone(), second_name.unwrap_or(path)),
            None => (cert.to_path_buf(), key.to_path_buf()),
        };
        // As much as will be written, both at once: a full disk must show
        // before a certificate is issued. Random, as some file systems compress.
        let mut contents = vec![0; PROBE_BYTES];
        rand::thread_rng().fill_bytes(&mut contents);
        let _cert = write_temporary(&cert, &contents, true)?;
        let _key = write_temporary(&key, &contents, true)?;
        Ok(())
    };
    let (cert, key, repoint) = certificate_paths(config);
    let Err(error) = probe(&cert, &key) else {
        return Ok((cert, key, repoint));
    };
    // A full disk is no reason to move the certificate for good.
    let full = error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded
        )
    });
    if repoint || full {
        return Err(error);
    }
    let dir = Path::new(&config.global.mail_root).join("tls");
    let (managed_cert, managed_key) = (dir.join("fullchain.pem"), dir.join("privkey.pem"));
    if probe(&managed_cert, &managed_key).is_err() {
        return Err(error);
    }
    progress.warn(format!(
        "{} is not writable by rMail; issuing into {} instead and pointing global.tls_cert/tls_key there",
        cert.display(),
        dir.display()
    ));
    Ok((managed_cert, managed_key, true))
}

/// Point `global.tls_cert`/`tls_key` at the installed files when they were
/// unset or `repoint` is set. Returns whether the settings changed.
fn point_settings_at(
    config: &Config,
    cert_path: &Path,
    key_path: &Path,
    repoint: bool,
    progress: &mut Progress,
) -> Result<bool> {
    if !repoint && config.global.tls_cert.is_some() && config.global.tls_key.is_some() {
        return Ok(false);
    }
    let db_path = config.global.db_path.as_str();
    let mut conn = crate::settings::open(db_path)?;
    let changes = BTreeMap::from([
        (
            "global.tls_cert".to_string(),
            serde_json::Value::from(cert_path.display().to_string()),
        ),
        (
            "global.tls_key".to_string(),
            serde_json::Value::from(key_path.display().to_string()),
        ),
    ]);
    crate::settings::update(&mut conn, &changes)?;
    progress.warn(format!(
        "global.tls_cert and global.tls_key now name the new files. {RESTART_NEEDED}"
    ));
    acme_log!("warn", "acme_restart_needed", { "certificate": cert_path, "key": key_path, "reason": RESTART_NEEDED });
    Ok(true)
}

// ---------------------------------------------------------------------------
// Renewal

#[derive(Debug, Clone, Serialize)]
pub struct RenewalCheck {
    pub due: bool,
    pub reason: String,
    /// When the certificate becomes due, if it is not yet.
    pub due_at: Option<i64>,
}

/// Decide from local state alone whether the installed certificate needs
/// replacing.
pub fn renewal_check(config: &Config, status: &AcmeStatus) -> RenewalCheck {
    let due = |reason: String| RenewalCheck {
        due: true,
        reason,
        due_at: None,
    };
    let names = match certificate_names(config) {
        Ok(names) => names,
        Err(error) => return due(format!("{error:#}")),
    };
    let (cert_path, key_path, _) = certificate_paths(config);
    let info = match cert::inspect_file(&cert_path) {
        Ok(info) => info,
        Err(_) => return due(format!("no certificate at {}", cert_path.display())),
    };
    if let Some(reason) = crate::tls::key_defect(&cert_path, &key_path) {
        return due(reason);
    }
    if !info.covers(&names) {
        return due("the certificate does not cover every configured name".into());
    }
    if let Ok(directory) = directory_url(&config.acme)
        && status.issued_by.as_deref() != Some(directory.as_str())
    {
        return due("the certificate was not issued by the configured CA".into());
    }
    let now = now();
    if info.not_after <= now {
        return due("the certificate has expired".into());
    }
    let (due_at, source) = match status.renewal_window {
        Some((start, _)) => (start, "the CA's renewal window"),
        None => (
            info.not_before + info.lifetime_secs() * 2 / 3,
            "two thirds of its lifetime",
        ),
    };
    if now >= due_at {
        return due(format!(
            "{source} has been reached (expires {})",
            format_time(info.not_after)
        ));
    }
    RenewalCheck {
        due: false,
        reason: format!(
            "valid until {}; renewal from {} ({source})",
            format_time(info.not_after),
            format_time(due_at)
        ),
        due_at: Some(due_at),
    }
}

/// Refresh the CA's suggested renewal window (RFC 9773) for the installed
/// certificate. Failures are ignored: the lifetime rule still applies.
async fn refresh_renewal_window(config: &Config, db_path: &str) {
    let Ok(directory) = directory_url(&config.acme) else {
        return;
    };
    let (cert_path, _, _) = certificate_paths(config);
    let Some(id) = current_certificate_id(&cert_path) else {
        return;
    };
    let stored: Option<String> = open(db_path).ok().and_then(|conn| {
        conn.query_row(
            "SELECT credentials FROM acme_accounts WHERE directory = ?1",
            params![directory],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten()
    });
    let Some(credentials) = stored.and_then(|raw| serde_json::from_str(&raw).ok()) else {
        return;
    };
    let window = async {
        let account = account_builder()?.from_credentials(credentials).await?;
        let (info, _) = account.renewal_info(&id).await?;
        Ok::<_, instant_acme::Error>((
            info.suggested_window.start.unix_timestamp(),
            info.suggested_window.end.unix_timestamp(),
        ))
    }
    .await;
    let _ = update_status(db_path, |status| {
        status.renewal_window_checked_at = Some(now());
        if let Ok(window) = window {
            status.renewal_window = Some(window);
        }
    });
}

/// One pass of the renewal scheduler: renew when due, honoring the failure
/// backoff. Returns the outcome when a run happened.
pub async fn renew_if_due(config: &Config, trigger: &str) -> Result<Option<RunOutcome>> {
    if !config.acme.enabled {
        return Ok(None);
    }
    let db_path = config.global.db_path.clone();
    let status = load_status(&db_path)?;
    if status.retry_after.is_some_and(|at| at > now()) {
        return Ok(None);
    }
    if status
        .renewal_window_checked_at
        .is_none_or(|at| now() - at >= ARI_REFRESH_SECS)
    {
        refresh_renewal_window(config, &db_path).await;
    }
    let status = load_status(&db_path)?;
    let check = renewal_check(config, &status);
    if !check.due {
        return Ok(None);
    }
    acme_log!("info", "acme_renewal_due", { "reason": check.reason });
    run(
        config,
        RunOptions {
            trigger: trigger.to_string(),
            dry_run: false,
            echo: false,
        },
    )
    .await
    .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> Config {
        toml::from_str(&format!(
            "[global]\nmail_root = \"mail\"\ndb_path = \"rmail.db\"\nhostname = \"mail.example.com\"\n{extra}"
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn a_run_is_not_lost_to_somebody_asking_whether_one_is_running() {
        let td = tempfile::tempdir().unwrap();
        let mut config = config("");
        config.global.mail_root = td.path().display().to_string();
        let path = lock_path(&config);
        assert!(!run_in_progress(&config));

        // Somebody asks while the run starts, and a second page does as well.
        let asking = RunLock::try_lock(&path, libc::LOCK_SH).unwrap().unwrap();
        assert!(!run_in_progress(&config));
        let done = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(asking);
        });
        let run = RunLock::acquire(&path).await.unwrap();
        assert!(run.is_some(), "the run waits for the answer");
        done.await.unwrap();

        // A real run is seen, and keeps a second one out.
        assert!(run_in_progress(&config));
        assert!(RunLock::acquire(&path).await.unwrap().is_none());
        drop(run);
        assert!(!run_in_progress(&config));
    }

    #[test]
    fn a_broken_authority_is_described_without_a_parser() {
        let json = serde_json::from_str::<u8>("<html>").unwrap_err();
        let error = anyhow::Error::from(instant_acme::Error::Json(json)).context("the account");
        let plain = format!("{:#}", in_plain_words(error));
        assert!(plain.contains("makes no sense"), "{plain}");
        assert!(!plain.contains("line 1") && !plain.contains("JSON"));
        let other = anyhow::Error::from(instant_acme::Error::Str("refused"));
        assert!(format!("{:#}", in_plain_words(other)).contains("refused"));
    }

    #[test]
    fn certificate_directories_of_ones_own_are_found_without_touching_the_database() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("rmail.db");
        assert!(own_certificate_directories(&db).is_err());
        assert!(!db.exists(), "a missing database is not created");

        let own = td.path().join("certs");
        fs::create_dir(&own).unwrap();
        let mut conn = crate::settings::open(&db).unwrap();
        let mut set = |values: serde_json::Value| {
            let changes = values.as_object().unwrap().clone();
            let changes = changes.into_iter().map(|(k, v)| (k, Some(v))).collect();
            crate::settings::write_raw(&mut conn, &changes).unwrap();
            own_certificate_directories(&db).unwrap()
        };
        let missing = td.path().join("missing/key.pem");
        let files = serde_json::json!({
            "global.tls_cert": own.join("cert.pem"),
            "global.tls_key": missing,
        });
        assert!(set(files).is_empty(), "renewals are off");
        let on = serde_json::json!({ "acme.enabled": true });
        assert_eq!(set(on), [own.as_path()]);
        assert_eq!(fs::read_dir(&own).unwrap().count(), 0);
    }

    #[test]
    fn names_default_to_the_hostname_and_are_canonicalized() {
        let cfg = config("");
        assert_eq!(certificate_names(&cfg).unwrap(), ["mail.example.com"]);
        let cfg = config(
            "[acme]\ndomains = [\"Mail.Example.com\", \"*.example.com\", \"mail.example.com\"]\n",
        );
        assert_eq!(
            certificate_names(&cfg).unwrap(),
            ["mail.example.com", "*.example.com"]
        );
        let cfg = config("[acme]\ndomains = [\"localhost\"]\n");
        assert!(certificate_names(&cfg).is_err());
    }

    #[test]
    fn validation_is_skipped_while_disabled_and_strict_when_enabled() {
        assert!(validate_config(&config("[acme]\nchallenge = \"dns-01\"\n")).is_ok());
        let err = validate_config(&config("[acme]\nenabled = true\nchallenge = \"dns-01\"\n"))
            .unwrap_err();
        assert!(err.to_string().contains("acme.dns.provider"), "{err}");
        let err = validate_config(&config(
            "[acme]\nenabled = true\ndomains = [\"*.example.com\"]\n",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("wildcard"), "{err}");
        let err =
            validate_config(&config("[acme]\nenabled = true\nca = \"zerossl\"\n")).unwrap_err();
        assert!(
            err.to_string().contains("external account binding"),
            "{err}"
        );
        assert!(
            validate_config(&config(
                "[acme]\nenabled = true\nchallenge = \"dns-01\"\n[acme.dns]\nprovider = \"cloudflare\"\napi_token = \"t\"\n"
            ))
            .is_ok()
        );
        let err = validate_config(&config(
            "[acme]\nenabled = true\nchallenge = \"dns-01\"\n[acme.dns]\nprovider = \"rfc2136\"\nrfc2136_server = \"192.0.2.1\"\ntsig_key_name = \"k\"\ntsig_secret = \"not base64!\"\n",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("base64"), "{err}");
        let err = validate_config(&config(
            "[global.tls]\nocsp_response = \"/x\"\n[acme]\nenabled = true\n",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("ocsp"), "{err}");
    }

    #[test]
    fn managed_paths_are_used_when_tls_paths_are_unset() {
        let (cert, key, update) = certificate_paths(&config(""));
        assert_eq!(cert, Path::new("mail/tls/fullchain.pem"));
        assert_eq!(key, Path::new("mail/tls/privkey.pem"));
        assert!(update);
        let (cert, _, update) =
            certificate_paths(&config("tls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\n"));
        assert_eq!(cert, Path::new("/c.pem"));
        assert!(!update);
    }

    #[test]
    fn challenges_expire_and_status_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db").display().to_string();
        put_challenge(&db, "tok", "tok.thumb").unwrap();
        assert_eq!(
            challenge_response(&db, "tok").unwrap().as_deref(),
            Some("tok.thumb")
        );
        assert_eq!(challenge_response(&db, "other").unwrap(), None);
        delete_challenge(&db, "tok").unwrap();
        assert_eq!(challenge_response(&db, "tok").unwrap(), None);

        update_status(&db, |status| status.consecutive_failures = 3).unwrap();
        assert_eq!(load_status(&db).unwrap().consecutive_failures, 3);
    }

    #[test]
    fn renewal_is_due_for_missing_foreign_or_mismatched_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config("[acme]\nenabled = true\n");
        cfg.global.mail_root = dir.path().display().to_string();
        let status = AcmeStatus::default();
        let check = renewal_check(&cfg, &status);
        assert!(
            check.due && check.reason.contains("no certificate"),
            "{check:?}"
        );

        let (cert_path, key_path) = crate::test_support::localhost_cert();
        cfg.global.tls_cert = Some(cert_path.to_string());
        cfg.global.tls_key = Some(key_path.to_string());
        let check = renewal_check(&cfg, &status);
        assert!(check.due && check.reason.contains("cover"), "{check:?}");

        let other = dir.path().join("other.key");
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        fs::write(&other, key).unwrap();
        cfg.global.tls_key = Some(other.display().to_string());
        let check = renewal_check(&cfg, &status);
        assert!(check.due && check.reason.contains("belong"), "{check:?}");
        // As renewals left a file that both settings name before.
        cfg.global.tls_key = Some(cert_path.to_string());
        let check = renewal_check(&cfg, &status);
        assert!(
            check.due && check.reason.contains("no private"),
            "{check:?}"
        );
        cfg.global.tls_key = Some(key_path.to_string());

        cfg.acme.domains = vec!["localhost.example".into()];
        cfg.global.hostname = None;
        let check = renewal_check(&cfg, &status);
        assert!(check.due, "{check:?}");
    }

    #[test]
    fn install_rejects_mismatched_material_and_keeps_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("fullchain.pem");
        let key_path = dir.path().join("privkey.pem");
        fs::write(&cert_path, "old").unwrap();
        let cfg = config("");
        assert!(install(&cert_path, &key_path, "not a cert", "not a key", &cfg).is_err());
        assert_eq!(fs::read_to_string(&cert_path).unwrap(), "old");
        assert!(!key_path.exists());
        let leftovers = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1, "temporary files must be removed");

        let (source_cert, source_key) = crate::test_support::localhost_cert();
        install(
            &cert_path,
            &key_path,
            &fs::read_to_string(source_cert).unwrap(),
            &fs::read_to_string(source_key).unwrap(),
            &cfg,
        )
        .unwrap();
        assert!(
            fs::read_to_string(&cert_path)
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_with_certificate_and_key_keeps_both() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let (cert, key) = crate::test_support::localhost_cert();
        let (cert, key) = (fs::read_to_string(cert), fs::read_to_string(key));
        let (cert, key) = (cert.unwrap(), key.unwrap());
        let cfg = config("");
        let works = |cert: &Path, key: &Path| {
            let (cert, key) = (cert.to_str().unwrap(), key.to_str().unwrap());
            crate::tls::load_server_tls_material(cert, key, None).is_ok()
        };
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mail.pem");

        // Not there yet, then replaced, under two spellings of its path.
        fs::create_dir(dir.path().join("sub")).unwrap();
        let spelled = dir.path().join("sub/../mail.pem");
        for _ in 0..2 {
            install(&file, &spelled, &cert, &key, &cfg).unwrap();
            assert!(works(&file, &file));
            assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // A symbolic link stays one, whichever setting names it.
        let link = dir.path().join("sub/link.pem");
        symlink(&file, &link).unwrap();
        for (cert_path, key_path) in [(&file, &link), (&link, &file), (&link, &link)] {
            fs::write(&file, "old").unwrap();
            install(cert_path, key_path, &cert, &key, &cfg).unwrap();
            assert!(works(cert_path, key_path));
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        }

        // So do two names of one file.
        let second = dir.path().join("sub/second.pem");
        fs::hard_link(&file, &second).unwrap();
        install(&file, &second, &cert, &key, &cfg).unwrap();
        assert!(works(&second, &second));
        let id = |path: &Path| fs::metadata(path).unwrap().ino();
        assert_eq!(id(&file), id(&second));

        // What cannot be used changes nothing and leaves nothing behind.
        let before = id(&file);
        assert!(install(&file, &second, &cert, "no key", &cfg).is_err());
        assert!(install(&file, &file, "no certificate", &key, &cfg).is_err());
        assert_eq!((id(&file), id(&second)), (before, before));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        assert_eq!(fs::read_dir(dir.path().join("sub")).unwrap().count(), 2);

        // Two files with links between them are none of this.
        let own = dir.path().join("own.key");
        fs::write(&own, &key).unwrap();
        assert!(combined_file(&file, &own).is_none());

        // A link to a file that is not there yet stays a link, too.
        fs::remove_file(&file).unwrap();
        let chained = dir.path().join("chained.pem");
        symlink("sub/link.pem", &chained).unwrap();
        install(&chained, &file, &cert, &key, &cfg).unwrap();
        assert!(works(&chained, &file));
        for link in [&link, &chained] {
            assert!(fs::symlink_metadata(link).unwrap().is_symlink());
        }
        // Unless its directory is missing, or it leads to itself.
        for target in ["missing/mail.pem", "astray.pem"] {
            let astray = dir.path().join("astray.pem");
            let _ = fs::remove_file(&astray);
            symlink(target, &astray).unwrap();
            install(&astray, &astray, &cert, &key, &cfg).unwrap();
            assert!(works(&astray, &astray));
        }
    }

    #[cfg(unix)]
    #[test]
    fn names_that_cannot_be_linked_become_two_complete_files() {
        use std::os::unix::fs::MetadataExt;
        let (cert, key) = crate::test_support::localhost_cert();
        let (cert, key) = (fs::read_to_string(cert), fs::read_to_string(key));
        let (cert, key) = (cert.unwrap(), key.unwrap());
        let cfg = config("");
        let dir = tempfile::tempdir().unwrap();
        let (file, second) = (dir.path().join("a.pem"), dir.path().join("b.pem"));
        fs::write(&file, "old").unwrap();
        fs::hard_link(&file, &second).unwrap();
        let no_link = |_: &Path, _: &Path| Err(ErrorKind::CrossesDevices.into());
        let notes = install_combined(&file, Some(&second), &cert, &key, &cfg, no_link).unwrap();
        assert!(notes.iter().any(|note| note.contains("two files")));

        let both = |expected: &str| {
            for path in [&file, &second] {
                assert_eq!(fs::read_to_string(path).unwrap(), expected);
                assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
            }
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        };
        let expected = format!("{}\n{key}", cert.trim_end());
        both(&expected);
        // The next renewal has two files before it, and writes both again.
        for path in [&file, &second] {
            fs::write(path, format!("{cert}{key}")).unwrap();
        }
        assert_eq!(
            install(&file, &second, &cert, &key, &cfg).unwrap(),
            Vec::<String>::new()
        );
        both(&expected);
        assert!(!same_file(&file, &second));
    }

    #[cfg(unix)]
    #[test]
    fn a_renewal_says_what_a_combined_file_loses() {
        use std::os::unix::fs::PermissionsExt;
        let (cert, key) = crate::test_support::localhost_cert();
        let (cert, key) = (fs::read_to_string(cert), fs::read_to_string(key));
        let (cert, key) = (cert.unwrap(), key.unwrap());
        let cfg = config("");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mail.pem");
        let replace = |old: &str, mode: u32| {
            fs::write(&file, old).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            install(&file, &file, &cert, &key, &cfg).unwrap().join("; ")
        };
        let params = "-----BEGIN DH PARAMETERS-----\nAA==\n-----END DH PARAMETERS-----\n";
        let ec = "-----BEGIN EC PARAMETERS-----\nAA==\n-----END EC PARAMETERS-----\n";
        assert_eq!(replace(&format!("{cert}{cert}{ec}{key}"), 0o600), "");
        let said = replace(&format!("{cert}{key}{params}"), 0o600);
        assert!(said.ends_with("also held: DH PARAMETERS"), "{said}");
        let said = replace(&format!("{cert}{key}{key}"), 0o600);
        assert!(said.ends_with("also held: further private keys"), "{said}");
        let said = replace(&format!("{cert}{key}"), 0o640);
        assert!(said.contains("mode 0600; group "), "{said}");
        let said = replace(&format!("{cert}{key}"), 0o644);
        assert!(said.contains("every user could read"), "{said}");
    }

    #[test]
    fn a_temporary_file_goes_unless_it_was_installed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.pem");
        drop(write_temporary(&path, b"old", true).unwrap());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let temporary = write_temporary(&path, b"new", true).unwrap();
        temporary.install(&path).unwrap();
        drop(temporary);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_certificate_directory_explains_the_sandbox() {
        use std::os::unix::fs::PermissionsExt;
        // Permission checks do not apply to root.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let error = write_temporary(&dir.path().join("fullchain.pem"), b"", false).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("is the directory writable?"), "{text}");
        assert!(text.contains("rmail_ctl service paths"), "{text}");
        assert!(text.contains("global.tls_cert"), "{text}");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_configured_paths_fall_back_to_the_managed_directory() {
        use std::os::unix::fs::PermissionsExt;
        // Permission checks do not apply to root.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let locked = tempfile::tempdir().unwrap();
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let mut progress = Progress {
            db_path: root.path().join("missing/rmail.db").display().to_string(),
            record: RunRecord::default(),
            echo: false,
        };
        let mail_root = root.path().join("mail");
        let cfg = |cert_dir: &Path| {
            config(&format!(
                "tls_cert = \"{0}/c.pem\"\ntls_key = \"{0}/k.pem\"\n",
                cert_dir.display()
            ))
        };
        let mut writable = cfg(root.path());
        writable.global.mail_root = mail_root.display().to_string();
        let (cert, _, repoint) = choose_install_paths(&writable, &mut progress).unwrap();
        assert_eq!(cert, root.path().join("c.pem"));
        assert!(!repoint);

        let mut readonly = cfg(locked.path());
        readonly.global.mail_root = mail_root.display().to_string();
        let (cert, key, repoint) = choose_install_paths(&readonly, &mut progress).unwrap();
        assert_eq!(cert, mail_root.join("tls/fullchain.pem"));
        assert_eq!(key, mail_root.join("tls/privkey.pem"));
        assert!(repoint);
        let said = |progress: &Progress, text: &str| {
            let mut log = progress.record.log.iter();
            log.any(|line| line.message.contains(text))
        };
        assert!(said(&progress, "not writable"));

        // Also where only a link to the file is in a writable directory.
        let link = root.path().join("link.pem");
        std::os::unix::fs::symlink(locked.path().join("both.pem"), &link).unwrap();
        let link = Some(link.display().to_string());
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(locked.path().join("both.pem"), "old").unwrap();
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o500)).unwrap();
        (readonly.global.tls_cert, readonly.global.tls_key) = (link.clone(), link);
        let (linked, _, _) = choose_install_paths(&readonly, &mut progress).unwrap();
        assert_eq!(linked, cert);

        // Running services do not follow the settings: say so.
        let db = root.path().join("rmail.db");
        readonly.global.db_path = db.display().to_string();
        assert!(point_settings_at(&readonly, &cert, &key, true, &mut progress).unwrap());
        assert!(said(&progress, "Warning: ") && said(&progress, "service restart"));
        let stored = crate::settings::load_all(&crate::settings::open(&db).unwrap()).unwrap();
        assert_eq!(stored["global.tls_key"], key.display().to_string());
        fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
}
