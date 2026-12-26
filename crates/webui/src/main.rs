// rmail_web: admin console and JSON API (minimal tokio HTTP server; see api.rs)

#![allow(clippy::ptr_arg, clippy::too_many_arguments, clippy::type_complexity)]

use anyhow::{Context, Result};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, SaltString},
};
use rand::rngs::OsRng;
use rmail_common::activity::{self, entries};
use rmail_common::config::Config;
use rmail_common::net::bind_tcp_listener_with_config;
use rmail_common::runtime::GracefulShutdown;
use rmail_queue_manager::spool::Spool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use tokio::time::timeout;

macro_rules! web_log {
    ($level:expr, $event:expr, $fields:tt) => {
        rmail_common::structured_log!($level, "web", $event, $fields)
    };
}

mod api;

#[derive(Serialize)]
struct Stats {
    mailboxes: usize,
    total_messages: usize,
    delivered_count: u64,
    outbound_pending: usize,
}

#[derive(Serialize)]
struct AccountSummary {
    address: String,
    auth: String,
    folders: usize,
    messages: usize,
    unseen: usize,
    used_bytes: u64,
    quota_bytes: Option<u64>,
    two_factor: bool,
    app_passwords: usize,
    /// `room` or `equipment` for a resource account.
    resource: Option<&'static str>,
    /// Who approves a resource's bookings.
    approver: Option<String>,
    /// Nothing in the mailbox can be permanently deleted.
    legal_hold: bool,
}

#[derive(Serialize)]
struct RoutingSummary {
    aliases: Vec<AliasSummary>,
    catchalls: Vec<CatchallSummary>,
    routes: Vec<rmail_common::transport::Route>,
}

#[derive(Serialize)]
struct AliasSummary {
    address: String,
    targets: Vec<String>,
}

#[derive(Serialize)]
struct CatchallSummary {
    domain: String,
    target: String,
}

#[derive(Serialize)]
struct QueueSummary {
    queued: usize,
    inflight: usize,
    sent: usize,
    failed: usize,
}

#[derive(Serialize)]
struct OverviewSummary {
    accounts: usize,
    folders: usize,
    total_messages: usize,
    unseen_messages: usize,
    aliases: usize,
    catchalls: usize,
    domains: Vec<DomainSummary>,
    top_mailboxes: Vec<MailboxLoadSummary>,
    queue: QueueSummary,
    used_bytes: u64,
    /// How many mailboxes are nearly full; the setup check says which.
    near_quota: usize,
}

#[derive(Clone, Default)]
struct ReadinessConfig {
    tls_cert: Option<String>,
    tls_key: Option<String>,
    tls_policy: rmail_common::config::TlsPolicy,
    security: rmail_common::config::SecurityConfig,
    services: api::services::Expectations,
    check_dns: bool,
}

#[derive(Serialize)]
struct ReadinessReport {
    ready: bool,
    checks: BTreeMap<String, ProbeResult>,
}

#[derive(Serialize)]
struct ProbeResult {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl ProbeResult {
    fn ok() -> Self {
        Self {
            status: "ok",
            error: None,
        }
    }

    fn skipped() -> Self {
        Self {
            status: "skipped",
            error: None,
        }
    }

    fn from_result(result: Result<()>) -> Self {
        match result {
            Ok(()) => Self::ok(),
            Err(error) => Self {
                status: "error",
                error: Some(error.to_string()),
            },
        }
    }
}

async fn readiness_report(
    mail_root: PathBuf,
    db_path: Option<String>,
    config: ReadinessConfig,
) -> ReadinessReport {
    let (root, expectations) = (mail_root.clone(), config.services.clone());
    let services = tokio::task::spawn_blocking(move || api::services::probe(&root, &expectations))
        .await
        .unwrap_or_else(|error| Some(Err(anyhow::anyhow!("service probe failed: {error}"))));
    let queue = tokio::task::spawn_blocking(move || probe_queue(&mail_root))
        .await
        .unwrap_or_else(|error| Err(anyhow::anyhow!("queue probe task failed: {error}")));
    let database = if let Some(db_path) = db_path {
        tokio::task::spawn_blocking(move || probe_database(Path::new(&db_path)))
            .await
            .unwrap_or_else(|error| Err(anyhow::anyhow!("database probe task failed: {error}")))
            .into()
    } else {
        None
    };
    let certificates = probe_certificates(
        config.tls_cert.as_deref(),
        config.tls_key.as_deref(),
        &config.tls_policy,
    );
    let dns = if config.check_dns {
        Some(
            timeout(
                Duration::from_secs(2),
                rmail_common::mail_auth::dns_health_check(),
            )
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("DNS probe timed out"))),
        )
    } else {
        None
    };
    let clamav = if config.security.clamav_enabled {
        Some(rmail_common::checkup::reach_clamav(&config.security.clamav_endpoint).await)
    } else {
        None
    };
    let rspamd = if config.security.rspamd_enabled {
        Some(rmail_common::checkup::reach_rspamd(&config.security.rspamd_url).await)
    } else {
        None
    };

    let mut checks = BTreeMap::new();
    checks.insert("queue".to_string(), ProbeResult::from_result(queue));
    checks.insert(
        "database".to_string(),
        database.map_or_else(ProbeResult::skipped, ProbeResult::from_result),
    );
    checks.insert(
        "certificates".to_string(),
        ProbeResult::from_result(certificates),
    );
    checks.insert(
        "dns".to_string(),
        dns.map_or_else(ProbeResult::skipped, ProbeResult::from_result),
    );
    checks.insert(
        "services".to_string(),
        services.map_or_else(ProbeResult::skipped, ProbeResult::from_result),
    );
    checks.insert(
        "clamav".to_string(),
        clamav.map_or_else(ProbeResult::skipped, ProbeResult::from_result),
    );
    checks.insert(
        "rspamd".to_string(),
        rspamd.map_or_else(ProbeResult::skipped, ProbeResult::from_result),
    );
    ReadinessReport {
        ready: checks.values().all(|probe| probe.status != "error"),
        checks,
    }
}

fn probe_queue(mail_root: &Path) -> Result<()> {
    let directory = mail_root.join("outbound").join("maildrop").join("tmp");
    std::fs::create_dir_all(&directory).context("creating outbound queue directories")?;
    let path = directory.join(format!(
        ".readiness-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .context("creating queue readiness probe")?;
        file.write_all(b"ready")?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&path);
    result
}

fn probe_database(path: &Path) -> Result<()> {
    let connection = rmail_common::sqlite_pool::connection(path)?;
    connection.query_row("SELECT 1", [], |_| Ok(()))?;
    Ok(())
}

fn probe_certificates(
    cert: Option<&str>,
    key: Option<&str>,
    policy: &rmail_common::config::TlsPolicy,
) -> Result<()> {
    match (cert, key) {
        (None, None) => Ok(()),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("TLS certificate and key must both be configured")
        }
        (Some(cert), Some(key)) => {
            let material = rmail_common::tls::load_server_tls_material(
                cert,
                key,
                policy.ocsp_response.as_deref(),
            )?;
            rmail_common::tls::build_server_config(material, policy)?;
            Ok(())
        }
    }
}

#[derive(Serialize)]
struct DomainSummary {
    domain: String,
    accounts: usize,
    messages: usize,
    unseen: usize,
}

#[derive(Serialize)]
struct MailboxLoadSummary {
    address: String,
    messages: usize,
    unseen: usize,
    folders: usize,
}

#[derive(Deserialize)]
struct AccountRequest {
    address: String,
    password: Option<String>,
    password_hash: Option<String>,
    /// Storage quota in MiB. Zero removes the limit; absent keeps it.
    quota_mib: Option<u64>,
    /// With a new password: leave the mailbox's app passwords working. By
    /// default they stop, as whoever knew the old password may have made some.
    #[serde(default)]
    keep_app_passwords: bool,
}

/// Whether a request creates a mailbox or changes one. Each refuses the
/// other's case, so creating never resets an existing user's password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountWrite {
    Create,
    Update,
}

/// `Create` named an address that already has a mailbox.
#[derive(Debug)]
struct MailboxExists(String);

impl std::fmt::Display for MailboxExists {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} already has a mailbox", self.0)
    }
}

impl std::error::Error for MailboxExists {}

#[derive(Deserialize)]
struct AccountDeleteRequest {
    address: String,
}

#[derive(Deserialize)]
struct AliasRequest {
    address: String,
    targets: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct CatchallRequest {
    domain: String,
    target: Option<String>,
}

fn admin_app_html() -> &'static str {
    r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>rMail Admin</title>
  <style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#1d252c}code{background:#eef2f3;padding:.1rem .3rem;border-radius:4px}</style>
</head>
<body>
  <div id="root">
    <h1>rMail Admin</h1>
    <p>The admin console frontend is not installed. Build it with
    <code>cd crates/webui/frontend &amp;&amp; bun install &amp;&amp; bun run build</code>
    or set <code>RMAIL_WEB_STATIC_DIR</code> to the built <code>dist</code> directory.</p>
    <p>The JSON API under <code>/api/</code> and <code>/metrics</code> remain available.</p>
  </div>
</body>
</html>"##
}

fn admin_static_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(dir) = std::env::var("RMAIL_WEB_STATIC_DIR") {
        dirs.push(PathBuf::from(dir));
    }
    dirs.push(PathBuf::from("/usr/share/rmail/admin"));
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("crates/webui/frontend/dist"));
    }
    dirs
}

/// The admin console from the first directory that has it installed.
fn admin_static(path: &str, headers: &axum::http::HeaderMap) -> Option<axum::response::Response> {
    admin_static_dirs()
        .iter()
        .find_map(|dir| rmail_common::static_files::serve(dir, path, headers))
}

fn scan_maildirs_sync(mail_root: &std::path::Path) -> Result<Stats> {
    let mut mailbox_count = 0usize;
    let mut total_messages = 0usize;
    if !mail_root.exists() || !mail_root.is_dir() {
        return Ok(Stats {
            mailboxes: 0,
            total_messages: 0,
            delivered_count: 0,
            outbound_pending: 0,
        });
    }
    for domain_entry in std::fs::read_dir(mail_root)? {
        let domain_entry = domain_entry?;
        if !domain_entry.file_type()?.is_dir() {
            continue;
        }
        let domain_path = domain_entry.path();
        for local_entry in std::fs::read_dir(domain_path)? {
            let local_entry = local_entry?;
            if !local_entry.file_type()?.is_dir() {
                continue;
            }
            let maildir_path = local_entry.path().join("Maildir");
            if !maildir_path.exists() {
                continue;
            }
            mailbox_count += 1;
            for dname in ["new", "cur"] {
                let dirpath = maildir_path.join(dname);
                if dirpath.exists() && dirpath.is_dir() {
                    for entry in std::fs::read_dir(&dirpath)? {
                        let e = entry?;
                        if e.file_type()?.is_file() {
                            total_messages += 1;
                        }
                    }
                }
            }
        }
    }
    Ok(Stats {
        mailboxes: mailbox_count,
        total_messages,
        delivered_count: 0,
        outbound_pending: count_queue_entries_sync(mail_root)?,
    })
}

/// Removals that were cut off, by a crash or a full disk. This can wait for an
/// account that is in use.
fn finish_removals(db: &Path, mail_root: &Path) {
    match rmail_common::accounts::finish_removals(db, mail_root) {
        Ok(removals) => {
            for (address, removal) in removals {
                match removal {
                    Ok(removed) => web_log!("info", "account_removal_finished", {
                        "address": address,
                        "kept_at": removed.kept_at.map(|path| path.display().to_string()),
                    }),
                    Err(error) => web_log!("error", "account_removal_unfinished", {
                        "address": address,
                        "error": format!("{error:#}"),
                    }),
                }
            }
        }
        Err(error) => {
            web_log!("error", "account_removals_unread", { "error": format!("{error:#}") })
        }
    }
}

fn split_address(address: &str) -> Option<(&str, &str)> {
    let (local, domain) = address.split_once('@')?;
    if local.is_empty() || domain.is_empty() {
        None
    } else {
        Some((local, domain))
    }
}

/// An address in canonical form, with the case of its local part: another
/// server's may need it, and one that is stored here is found without.
fn normalize_address(address: &str) -> Result<String> {
    let address = rmail_common::domain::canonicalize_mailbox_address(address.trim())
        .map_err(|_| anyhow::anyhow!("invalid mailbox address"))?;
    let Some((local, domain)) = split_address(&address) else {
        anyhow::bail!("invalid mailbox address");
    };
    if local.contains('/') || domain.contains('/') || local.contains('\\') || domain.contains('\\')
    {
        anyhow::bail!("invalid mailbox address");
    }
    Ok(address)
}

fn password_material(
    password: Option<&str>,
    password_hash: Option<&str>,
) -> Result<(Option<String>, Option<String>)> {
    if let Some(hash) = password_hash {
        return Ok((Some(hash.to_string()), None));
    }
    let Some(password) = password else {
        return Ok((None, None));
    };
    let mut rng = OsRng;
    let salt = SaltString::generate(&mut rng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .to_string();
    // SASLprep rejects some passwords (e.g. control characters); those can
    // still log in with PLAIN/LOGIN but get no SCRAM verifier.
    let scram = rmail_common::auth::create_scram_verifier(password, 4096).ok();
    Ok((Some(hash), scram))
}

fn account_summaries_sync(
    mail_root: &std::path::Path,
    db_path: Option<&str>,
) -> Result<Vec<AccountSummary>> {
    let mut accounts = Vec::new();
    let app_password_counts = db_path
        .and_then(|db| rmail_common::two_factor::app_password_counts(Path::new(db)).ok())
        .unwrap_or_default();
    let resources: std::collections::HashMap<String, &'static str> = db_path
        .and_then(|db| rmail_common::resources::list(Path::new(db), None).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(address, kind)| (address, kind.as_str()))
        .collect();
    let approvers: std::collections::HashMap<String, String> = db_path
        .and_then(|db| rmail_common::resources::approvers(Path::new(db)).ok())
        .unwrap_or_default()
        .into_iter()
        .collect();
    if let Some(db_path) = db_path {
        for mailbox in rmail_common::db::list_mailboxes(db_path)? {
            let mut folders = 0usize;
            let mut messages = 0usize;
            let mut unseen = 0usize;
            let mut used_bytes = 0u64;
            let legal_hold = split_address(&mailbox.address).is_some_and(|(local, domain)| {
                rmail_common::imap_state::account_maildir(mail_root, domain, local).exists()
                    && rmail_common::imap_state::legal_hold(mail_root, domain, local)
                        .unwrap_or(false)
            });
            if let Some((local, domain)) = split_address(&mailbox.address)
                && let Ok(summaries) =
                    rmail_common::imap_state::list_folder_summaries(mail_root, domain, local)
            {
                folders = summaries.len();
                messages = summaries.iter().map(|summary| summary.messages).sum();
                unseen = summaries.iter().map(|summary| summary.unseen).sum();
                used_bytes = summaries.iter().map(|summary| summary.size).sum();
            }
            let app_passwords = app_password_counts
                .get(&mailbox.address)
                .copied()
                .unwrap_or(0);
            accounts.push(AccountSummary {
                two_factor: mailbox.two_factor.is_some(),
                resource: resources.get(&mailbox.address).copied(),
                approver: approvers.get(&mailbox.address).cloned(),
                app_passwords,
                legal_hold,
                address: mailbox.address,
                auth: if mailbox.scram.is_some() {
                    "SCRAM".to_string()
                } else if mailbox.password_hash.is_some() {
                    "Password".to_string()
                } else {
                    "Unset".to_string()
                },
                folders,
                messages,
                unseen,
                used_bytes,
                quota_bytes: mailbox.quota_bytes,
            });
        }
    }
    accounts.sort_by(|a, b| a.address.cmp(&b.address));
    Ok(accounts)
}

fn routing_summary_sync(db_path: Option<&str>) -> Result<RoutingSummary> {
    let Some(db_path) = db_path else {
        return Ok(RoutingSummary {
            aliases: Vec::new(),
            catchalls: Vec::new(),
            routes: Vec::new(),
        });
    };
    Ok(RoutingSummary {
        aliases: rmail_common::db::list_aliases(db_path)?
            .into_iter()
            .map(|(address, targets)| AliasSummary { address, targets })
            .collect(),
        catchalls: rmail_common::db::list_catchalls(db_path)?
            .into_iter()
            .map(|(domain, target)| CatchallSummary { domain, target })
            .collect(),
        routes: rmail_common::transport::list_routes(std::path::Path::new(db_path))?,
    })
}

fn write_account_sync(
    mail_root: &std::path::Path,
    db_path: &str,
    req: AccountRequest,
    write: AccountWrite,
) -> Result<()> {
    let address = normalize_address(&req.address)?;
    let address = match write {
        AccountWrite::Create => address.to_ascii_lowercase(),
        // Its directory is called as it is stored.
        AccountWrite::Update => rmail_common::db::mailbox_address(db_path, &address)?
            .ok_or_else(|| anyhow::anyhow!("mailbox {address} does not exist"))?,
    };
    let (local, domain) = split_address(&address).expect("validated address");
    let quota_bytes = match req.quota_mib {
        None => None,
        Some(0) => Some(None),
        Some(quota_mib) => Some(Some(
            quota_mib
                .checked_mul(1024 * 1024)
                .filter(|bytes| i64::try_from(*bytes).is_ok())
                .ok_or_else(|| anyhow::anyhow!("quota is too large"))?,
        )),
    };
    let password = req
        .password
        .as_deref()
        .filter(|password| !password.is_empty());
    let (password_hash, scram) = password_material(password, req.password_hash.as_deref())?;
    let password = rmail_common::db::StoredPassword {
        password_hash,
        scram,
    };
    let new_password = password.password_hash.is_some();
    let maildir_path = mail_root.join(domain).join(local).join("Maildir");
    let entry = match write {
        AccountWrite::Create => entries::mailbox_create(&address),
        AccountWrite::Update if new_password => {
            entries::mailbox_password(&address, req.keep_app_passwords)
        }
        AccountWrite::Update => entries::mailbox_quota(&address),
    };
    activity::change(Path::new(db_path), entry, || {
        match write {
            AccountWrite::Create => {
                if !rmail_common::db::create_mailbox(
                    db_path,
                    &address,
                    &password,
                    &maildir_path.to_string_lossy(),
                    quota_bytes.flatten(),
                )? {
                    return Err(MailboxExists(address.clone()).into());
                }
            }
            AccountWrite::Update => {
                let change = rmail_common::db::MailboxChange {
                    password: password.password_hash.is_some().then_some(password),
                    quota_bytes,
                };
                if !rmail_common::db::update_mailbox(db_path, &address, &change)? {
                    anyhow::bail!("mailbox {address} does not exist");
                }
            }
        }
        rmail_common::maildir::ensure_maildir(&maildir_path)?;
        if write == AccountWrite::Update && new_password && !req.keep_app_passwords {
            // After the change, so that the old password cannot make another.
            rmail_common::accounts::revoke_access(Path::new(db_path), mail_root, &address)?;
        }
        if let Some(quota_bytes) = quota_bytes {
            rmail_common::imap_state::set_storage_quota(mail_root, domain, local, quota_bytes)?;
        }
        Ok(())
    })
}

fn delete_account_sync(
    mail_root: &Path,
    db_path: &str,
    req: AccountDeleteRequest,
) -> Result<rmail_common::accounts::Removed> {
    let address = normalize_address(&req.address)?;
    let db = Path::new(db_path);
    activity::change(db, entries::mailbox_delete(&address), || {
        rmail_common::accounts::remove(db, mail_root, &address)
    })
}

fn upsert_alias_sync(db_path: &str, req: AliasRequest) -> Result<()> {
    let address = normalize_address(&req.address)?;
    let targets = req.targets.unwrap_or_default();
    let entry = entries::alias(&address, targets.is_empty());
    activity::change(Path::new(db_path), entry, || {
        if targets.is_empty() {
            rmail_common::db::remove_alias(db_path, &address)
        } else {
            let refs = targets.iter().map(String::as_str).collect::<Vec<_>>();
            rmail_common::db::add_alias(db_path, &address, &refs)
        }
    })
}

fn upsert_catchall_sync(db_path: &str, req: CatchallRequest) -> Result<()> {
    let domain = req.domain.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.contains('/') || domain.contains('\\') {
        anyhow::bail!("invalid domain");
    }
    let target = req.target.as_deref().map(normalize_address).transpose()?;
    let entry = entries::catch_all(&domain, target.is_none());
    activity::change(Path::new(db_path), entry, || match &target {
        Some(target) => rmail_common::db::set_catchall(db_path, &domain, target),
        None => rmail_common::db::remove_catchall(db_path, &domain),
    })
}

fn count_queue_entries_sync(root: &std::path::Path) -> Result<usize> {
    let queue_dir = root.join("outbound").join("maildrop").join("queue");
    if !queue_dir.exists() {
        return Ok(0);
    }
    let mut count = 0usize;
    for entry in std::fs::read_dir(queue_dir)? {
        let ent = entry?;
        if ent.file_type()?.is_file()
            && ent.path().extension().and_then(|s| s.to_str()) == Some("eml")
        {
            count += 1;
        }
    }
    Ok(count)
}

fn count_eml_files(dir: &std::path::Path) -> Result<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut count = 0usize;
    for entry in std::fs::read_dir(dir)? {
        let ent = entry?;
        if ent.file_type()?.is_file()
            && ent.path().extension().and_then(|s| s.to_str()) == Some("eml")
        {
            count += 1;
        }
    }
    Ok(count)
}

fn queue_summary_sync(root: &Path) -> Result<QueueSummary> {
    let count = |spool: Spool| count_eml_files(&spool.dir(root));
    Ok(QueueSummary {
        queued: count(Spool::Queue)?,
        inflight: count(Spool::Inflight)?,
        sent: count(Spool::Sent)?,
        failed: count(Spool::Failed)?,
    })
}

fn overview_summary_sync(
    mail_root: &std::path::Path,
    db_path: Option<&str>,
) -> Result<OverviewSummary> {
    let accounts = account_summaries_sync(mail_root, db_path)?;
    let routing = routing_summary_sync(db_path)?;
    let queue = queue_summary_sync(mail_root)?;

    let mut domains = HashMap::<String, DomainSummary>::new();
    for account in &accounts {
        if let Some((_, domain)) = split_address(&account.address) {
            let entry = domains.entry(domain.to_string()).or_insert(DomainSummary {
                domain: domain.to_string(),
                accounts: 0,
                messages: 0,
                unseen: 0,
            });
            entry.accounts += 1;
            entry.messages += account.messages;
            entry.unseen += account.unseen;
        }
    }

    let mut domains = domains.into_values().collect::<Vec<_>>();
    domains.sort_by(|a, b| {
        b.messages
            .cmp(&a.messages)
            .then_with(|| b.accounts.cmp(&a.accounts))
            .then_with(|| a.domain.cmp(&b.domain))
    });

    let mut top_mailboxes = accounts
        .iter()
        .map(|account| MailboxLoadSummary {
            address: account.address.clone(),
            messages: account.messages,
            unseen: account.unseen,
            folders: account.folders,
        })
        .collect::<Vec<_>>();
    top_mailboxes.sort_by(|a, b| {
        b.messages
            .cmp(&a.messages)
            .then_with(|| b.unseen.cmp(&a.unseen))
            .then_with(|| a.address.cmp(&b.address))
    });
    top_mailboxes.truncate(8);

    let near_quota = accounts
        .iter()
        .filter(|account| {
            account.quota_bytes.is_some_and(|quota| {
                quota > 0
                    && account.used_bytes.saturating_mul(100)
                        >= quota.saturating_mul(rmail_common::checkup::QUOTA_WARNING_PERCENT)
            })
        })
        .count();

    Ok(OverviewSummary {
        used_bytes: accounts.iter().map(|account| account.used_bytes).sum(),
        near_quota,
        accounts: accounts.len(),
        folders: accounts.iter().map(|account| account.folders).sum(),
        total_messages: accounts.iter().map(|account| account.messages).sum(),
        unseen_messages: accounts.iter().map(|account| account.unseen).sum(),
        aliases: routing.aliases.len(),
        catchalls: routing.catchalls.len(),
        domains,
        top_mailboxes,
        queue,
    })
}

/// Serve one admin connection. Kept as a free function for tests.
#[cfg(test)]
async fn handle_connection<S>(
    stream: S,
    peer: String,
    mail_root: PathBuf,
    admin: Option<(String, String)>,
    db_path: Option<String>,
    readiness: ReadinessConfig,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let state = api::AdminState::new(mail_root, db_path, admin, readiness);
    api::serve(stream, peer, Arc::new(state)).await;
}

fn readiness_from_config(cfg: &Config) -> ReadinessConfig {
    ReadinessConfig {
        tls_cert: cfg.global.tls_cert.clone(),
        tls_key: cfg.global.tls_key.clone(),
        tls_policy: cfg.global.tls.clone(),
        security: cfg.security.clone(),
        services: api::services::Expectations::from_config(cfg),
        check_dns: true,
    }
}

async fn metrics_text(mail_root: &Path) -> String {
    // Aggregate process-local snapshots with one bounded component label.
    let mut metrics_text = String::new();
    let mut have_metadata = false;
    for component in ["smtpd", "outbound", "imapd", "web"] {
        let Ok(snapshot) = tokio::fs::read_to_string(
            rmail_common::runtime::prometheus_snapshot_path(mail_root, component),
        )
        .await
        else {
            continue;
        };
        let labeled = rmail_common::metrics::add_component_label(&snapshot, component);
        for line in labeled.lines() {
            if !line.starts_with('#') || !have_metadata {
                metrics_text.push_str(line);
                metrics_text.push('\n');
            }
        }
        have_metadata = true;
    }
    if metrics_text.is_empty() {
        metrics_text = rmail_common::metrics::add_component_label(
            &rmail_common::metrics::gather_prometheus(),
            "web",
        );
    }
    let root = mail_root.to_path_buf();
    match tokio::task::spawn_blocking(move || count_queue_entries_sync(&root)).await {
        Ok(Ok(pending)) => {
            metrics_text
                .push_str("# HELP rmail_outbound_pending Number of pending outbound messages\n");
            metrics_text.push_str("# TYPE rmail_outbound_pending gauge\n");
            metrics_text.push_str(&format!("rmail_outbound_pending {pending}\n"));
        }
        Ok(Err(error)) => {
            web_log!("error", "queue_metrics_failed", { "error": error.to_string() });
        }
        Err(error) => {
            web_log!("error", "queue_metrics_failed", { "error": error.to_string() });
        }
    }
    metrics_text
}

fn dmarc_summary_sync(db_path: &str) -> Result<Vec<serde_json::Value>> {
    let mut out = Vec::new();
    for domain in rmail_common::db::get_unreported_dmarc_domains(db_path)? {
        let events = rmail_common::db::fetch_unreported_dmarc_events_for_domain(db_path, &domain)?;
        out.push(json!({"domain": domain, "events": events.len()}));
    }
    Ok(out)
}

fn settings_view_sync(db_path: &str) -> Result<serde_json::Value> {
    let conn = rmail_common::settings::open(db_path)?;
    let mut view = serde_json::to_value(rmail_common::settings::describe(&conn)?)?;
    view["restart_available"] = json!(rmail_common::restart::helper_installed());
    Ok(view)
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    rmail_common::runtime::survive_hangup()?;
    rmail_common::logfile::record_exit(run().await)
}

async fn run() -> Result<()> {
    let cfg_path =
        std::env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
    let cfg = Config::load(&cfg_path).with_context(|| format!("loading {cfg_path}"))?;
    rmail_common::runtime::set_log_level(cfg.global.log_level.as_deref());
    let mail_root = PathBuf::from(&cfg.global.mail_root);
    rmail_common::logfile::open(&mail_root, "web")?;
    if let Err(error) = rmail_common::settings::record_service_start(&cfg, "web") {
        web_log!("warn", "service_state_failed", { "error": format!("{error:#}") });
    }
    let _metrics_task = rmail_common::metrics::spawn_prometheus_snapshot_task(&mail_root, "web")?;
    let bind_addrs = cfg.global.admin_listeners();
    let tls = rmail_common::tls::web_tls_channel(&cfg.global, "web admin")?;
    let tls_active = tls.1.borrow().is_some();

    let mut state = api::AdminState::new(
        mail_root.clone(),
        Some(cfg.global.db_path.clone()),
        cfg.global
            .web_admin_user
            .clone()
            .zip(cfg.global.web_admin_password_hash.clone()),
        readiness_from_config(&cfg),
    );
    state.config_path = Some(cfg_path.clone());
    state.http_redirect_url = cfg
        .global
        .http_redirect_url
        .clone()
        .filter(|url| !url.trim().is_empty());
    state.secure_cookies = tls_active || cfg.global.tls.web_http_only;
    // A persistent key keeps admins signed in across restarts.
    let mut conn = rmail_common::settings::open(&cfg.global.db_path)?;
    state.session_key =
        rmail_common::settings::internal_secret(&mut conn, "admin_session_key")?.into_bytes();
    state.setup_hosts = cfg
        .global
        .hostname
        .iter()
        .chain(&cfg.acme.domains)
        .cloned()
        .collect();
    // Without credentials the console only offers to create them, with the
    // code logged here. Never allow that remotely, where it would travel
    // over a connection nobody has vouched for yet.
    let has_credentials =
        cfg.global.web_admin_user.is_some() && cfg.global.web_admin_password_hash.is_some();
    if !has_credentials {
        let exposed = bind_addrs
            .iter()
            .filter(|address| !rmail_common::http::is_loopback_bind(address))
            .cloned()
            .collect::<Vec<_>>();
        if !exposed.is_empty() {
            anyhow::bail!(
                "refusing to serve the admin console on {} without admin credentials; \
                 run `rmail_ctl admin-password` or bind it to 127.0.0.1 and complete setup in the browser",
                exposed.join(", ")
            );
        }
    }
    if let Some(code) = rmail_common::admin_setup::start(&mut conn)? {
        web_log!("warn", "admin_setup_mode", { "setup_code": code, "reason": "no admin account exists; open the console on this machine and enter the setup code (also shown by `rmail_ctl setup-code`)" });
    }
    // What the console sends is signed like all other mail.
    rmail_common::dkim::use_database(&cfg.global.db_path);
    if let Some(db) = &state.db_path
        && let Err(error) = rmail_common::checkup::guide::start(Path::new(db))
    {
        web_log!("warn", "setup_guide_not_prepared", { "error": format!("{error:#}") });
    }
    if let Some(db) = &state.db_path {
        let (db, mail_root) = (PathBuf::from(db), state.mail_root.clone());
        std::thread::spawn(move || finish_removals(&db, &mail_root));
    }
    let state = Arc::new(state);
    let app = api::router(state.clone());
    let http_app = api::certificates::http_router(state.clone());
    api::certificates::spawn_renewal_task(cfg_path.clone());
    api::dnscheck::spawn_check_task(state.clone());
    api::alerts::spawn_task(state.clone());
    api::activity_log::spawn_task(cfg.global.db_path.clone());

    rmail_common::tls::spawn_web_tls_reloader(
        tls.0.clone(),
        cfg.global.tls_cert.clone(),
        cfg.global.tls_key.clone(),
        cfg.global.tls.clone(),
        "web admin",
    );
    let listener_config = cfg.global.tcp_listener.clone();
    let shutdown = GracefulShutdown::new();
    let server = rmail_common::http::HttpServer::new("web", &cfg.security, shutdown.clone())?;
    let mut listeners = JoinSet::new();
    for addr in bind_addrs {
        let listener = bind_tcp_listener_with_config(&addr, &listener_config)?;
        web_log!("info", "listener_started", { "address": addr, "tls_configured": tls_active });
        listeners.spawn(
            server
                .clone()
                .listen(addr, listener, app.clone(), tls.1.clone()),
        );
    }
    // Plain HTTP (port 80): ACME challenges and a redirect to HTTPS.
    let (_, no_tls) = tokio::sync::watch::channel(None);
    for addr in cfg.global.http_listeners() {
        let listener = bind_tcp_listener_with_config(&addr, &listener_config)
            .with_context(|| format!("binding the plain HTTP listener {addr}"))?;
        web_log!("info", "http_listener_started", { "address": addr });
        listeners.spawn(
            server
                .clone()
                .listen(addr, listener, http_app.clone(), no_tls.clone()),
        );
    }
    rmail_common::heartbeat::spawn(&mail_root, "web");
    rmail_common::runtime::wait_for_shutdown_signal().await?;
    web_log!("info", "shutdown_requested", { "active_requests": shutdown.active_sessions() });
    state.checkup.stop();
    shutdown.request();
    while let Some(result) = listeners.join_next().await {
        if let Err(error) = result {
            web_log!("error", "shutdown_listener_join_failed", { "error": error.to_string() });
        }
    }
    if !shutdown.wait_for_sessions(Duration::from_secs(30)).await {
        web_log!("warn", "shutdown_drain_timed_out", { "active_requests": shutdown.active_sessions() });
    }
    // What administrators did last belongs in the history of the messages.
    if !rmail_common::tracking::finish_notes(Duration::from_secs(10)) {
        web_log!("warn", "history_not_written", {});
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmail_common::outbound::{QueueControl, control_path_for_eml};
    use std::fs;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    mod activity;

    /// The admin account of tests that are not about signing in; their
    /// requests are sent as this admin.
    fn test_admin() -> Option<(String, String)> {
        Some(("admin".into(), "plain:test".into()))
    }

    fn as_test_admin(request: String) -> String {
        if request.contains("\r\nAuthorization:") || request.contains("\r\nCookie:") {
            return request;
        }
        let basic = base64::Engine::encode(&base64::prelude::BASE64_STANDARD, "admin:test");
        request.replacen("\r\n", &format!("\r\nAuthorization: Basic {basic}\r\n"), 1)
    }

    async fn send_request(mail_root: PathBuf, request: String) -> String {
        send_request_with_db(mail_root, request, None).await
    }

    async fn send_request_with_db(
        mail_root: PathBuf,
        request: String,
        db_path: Option<String>,
    ) -> String {
        send_request_with_readiness(mail_root, request, db_path, ReadinessConfig::default()).await
    }

    async fn send_request_with_readiness(
        mail_root: PathBuf,
        request: String,
        db_path: Option<String>,
        readiness: ReadinessConfig,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_connection(
                stream,
                "test-client".to_string(),
                mail_root,
                test_admin(),
                db_path,
                readiness,
            )
            .await;
        });

        let request = as_test_admin(request);
        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        client.shutdown().await.expect("shutdown");

        let mut response = String::new();
        client
            .read_to_string(&mut response)
            .await
            .expect("read response");
        server.await.expect("server");
        response
    }

    #[tokio::test]
    async fn liveness_and_readiness_have_distinct_semantics() {
        let td = tempdir().expect("tempdir");
        let health = send_request(
            td.path().to_path_buf(),
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");

        let db_path = td.path().join("rmail.sqlite");
        rmail_common::db::init_db(&db_path).unwrap();
        let ready = send_request_with_db(
            td.path().to_path_buf(),
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
            Some(db_path.to_string_lossy().into_owned()),
        )
        .await;
        assert!(ready.starts_with("HTTP/1.1 200 OK"), "{ready}");
        assert!(ready.contains("\"ready\":true"), "{ready}");
        assert!(
            ready.contains("\"database\":{\"status\":\"ok\"}"),
            "{ready}"
        );
        assert!(ready.contains("\"queue\":{\"status\":\"ok\"}"), "{ready}");
        assert!(ready.contains("\"checks\":"), "{ready}");
        assert!(!ready.contains("\"components\":"), "{ready}");
    }

    #[tokio::test]
    async fn readiness_reports_dependency_failures_with_service_unavailable() {
        let td = tempdir().expect("tempdir");
        let readiness = ReadinessConfig {
            tls_cert: Some(td.path().join("missing.pem").to_string_lossy().into_owned()),
            tls_key: None,
            ..ReadinessConfig::default()
        };
        let response = send_request_with_readiness(
            td.path().to_path_buf(),
            "GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
            None,
            readiness,
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{response}"
        );
        assert!(response.contains("\"ready\":false"), "{response}");
        assert!(
            response.contains("\"certificates\":{\"status\":\"error\""),
            "{response}"
        );
    }

    /// A heartbeat file of a service that stopped: from an earlier boot.
    fn stopped_heartbeat(mail_root: &Path, service: &str) {
        rmail_common::heartbeat::beat(mail_root, service).unwrap();
        let path = mail_root.join(format!("run/heartbeat/{service}.json"));
        let mut beat: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        beat["boot"] = json!("an earlier boot");
        fs::write(&path, beat.to_string()).unwrap();
    }

    #[tokio::test]
    async fn readiness_and_the_service_list_report_a_stopped_service() {
        let td = tempdir().unwrap();
        let root = td.path().to_path_buf();
        let db_path = root.join("rmail.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let config_file = root.join("config.toml");
        fs::write(
            &config_file,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db_path:?}\n"),
        )
        .unwrap();
        let config = Config::load(config_file.to_str().unwrap()).unwrap();
        let mut readiness = readiness_from_config(&config);
        readiness.check_dns = false;
        let get = |path: &str| {
            send_request_with_readiness(
                root.clone(),
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
                Some(db_path.to_string_lossy().into_owned()),
                readiness.clone(),
            )
        };

        // Nothing was ever started: a fresh install is not an outage.
        let ready = get("/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
        assert!(ready.contains("\"services\":{\"status\":\"skipped\"}"));

        rmail_common::heartbeat::beat(&root, "smtpd").unwrap();
        let ready = get("/readyz").await;
        assert!(
            ready.contains("\"services\":{\"status\":\"ok\"}"),
            "{ready}"
        );

        // The classifier is optional, so it never makes the server unready.
        stopped_heartbeat(&root, "classifier");
        let ready = get("/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");

        stopped_heartbeat(&root, "imapd");
        rmail_common::settings::record_service_start(&config, "outbound").unwrap();
        let ready = get("/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 503"), "{ready}");
        assert!(ready.contains("not running: imapd\""), "{ready}");

        let list = get("/api/services").await;
        let list: serde_json::Value =
            serde_json::from_str(list.split_once("\r\n\r\n").unwrap().1).unwrap();
        let states = list
            .as_array()
            .unwrap()
            .iter()
            .map(|service| {
                (
                    service["service"].as_str().unwrap(),
                    service["status"].as_str().unwrap(),
                    service["importance"].as_str().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            states,
            [
                ("smtpd", "running", "required"),
                ("imapd", "stopped", "required"),
                ("outbound", "unknown", "required"),
                ("web", "running", "required"),
                ("webmail", "never_started", "required"),
                ("classifier", "stopped", "unused"),
            ]
        );

        // Not needed on this server: no longer part of its health.
        readiness.services.required = vec!["smtpd".to_string()];
        let ready = send_request_with_readiness(
            root.clone(),
            "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
            None,
            readiness.clone(),
        )
        .await;
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    }

    #[tokio::test]
    async fn scanner_readiness_probes_enabled_services() {
        let clamav = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clamav_address = clamav.local_addr().unwrap();
        let clamav_task = tokio::spawn(async move {
            let _ = clamav.accept().await.unwrap();
        });
        assert!(
            rmail_common::checkup::reach_clamav(&format!("tcp:{clamav_address}"))
                .await
                .is_ok()
        );
        clamav_task.await.unwrap();

        let rspamd = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rspamd_address = rspamd.local_addr().unwrap();
        let rspamd_task = tokio::spawn(async move {
            let (mut stream, _) = rspamd.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(
            rmail_common::checkup::reach_rspamd(&format!("http://{rspamd_address}/checkv2"))
                .await
                .is_ok()
        );
        rspamd_task.await.unwrap();
    }

    #[tokio::test]
    async fn root_serves_modern_admin_console() {
        let td = tempdir().expect("tempdir");
        let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();

        let response = send_request(td.path().to_path_buf(), request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("rMail Admin"), "{response}");
        assert!(
            response.contains("id=\"root\"") || response.contains("Account Management"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn account_api_reports_db_mailboxes_and_maildir_state() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).expect("init db");
        rmail_common::db::add_mailbox(
            &db_path,
            "user@example.test",
            Some("plain:password"),
            None,
            None,
        )
        .expect("add mailbox");
        rmail_common::maildir::deliver(
            &mail_root,
            "example.test",
            "user",
            b"Subject: hello\r\n\r\nbody\r\n",
        )
        .expect("deliver");

        let request = "GET /api/accounts HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let response = send_request_with_db(
            mail_root,
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("\"address\":\"user@example.test\""),
            "{response}"
        );
        assert!(response.contains("\"messages\":1"), "{response}");
        assert!(response.contains("\"unseen\":1"), "{response}");
    }

    #[tokio::test]
    async fn account_api_creates_and_deletes_mailboxes() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).expect("init db");

        let body = r#"{"address":"New@Example.Test","password":"secret","quota_mib":256}"#;
        let request = format!(
            "POST /api/accounts HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let response = send_request_with_db(
            mail_root.clone(),
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let mailbox = rmail_common::db::get_mailbox(&db_path, "new@example.test")
            .unwrap()
            .expect("mailbox");
        assert_eq!(mailbox.quota_bytes, Some(256 * 1024 * 1024));
        assert_eq!(
            rmail_common::imap_state::storage_quota(mail_root.as_path(), "example.test", "new")
                .unwrap(),
            (0, Some(256 * 1024 * 1024))
        );
        assert!(mail_root.join("example.test/new/Maildir").is_dir());

        let body = r#"{"address":"new@example.test"}"#;
        let request = format!(
            "DELETE /api/accounts HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let response = send_request_with_db(
            mail_root,
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            rmail_common::db::get_mailbox(&db_path, "new@example.test")
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn dav_sharing_api_lists_and_revokes_grants() {
        use rmail_common::dav::{share, store};
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        for address in ["owner@example.test", "friend@example.test"] {
            rmail_common::db::add_mailbox(&db_path, address, Some("plain:x"), None, None).unwrap();
        }
        let calendar =
            share::own_collections(&mail_root, "owner@example.test", store::Kind::Calendar)
                .unwrap()
                .remove(0);
        share::set_access(
            &db_path,
            "owner@example.test",
            calendar.id,
            "friend@example.test",
            Some(share::Access::Read),
        )
        .unwrap();
        let db = Some(db_path.to_string_lossy().to_string());

        let request = "GET /api/dav-sharing HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let listed = send_request_with_db(mail_root.clone(), request, db.clone()).await;
        assert!(listed.starts_with("HTTP/1.1 200 OK"), "{listed}");
        assert!(listed.contains("\"kind\":\"calendar\""), "{listed}");
        assert!(listed.contains("\"name\":\"Calendar\""), "{listed}");
        assert!(listed.contains("\"access\":\"read\""), "{listed}");

        let body = format!(
            r#"{{"owner":"owner@example.test","collection_id":{},"grantee":"friend@example.test"}}"#,
            calendar.id
        );
        let delete = |body: &str| {
            format!(
                "DELETE /api/dav-sharing HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let revoked = send_request_with_db(mail_root.clone(), delete(&body), db.clone()).await;
        assert!(revoked.starts_with("HTTP/1.1 200 OK"), "{revoked}");
        assert!(share::all_grants(&db_path).unwrap().is_empty());
        let again = send_request_with_db(mail_root, delete(&body), db).await;
        assert!(again.starts_with("HTTP/1.1 400"), "{again}");
    }

    #[tokio::test]
    async fn routing_api_manages_aliases_and_catchalls() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).expect("init db");

        let alias =
            r#"{"address":"team@example.test","targets":["a@example.test","b@example.test"]}"#;
        let request = format!(
            "POST /api/routing/alias HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{}",
            alias.len(),
            alias
        );
        let response = send_request_with_db(
            mail_root.clone(),
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        let catchall = r#"{"domain":"example.test","target":"postmaster@example.test"}"#;
        let request = format!(
            "POST /api/routing/catchall HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{}",
            catchall.len(),
            catchall
        );
        let response = send_request_with_db(
            mail_root.clone(),
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        let request = "GET /api/routing HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let response = send_request_with_db(
            mail_root,
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("\"address\":\"team@example.test\""),
            "{response}"
        );
        assert!(
            response.contains("\"domain\":\"example.test\""),
            "{response}"
        );
        assert!(
            response.contains("\"target\":\"postmaster@example.test\""),
            "{response}"
        );
    }

    #[tokio::test]
    async fn overview_api_reports_domain_mailbox_and_queue_load() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).expect("init db");
        rmail_common::db::add_mailbox(
            &db_path,
            "alice@example.test",
            Some("plain:password"),
            None,
            None,
        )
        .expect("add alice");
        rmail_common::db::add_mailbox(
            &db_path,
            "bob@example.test",
            Some("plain:password"),
            None,
            None,
        )
        .expect("add bob");
        rmail_common::db::add_alias(
            &db_path,
            "team@example.test",
            &["alice@example.test", "bob@example.test"],
        )
        .expect("add alias");
        rmail_common::db::set_catchall(&db_path, "example.test", "alice@example.test")
            .expect("set catchall");
        // A quota smaller than one message puts alice over the warning line.
        rmail_common::db::set_mailbox_quota(&db_path, "alice@example.test", Some(16))
            .expect("set quota");
        rmail_common::maildir::deliver(
            &mail_root,
            "example.test",
            "alice",
            b"Subject: hello\r\n\r\nbody\r\n",
        )
        .expect("deliver alice");
        rmail_common::maildir::deliver(
            &mail_root,
            "example.test",
            "bob",
            b"Subject: hello\r\n\r\nbody\r\n",
        )
        .expect("deliver bob");
        let queue = mail_root.join("outbound/maildrop/queue");
        fs::create_dir_all(&queue).expect("queue dir");
        fs::write(queue.join("msg.eml"), b"body").expect("queue message");
        let request = "GET /api/overview HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let response = send_request_with_db(
            mail_root,
            request,
            Some(db_path.to_string_lossy().to_string()),
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"accounts\":2"), "{response}");
        assert!(response.contains("\"total_messages\":2"), "{response}");
        assert!(response.contains("\"unseen_messages\":2"), "{response}");
        assert!(response.contains("\"aliases\":1"), "{response}");
        assert!(response.contains("\"catchalls\":1"), "{response}");
        let body: serde_json::Value =
            serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(body["used_bytes"].as_u64().unwrap() > 0, "{response}");
        assert_eq!(body["near_quota"], 1, "{response}");
        assert!(
            response.contains("\"domain\":\"example.test\""),
            "{response}"
        );
        assert!(
            response.contains("\"address\":\"alice@example.test\"")
                || response.contains("\"address\":\"bob@example.test\""),
            "{response}"
        );
        assert!(response.contains("\"queued\":1"), "{response}");
    }

    #[tokio::test]
    async fn queue_summary_counts_all_spools() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().to_path_buf();
        for spool in [
            "outbound/maildrop/queue",
            "outbound/maildrop/inflight",
            "outbound/sent",
            "outbound/failed",
        ] {
            let dir = mail_root.join(spool);
            fs::create_dir_all(&dir).expect("spool dir");
            fs::write(dir.join("msg.eml"), b"body").expect("message");
        }

        let request = "GET /api/queue/summary HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let response = send_request(mail_root, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"queued\":1"), "{response}");
        assert!(response.contains("\"inflight\":1"), "{response}");
        assert!(response.contains("\"sent\":1"), "{response}");
        assert!(response.contains("\"failed\":1"), "{response}");
    }

    #[tokio::test]
    async fn queue_retry_returns_a_failed_message_with_its_sidecar() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().to_path_buf();
        let failed = mail_root.join("outbound").join("failed");
        fs::create_dir_all(&failed).expect("failed dir");

        let eml = failed.join("msg.eml");
        fs::write(&eml, b"X-RMail-Envelope-To: user@example.com\r\n\r\nbody").expect("write eml");
        let mut control = QueueControl::new(0);
        control.attempts = 3;
        control.next_try = Some(123);
        let sidecar = control_path_for_eml(&eml);
        fs::write(
            &sidecar,
            serde_json::to_string(&control).expect("control json"),
        )
        .expect("write sidecar");

        let body = r#"{"action":"retry","spool":"failed","names":["msg.eml"]}"#;
        let request = format!(
            "POST /api/queue/action HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );

        let response = send_request(mail_root.clone(), request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        let queued = mail_root
            .join("outbound")
            .join("maildrop")
            .join("queue")
            .join("msg.eml");
        let queued_sidecar = control_path_for_eml(&queued);
        assert!(queued.exists());
        assert!(queued_sidecar.exists());
        assert!(!eml.exists());
        assert!(!sidecar.exists());

        let updated: QueueControl =
            serde_json::from_str(&fs::read_to_string(queued_sidecar).expect("read sidecar"))
                .expect("parse sidecar");
        assert_eq!(updated.attempts, 0);
        assert_eq!(updated.next_try, None);
        // An expired message gets a new time to live, not one last attempt.
        assert!(updated.requeued_at.is_some());
    }

    #[tokio::test]
    async fn queue_actions_change_only_the_named_messages_in_the_named_spool() {
        let td = tempdir().expect("tempdir");
        let mail_root = td.path().to_path_buf();
        for spool in [Spool::Queue, Spool::Inflight, Spool::Sent, Spool::Failed] {
            let dir = spool.dir(&mail_root);
            fs::create_dir_all(&dir).unwrap();
            for name in ["17.eml", "170.eml"] {
                fs::write(
                    dir.join(name),
                    b"X-RMail-Envelope-To: user@example.com\r\n\r\nSubject: Hi\r\n\r\n",
                )
                .unwrap();
            }
        }
        let count = |spool: Spool| count_eml_files(&spool.dir(&mail_root)).unwrap();
        let act = |body: serde_json::Value| {
            send_request(
                mail_root.clone(),
                post("/api/queue/action", &body.to_string(), ""),
            )
        };

        // What the console used to send: a pattern over every spool.
        for body in [
            json!({"action": "delete", "pattern": "17"}),
            json!({"action": "delete", "spool": "failed", "pattern": "17"}),
            json!({"action": "retry", "names": ["17.eml"]}),
            json!({"action": "retry", "spool": "inflight", "names": ["17.eml"]}),
            json!({"action": "promote", "spool": "sent", "names": ["17.eml"]}),
        ] {
            let response = act(body).await;
            assert!(response.starts_with("HTTP/1.1 400"), "{response}");
        }
        for spool in [Spool::Queue, Spool::Inflight, Spool::Sent, Spool::Failed] {
            assert_eq!(count(spool), 2, "{spool:?}");
        }

        let response = act(json!({
            "action": "delete", "spool": "failed", "names": ["17.eml", "gone.eml"],
        }))
        .await;
        assert!(response.contains("\"affected\":1"), "{response}");
        assert!(
            response.contains("\"reason\":\"no longer in failed\""),
            "{response}"
        );
        assert_eq!(count(Spool::Failed), 1);
        for spool in [Spool::Queue, Spool::Inflight, Spool::Sent] {
            assert_eq!(count(spool), 2, "{spool:?}");
        }

        let get = |path: &str| {
            send_request(
                mail_root.clone(),
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            )
        };
        let page = get("/api/queue?spool=failed&domain=example.com").await;
        assert!(page.contains("\"subject\":\"Hi\""), "{page}");
        assert!(
            page.contains("\"recipient\":\"user@example.com\""),
            "{page}"
        );
        let names = get("/api/queue/names?spool=sent&recipient=user").await;
        assert!(
            names.contains(r#"{"names":["170.eml","17.eml"],"unreadable":0,"next":null}"#),
            "{names}"
        );
        let older = get("/api/queue/names?spool=sent&recipient=user&before=170.eml").await;
        assert!(older.contains(r#"{"names":["17.eml"],"#), "{older}");
        assert!(
            get("/api/queue?spool=dead")
                .await
                .starts_with("HTTP/1.1 400")
        );
    }

    #[tokio::test]
    async fn queue_action_get_is_method_not_allowed() {
        let td = tempdir().expect("tempdir");
        let request = "GET /api/queue/action HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();

        let response = send_request(td.path().to_path_buf(), request).await;
        assert!(
            response.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{response}"
        );
    }

    async fn send_to_state(state: Arc<api::AdminState>, peer: &str, request: String) -> String {
        let request = if state.file_admin == test_admin() {
            as_test_admin(request)
        } else {
            request
        };
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let peer = peer.to_string();
        let task = tokio::spawn(async move { api::serve(server, peer, state).await });
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        task.await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    fn hash(password: &str) -> String {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .unwrap()
            .to_string()
    }

    fn post(path: &str, body: &str, extra: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn cookie_from(response: &str) -> String {
        response
            .lines()
            .find_map(|line| line.strip_prefix("Set-Cookie: "))
            .and_then(|cookie| cookie.split(';').next())
            .expect("session cookie")
            .to_string()
    }

    #[tokio::test]
    async fn acme_challenge_rejects_path_traversal() {
        let td = tempdir().unwrap();
        let db = td.path().join("rmail.db").display().to_string();
        rmail_common::acme::put_challenge(&db, "good-token_1", "good-token_1.thumb").unwrap();
        fs::write(td.path().join("secret.txt"), "TOPSECRET").unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            Some(db),
            Some(("admin".into(), hash("correct horse battery"))),
            ReadinessConfig::default(),
        ));
        let ok = send_to_state(
            state.clone(),
            "t",
            "GET /.well-known/acme-challenge/good-token_1 HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(
            ok.starts_with("HTTP/1.1 200 OK") && ok.ends_with("good-token_1.thumb"),
            "{ok}"
        );
        let unknown = send_to_state(
            state.clone(),
            "t",
            "GET /.well-known/acme-challenge/other HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(unknown.starts_with("HTTP/1.1 404"), "{unknown}");
        for target in [
            "/.well-known/acme-challenge/../secret.txt".to_string(),
            format!(
                "/.well-known/acme-challenge/{}/secret.txt",
                td.path().display()
            ),
            "/.well-known/acme-challenge/%2e%2e%2fsecret.txt".to_string(),
        ] {
            let response =
                send_to_state(state.clone(), "t", format!("GET {target} HTTP/1.1\r\n\r\n")).await;
            assert!(response.starts_with("HTTP/1.1 404"), "{target}: {response}");
            assert!(!response.contains("TOPSECRET"), "{target}: {response}");
        }
    }

    async fn send_http(state: Arc<api::AdminState>, request: &str) -> String {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let app = api::certificates::http_router(state);
        let task = tokio::spawn(async move {
            let _ = rmail_common::http::serve_connection(server, None, app, None).await;
        });
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        task.await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn plain_http_listener_answers_challenges_and_redirects_to_https() {
        let td = tempdir().unwrap();
        let db = td.path().join("rmail.db").display().to_string();
        rmail_common::acme::put_challenge(&db, "tok", "tok.thumb").unwrap();
        let state = |redirect: Option<&str>| {
            let mut state = api::AdminState::new(
                td.path().to_path_buf(),
                Some(db.clone()),
                test_admin(),
                ReadinessConfig::default(),
            );
            state.http_redirect_url = redirect.map(str::to_string);
            Arc::new(state)
        };
        let challenge = send_http(
            state(None),
            "GET /.well-known/acme-challenge/tok HTTP/1.1\r\nHost: mail.example.com\r\n\r\n",
        )
        .await;
        assert!(
            challenge.starts_with("HTTP/1.1 200") && challenge.ends_with("tok.thumb"),
            "{challenge}"
        );

        let redirect = send_http(
            state(None),
            "GET /mail/inbox?x=1 HTTP/1.1\r\nHost: mail.example.com:80\r\n\r\n",
        )
        .await;
        assert!(redirect.starts_with("HTTP/1.1 301"), "{redirect}");
        assert!(
            redirect
                .to_ascii_lowercase()
                .contains("location: https://mail.example.com/mail/inbox?x=1"),
            "{redirect}"
        );
        // The admin API is not reachable over plain HTTP.
        let api = send_http(
            state(None),
            "GET /api/settings HTTP/1.1\r\nHost: mail.example.com\r\n\r\n",
        )
        .await;
        assert!(api.starts_with("HTTP/1.1 301"), "{api}");

        let fixed = send_http(
            state(Some("https://webmail.example.com/")),
            "POST /x HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(fixed.starts_with("HTTP/1.1 308"), "{fixed}");
        assert!(
            fixed
                .to_ascii_lowercase()
                .contains("location: https://webmail.example.com/x"),
            "{fixed}"
        );
    }

    #[tokio::test]
    async fn certificates_api_reports_configuration_and_guards_runs() {
        let td = tempdir().unwrap();
        let db = td.path().join("rmail.db");
        let config_path = td.path().join("config.toml");
        fs::write(
            &config_path,
            format!(
                "[global]\nmail_root = {:?}\ndb_path = {:?}\n",
                td.path().display().to_string(),
                db.display().to_string()
            ),
        )
        .unwrap();
        store_settings(&db, &[("global.hostname", json!("mail.example.com"))]);
        let mut state = api::AdminState::new(
            td.path().to_path_buf(),
            Some(db.display().to_string()),
            test_admin(),
            ReadinessConfig::default(),
        );
        state.config_path = Some(config_path.display().to_string());
        let state = Arc::new(state);

        let overview = send_to_state(
            state.clone(),
            "127.0.0.1:1",
            "GET /api/certificates HTTP/1.1\r\nHost: localhost\r\n\r\n".into(),
        )
        .await;
        assert!(overview.starts_with("HTTP/1.1 200"), "{overview}");
        let body: serde_json::Value =
            serde_json::from_str(overview.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["enabled"], false);
        assert_eq!(body["names"], json!(["mail.example.com"]));
        assert_eq!(body["challenge"], "http-01");
        assert_eq!(body["running"], false);

        // A real run requires ACME to be enabled first.
        let refused = send_to_state(
            state.clone(),
            "127.0.0.1:1",
            post("/api/certificates/issue", "{}", ""),
        )
        .await;
        assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");

        // Enabling http-01 without a port-80 listener warns about it.
        let mut conn = rmail_common::settings::open(&db).unwrap();
        rmail_common::settings::update(
            &mut conn,
            &BTreeMap::from([("acme.enabled".to_string(), json!(true))]),
        )
        .unwrap();
        let overview = send_to_state(
            state.clone(),
            "127.0.0.1:1",
            "GET /api/certificates HTTP/1.1\r\nHost: localhost\r\n\r\n".into(),
        )
        .await;
        let body: serde_json::Value =
            serde_json::from_str(overview.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["enabled"], true);
        assert_eq!(body["renewal"]["due"], true);
        let warnings = body["warnings"].to_string();
        assert!(warnings.contains("port 80"), "{warnings}");
        assert!(warnings.contains("restart"), "{warnings}");
    }

    #[tokio::test]
    async fn restart_endpoint_needs_a_database_and_the_helper_unit() {
        let td = tempdir().unwrap();
        let no_db = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            None,
            test_admin(),
            ReadinessConfig::default(),
        ));
        let response = send_to_state(no_db, "t", post("/api/services/restart", "", "")).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");

        let db = td.path().join("rmail.db");
        rmail_common::settings::open(db.to_str().unwrap()).unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            Some(db.display().to_string()),
            test_admin(),
            ReadinessConfig::default(),
        ));
        let response = send_to_state(state, "t", post("/api/services/restart", "", "")).await;
        let expected = if rmail_common::restart::helper_installed() {
            "HTTP/1.1 400" // nothing is waiting for a restart
        } else {
            "HTTP/1.1 501"
        };
        assert!(response.starts_with(expected), "{response}");
        assert!(!rmail_common::restart::request_path(td.path()).exists());
    }

    #[tokio::test]
    async fn oversized_bodies_are_rejected_before_allocation() {
        let td = tempdir().unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            None,
            test_admin(),
            ReadinessConfig::default(),
        ));
        let response = send_to_state(
            state,
            "t",
            "POST /api/accounts HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n".into(),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    }

    #[tokio::test]
    async fn api_requires_credentials_and_csrf_header() {
        let td = tempdir().unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            None,
            Some(("admin".into(), hash("correct horse battery"))),
            ReadinessConfig::default(),
        ));
        let anonymous = send_to_state(
            state.clone(),
            "t",
            "GET /api/queue/summary HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");

        let basic = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "admin:correct horse battery",
        );
        let authorized = send_to_state(
            state.clone(),
            "t",
            format!("GET /api/queue/summary HTTP/1.1\r\nAuthorization: Basic {basic}\r\n\r\n"),
        )
        .await;
        assert!(authorized.starts_with("HTTP/1.1 200"), "{authorized}");

        let no_csrf = send_to_state(
            state.clone(),
            "t",
            format!(
                "POST /api/queue/action HTTP/1.1\r\nAuthorization: Basic {basic}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        assert!(no_csrf.starts_with("HTTP/1.1 403"), "{no_csrf}");

        let cross_origin = send_to_state(
            state,
            "t",
            post(
                "/api/queue/action",
                "{}",
                &format!("Authorization: Basic {basic}\r\nOrigin: https://evil.example\r\n"),
            ),
        )
        .await;
        assert!(cross_origin.starts_with("HTTP/1.1 403"), "{cross_origin}");
    }

    /// A console for a server with one mailbox whose ports are all closed.
    fn checkup_state(dir: &Path) -> Arc<api::AdminState> {
        let (root, db, config) = (
            dir.join("mail"),
            dir.join("rmail.db"),
            dir.join("config.toml"),
        );
        fs::create_dir(&root).unwrap();
        fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "alice@example.com", None, None, None).unwrap();
        let closed = |port: u16| serde_json::json!([format!("127.0.0.1:{port}")]);
        let changes = [
            ("global.hostname", serde_json::json!("mail.example.com")),
            ("global.listeners.smtp", closed(1)),
            ("global.listeners.imap", closed(2)),
            ("global.listeners.admin", closed(3)),
            ("global.listeners.webmail", closed(4)),
        ]
        .map(|(key, value)| (key.to_string(), value))
        .into();
        let mut conn = rmail_common::settings::open(&db).unwrap();
        rmail_common::settings::update(&mut conn, &changes).unwrap();
        let mut state = api::AdminState::new(
            root,
            Some(db.to_string_lossy().into_owned()),
            test_admin(),
            ReadinessConfig::default(),
        );
        state.config_path = Some(config.to_string_lossy().into_owned());
        Arc::new(state)
    }

    /// As `rmail_ctl doctor` would see it, with the same DNS. The console is
    /// given the answers, so that no test asks a real name server.
    async fn checkup_as_doctor(state: &api::AdminState) -> rmail_common::checkup::Report {
        use rmail_common::checkup;
        let local = checkup::Local::gather(state.config_path.as_ref().unwrap()).unwrap();
        let zone = rmail_common::test_support::Zone::of("mail.example.com", "93.184.215.14");
        let probes = checkup::probe(&zone, &local, &checkup::Options::default()).await;
        let report = checkup::evaluate(&local, Some(&probes));
        state.checkup.put(probes).await;
        report
    }

    fn json_body(response: &str) -> serde_json::Value {
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    #[tokio::test]
    async fn the_console_says_what_doctor_says() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let doctor = checkup_as_doctor(&state).await;
        assert!(doctor.checks.len() > 30);
        let get = || "GET /api/checkup HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let first = json_body(&send_to_state(state.clone(), "t", get()).await);
        use rmail_common::test_support::but_free_space;
        assert_eq!(
            but_free_space(first["checks"].clone()),
            but_free_space(serde_json::to_value(&doctor.checks).unwrap())
        );
        assert_eq!(
            first["summary"],
            serde_json::to_value(doctor.summary).unwrap()
        );

        // Asked again at once, it does not look anything up again.
        let again = post("/api/checkup", "", "");
        let again = json_body(&send_to_state(state.clone(), "t", again).await);
        assert_eq!(again["looked_up_at"], first["looked_up_at"]);
    }

    /// A busy server may never have the time to look back that far again.
    #[tokio::test]
    async fn the_console_remembers_that_mail_went_out() {
        use rmail_common::tracking::{TrackingEvent, record};
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let mail_root = state.mail_root.clone();
        rmail_common::tracking::TrackingHub::start(&mail_root, "outbound")
            .unwrap()
            .finish(std::time::Duration::from_secs(60));
        let event = TrackingEvent::new("outbound", "c", "outbound", "delivery", "delivered");
        record(&mail_root, vec![event]).unwrap();
        let checks = guide(&state).await["steps"][9]["checks"].clone();
        assert_eq!(checks[0]["id"], "outbound_delivered");
        assert_eq!(checks[0]["result"], "ok", "{checks}");
        let kept = std::fs::read_to_string(mail_root.join("run/mail.json")).unwrap();
        assert!(kept.contains("\"received\":null"), "{kept}");
        assert!(!kept.contains("\"delivered\":null"), "{kept}");
    }

    /// Reading a large server takes seconds, which the end of the console does
    /// not wait for.
    #[tokio::test]
    async fn a_console_that_ends_checks_nothing_more() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        state.checkup.stop();
        let get = "GET /api/checkup HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        let response = send_to_state(state, "t", get).await;
        assert!(response.starts_with("HTTP/1.1 500"), "{response}");
        assert!(response.contains("the check was stopped"), "{response}");
    }

    #[tokio::test]
    async fn advice_is_dismissed_in_the_console_and_problems_are_not() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        checkup_as_doctor(&state).await;
        let send = async |action: &str, id: &str| {
            let body = serde_json::json!({ "id": id }).to_string();
            let request = post(&format!("/api/checkup/{action}"), &body, "");
            send_to_state(state.clone(), "t", request).await
        };
        let dismissed = |report: &serde_json::Value| {
            let checks = report["checks"].as_array().unwrap();
            let check = checks.iter().find(|it| it["id"] == "sending_limits");
            check.unwrap()["dismissed"].as_bool().unwrap()
        };
        assert!(dismissed(&json_body(
            &send("dismiss", "sending_limits").await
        )));
        let doctor = checkup_as_doctor(&state).await;
        assert_eq!(doctor.summary.dismissed, 1);
        assert!(!dismissed(&json_body(
            &send("restore", "sending_limits").await
        )));
        for id in ["certificate", "nonsense", ""] {
            let refused = send("dismiss", id).await;
            assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");
        }
        assert_eq!(checkup_as_doctor(&state).await.summary.dismissed, 0);
    }

    #[tokio::test]
    async fn the_checkup_is_for_admins() {
        let td = tempdir().unwrap();
        let mut state = checkup_state(td.path());
        Arc::get_mut(&mut state).unwrap().file_admin =
            Some(("admin".into(), hash("correct horse battery")));
        let basic = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "admin:correct horse battery",
        );
        for path in [
            "/api/checkup",
            "/api/checkup/dismiss",
            "/api/checkup/restore",
        ] {
            let anonymous = send_to_state(state.clone(), "t", post(path, "{}", "")).await;
            assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");
            // Neither lookups nor dismissals can be set off by another site.
            let no_csrf = format!(
                "POST {path} HTTP/1.1\r\nAuthorization: Basic {basic}\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            let no_csrf = send_to_state(state.clone(), "t", no_csrf).await;
            assert!(no_csrf.starts_with("HTTP/1.1 403"), "{no_csrf}");
        }
        let anonymous = "GET /api/checkup HTTP/1.1\r\n\r\n".to_string();
        let anonymous = send_to_state(state.clone(), "t", anonymous).await;
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");
    }

    async fn guide(state: &Arc<api::AdminState>) -> serde_json::Value {
        let get = "GET /api/setup-guide HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        json_body(&send_to_state(state.clone(), "t", get).await)
    }

    async fn ask_guide(
        state: &Arc<api::AdminState>,
        action: &str,
        body: serde_json::Value,
    ) -> String {
        let request = post(&format!("/api/setup-guide/{action}"), &body.to_string(), "");
        send_to_state(state.clone(), "t", request).await
    }

    fn guide_step<'a>(guide: &'a serde_json::Value, step: &str) -> &'a serde_json::Value {
        let mut steps = guide["steps"].as_array().unwrap().iter();
        steps.find(|it| it["step"] == step).unwrap()
    }

    #[tokio::test]
    async fn the_setup_guide_is_for_admins() {
        let td = tempdir().unwrap();
        let mut state = checkup_state(td.path());
        Arc::get_mut(&mut state).unwrap().file_admin =
            Some(("admin".into(), hash("correct horse battery")));
        let basic = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "admin:correct horse battery",
        );
        for action in [
            "/check",
            "/skip",
            "/put-away",
            "/dismiss",
            "/settings",
            "/preset",
            "/undo",
            "/scanners",
            "/role-addresses",
            "/test-message",
        ] {
            let path = format!("/api/setup-guide{action}");
            let anonymous = send_to_state(state.clone(), "t", post(&path, "{}", "")).await;
            assert!(anonymous.starts_with("HTTP/1.1 401"), "{path} {anonymous}");
            let no_csrf = format!(
                "POST {path} HTTP/1.1\r\nAuthorization: Basic {basic}\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            let no_csrf = send_to_state(state.clone(), "t", no_csrf).await;
            assert!(no_csrf.starts_with("HTTP/1.1 403"), "{path} {no_csrf}");
        }
        for path in ["/api/setup-guide"] {
            let anonymous = format!("GET {path} HTTP/1.1\r\nX-Rmail-Admin: 1\r\n\r\n");
            let anonymous = send_to_state(state.clone(), "t", anonymous).await;
            assert!(anonymous.starts_with("HTTP/1.1 401"), "{path} {anonymous}");
        }
    }

    /// Before there is an admin account there is only the setup code.
    #[tokio::test]
    async fn the_setup_guide_is_closed_until_there_is_an_admin() {
        let td = tempdir().unwrap();
        let mut state = checkup_state(td.path());
        Arc::get_mut(&mut state).unwrap().file_admin = None;
        for request in [
            "GET /api/setup-guide HTTP/1.1\r\nX-Rmail-Admin: 1\r\n\r\n".to_string(),
            post("/api/setup-guide/check", r#"{"ask":"others"}"#, ""),
            post("/api/setup-guide/put-away", r#"{"away":true}"#, ""),
        ] {
            let refused = send_to_state(state.clone(), "t", request).await;
            assert!(!refused.starts_with("HTTP/1.1 2"), "{refused}");
        }
        assert!(!state.checkup.has_names().await);
    }

    #[tokio::test]
    async fn reading_the_guide_asks_no_name_server() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let first = guide(&state).await;
        assert_eq!(first["looked_up_at"], serde_json::Value::Null);
        let itself = serde_json::json!({ "ask": "itself" });
        json_body(&ask_guide(&state, "check", itself).await);
        assert!(!state.checkup.has_names().await);
        let [domain] = first["domains"].as_array().unwrap().as_slice() else {
            panic!("{first}");
        };
        assert_eq!(domain["looked_up"], false);
        for record in domain["records"].as_array().unwrap() {
            assert_eq!(record["status"], "unknown");
        }
        let mx = |guide: &serde_json::Value| {
            let mut checks = guide_step(guide, "dns")["checks"]
                .as_array()
                .unwrap()
                .iter();
            checks.find(|it| it["id"] == "mx:example.com").unwrap()["result"].clone()
        };
        assert_eq!(mx(&first), "not_checked");

        checkup_as_doctor(&state).await;
        let asked = guide(&state).await;
        assert!(asked["looked_up_at"].is_i64());
        assert_eq!(asked["domains"][0]["looked_up"], true);
        assert_eq!(mx(&asked), "problem");
    }

    #[tokio::test]
    async fn steps_are_skipped_and_the_guide_put_away() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        // In use already, so it is not offered by itself.
        assert_eq!(guide(&state).await["offered"], false);
        let again =
            json_body(&ask_guide(&state, "put-away", serde_json::json!({ "away": false })).await);
        assert_eq!(again["offered"], true);
        let skip = serde_json::json!({ "step": "backup", "skipped": true });
        let skipped = json_body(&ask_guide(&state, "skip", skip).await);
        assert_eq!(guide_step(&skipped, "backup")["state"], "skipped");
        // Whoever else looks sees the same.
        assert_eq!(guide(&state).await["steps"], skipped["steps"]);
        for (action, body) in [
            (
                "skip",
                serde_json::json!({ "step": "root", "skipped": true }),
            ),
            ("skip", serde_json::json!({ "step": "backup" })),
            ("put-away", serde_json::json!([])),
            ("undo", serde_json::json!({ "step": 3 })),
        ] {
            let refused = ask_guide(&state, action, body).await;
            assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
        }
    }

    #[tokio::test]
    async fn two_admins_in_the_guide_do_not_overwrite_each_other() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let seen = guide(&state).await["revision"].clone();
        let change = |key: &str, value: serde_json::Value| serde_json::json!({ "step": "filter", "revision": seen, "changes": { key: value } });
        let first = change("global.enforce_dmarc", true.into());
        let first = json_body(&ask_guide(&state, "settings", first).await);
        assert!(guide_step(&first, "filter")["undo"].is_object());

        let second = change("security.greylist_enabled", true.into());
        let second = ask_guide(&state, "settings", second).await;
        assert!(second.starts_with("HTTP/1.1 409"), "{second}");
        let preset = serde_json::json!({ "preset": "webmail", "revision": seen });
        let preset = ask_guide(&state, "preset", preset).await;
        assert!(preset.starts_with("HTTP/1.1 409"), "{preset}");

        let undo = serde_json::json!({ "step": "filter" });
        let undone = json_body(&ask_guide(&state, "undo", undo.clone()).await);
        assert!(guide_step(&undone, "filter")["undo"].is_null());
        let twice = ask_guide(&state, "undo", undo).await;
        assert!(twice.starts_with("HTTP/1.1 409"), "{twice}");
    }

    #[tokio::test]
    async fn the_guide_refuses_what_would_do_harm() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let before = guide(&state).await["revision"].clone();
        for (step, key, value, status) in [
            // Not a setting of this step.
            (
                "filter",
                "global.listeners.admin",
                serde_json::json!([]),
                422,
            ),
            ("name", "global.enforce_dmarc", serde_json::json!(true), 422),
            ("name", "nonsense", serde_json::json!(true), 422),
            // Not a value it can have.
            ("name", "global.hostname", serde_json::json!(["a"]), 422),
            (
                "name",
                "global.hostname",
                serde_json::json!("203.0.113.10"),
                422,
            ),
            // Nothing is there that would answer, and mail would wait for it.
            (
                "filter",
                "security.rspamd_enabled",
                serde_json::json!(true),
                409,
            ),
        ] {
            let body =
                serde_json::json!({ "step": step, "revision": before, "changes": { key: value } });
            let refused = ask_guide(&state, "settings", body).await;
            assert!(
                refused.starts_with(&format!("HTTP/1.1 {status}")),
                "{key}: {refused}"
            );
        }
        assert_eq!(guide(&state).await["revision"], before);
    }

    #[tokio::test]
    async fn a_name_may_be_written_with_the_dot_of_dns() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let revision = guide(&state).await["revision"].clone();
        let body = serde_json::json!({
            "step": "name",
            "revision": revision,
            "changes": { "global.hostname": "Mail.B\u{fc}cher.example." },
        });
        let named = json_body(&ask_guide(&state, "settings", body).await);
        assert_eq!(named["hostname"], "mail.xn--bcher-kva.example");
    }

    /// Undo makes the same checks as the change did.
    #[tokio::test]
    async fn undo_does_not_turn_on_a_scanner_that_is_gone() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let rspamd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = rspamd.local_addr().unwrap();
        let db = state.db_path.clone().unwrap();
        let mut conn = rmail_common::settings::open(&db).unwrap();
        let url = ("security.rspamd_url", format!("http://{address}/checkv2"));
        let url = (url.0.to_string(), serde_json::json!(url.1));
        rmail_common::settings::update(&mut conn, &[url].into()).unwrap();
        let answers = tokio::spawn(async move {
            while let Ok((mut stream, _)) = rspamd.accept().await {
                let _ = stream.read(&mut [0; 4096]).await;
                let pong =
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npong\r\n";
                let _ = stream.write_all(pong.as_bytes()).await;
            }
        });
        for on in [true, false] {
            let body = serde_json::json!({
                "step": "filter",
                "revision": guide(&state).await["revision"],
                "changes": { "security.rspamd_enabled": on },
            });
            json_body(&ask_guide(&state, "settings", body).await);
        }
        answers.abort();
        let _ = answers.await;

        let undo = serde_json::json!({ "step": "filter" });
        let before = guide(&state).await["revision"].clone();
        let refused = ask_guide(&state, "undo", undo).await;
        assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");
        assert!(refused.contains("rspamd does not answer"), "{refused}");
        assert_eq!(guide(&state).await["revision"], before);
    }

    /// Webmail listened there without being set to, and the console was moved
    /// to the same address while webmail was elsewhere.
    #[tokio::test]
    async fn undo_does_not_take_the_consoles_address() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let db = state.db_path.clone().unwrap();
        let mut conn = rmail_common::settings::open(&db).unwrap();
        let mut set = |key: &str, value| {
            rmail_common::settings::update(&mut conn, &[(key.to_string(), value)].into()).unwrap();
        };
        set("global.listeners.webmail", serde_json::Value::Null);
        // As a preset does it, which leaves out ports that something on this
        // machine has.
        let revision = guide(&state).await["revision"].as_u64().unwrap();
        let config = state.config_path.as_ref().unwrap();
        let mut local = rmail_common::checkup::Local::gather(config).unwrap();
        local.others_listening = Vec::new();
        let key = "global.listeners.webmail".to_string();
        let changes = [(key, serde_json::json!(["0.0.0.0:443"]))].into();
        rmail_common::checkup::guide::change(
            &local,
            rmail_common::checkup::guide::Step::Services,
            &changes,
            &[],
            revision,
        )
        .unwrap()
        .unwrap();
        for (admin, ipv6_only, said) in [
            ("127.0.0.1:8081", true, "this console is on it"),
            ("[::]:8081", false, "this console is on [::]:8081"),
        ] {
            set("global.listeners.admin", serde_json::json!([admin]));
            set("global.tcp_listener.ipv6_only", ipv6_only.into());
            let before = guide(&state).await["revision"].clone();
            let undo = serde_json::json!({ "step": "services" });
            let refused = ask_guide(&state, "undo", undo).await;
            assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");
            assert!(refused.contains(said), "{refused}");
            assert_eq!(guide(&state).await["revision"], before);
        }
    }

    /// The advice that comes with a choice goes away with it, and is back when
    /// the choice is undone.
    #[tokio::test]
    async fn a_preset_is_set_and_undone() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let first = guide(&state).await;
        let choice = serde_json::json!({ "preset": "webmail", "revision": first["revision"] });
        let set = json_body(&ask_guide(&state, "preset", choice).await);
        let presets = set["presets"].as_array().unwrap();
        let webmail = presets.iter().find(|it| it["preset"] == "webmail").unwrap();
        assert_eq!(webmail["changes"], serde_json::json!({}));
        let dismissed = |guide: &serde_json::Value| {
            let checks = guide_step(guide, "services")["checks"].as_array().unwrap();
            checks.iter().filter(|it| it["dismissed"] == true).count()
        };
        assert!(dismissed(&set) > 0, "{set}");
        let undo = serde_json::json!({ "step": "services" });
        let undone = json_body(&ask_guide(&state, "undo", undo).await);
        assert_eq!(dismissed(&undone), 0);
        assert_eq!(undone["presets"], first["presets"]);
    }

    #[tokio::test]
    async fn a_test_message_goes_from_a_mailbox_to_somebody_else() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let mailbox = guide(&state).await["domains"][0]["mailboxes"][0].clone();
        let own = mailbox.as_str().unwrap();
        for (from, to) in [
            (own, own),
            (own, "postmaster@EXAMPLE.com"),
            ("nobody@example.com", "me@example.net"),
            ("me@example.net", "you@example.net"),
            (own, "nobody"),
            (own, ""),
            (own, "me@example.net\r\nBcc: you@example.net"),
            (own, "me@example.net, you@example.net"),
            (own, "<me@example.net>"),
        ] {
            let body = serde_json::json!({ "from": from, "to": to });
            let refused = ask_guide(&state, "test-message", body).await;
            assert!(refused.starts_with("HTTP/1.1 400"), "{to}: {refused}");
        }
        let body = serde_json::json!({ "from": own, "to": "j\u{f6}rg@example.org" });
        let refused = ask_guide(&state, "test-message", body).await;
        assert!(refused.contains("\u{f6}") && refused.contains("before the @"));
        let queue = td.path().join("mail/outbound/maildrop/queue");
        let queued = || fs::read_dir(&queue).map_or(0, |files| files.count());
        assert_eq!(queued(), 0);

        let body = serde_json::json!({ "from": own, "to": "me@example.net" });
        // The services make the history; the console only adds to it.
        let root = state.mail_root.clone();
        drop(rmail_common::tracking::TrackingHub::start(&root, "outbound").unwrap());
        let sent = json_body(&ask_guide(&state, "test-message", body.clone()).await);
        let id = sent["id"].as_str().unwrap();
        assert_eq!(sent["signed"], false);
        assert_eq!(queued(), 2);

        // With a key it is signed, or it is not sent and that is said. No
        // other test of this program registers a database for the keys.
        let db = state.db_path.clone().unwrap();
        let ed25519 = rmail_common::dkim::Algorithm::Ed25519;
        rmail_common::dkim::add_key(Path::new(&db), "example.com", "rmail", ed25519, None).unwrap();
        let refused = ask_guide(&state, "test-message", body.clone()).await;
        assert!(refused.starts_with("HTTP/1.1 409"), "{refused}");
        assert!(refused.contains("signing with it failed"), "{refused}");
        assert_eq!(queued(), 2);
        rmail_common::dkim::use_database(&db);
        let to = "signed@example.net";
        let signed = serde_json::json!({ "from": own, "to": to });
        assert_eq!(
            json_body(&ask_guide(&state, "test-message", signed).await)["signed"],
            true
        );
        assert_eq!(queued(), 4);
        let message = fs::read_dir(&queue)
            .unwrap()
            .map(|file| file.unwrap().path())
            .filter(|path| path.extension().is_some_and(|it| it == "eml"))
            .map(|path| fs::read_to_string(path).unwrap())
            .find(|text| text.contains(to))
            .unwrap();
        assert!(message.contains("DKIM-Signature: "), "{message}");
        assert!(message.contains("d=example.com") && message.contains("s=rmail"));
        rmail_common::settings::open(&db)
            .unwrap()
            .execute("UPDATE dkim_keys SET private_key = 'damaged'", [])
            .unwrap();
        let refused = ask_guide(&state, "test-message", body).await;
        assert!(refused.contains("signing with it failed"), "{refused}");
        assert_eq!(queued(), 4);

        // It is on the Messages page from the start, with who wrote to whom.
        let get = format!("GET /api/messages/show?id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let mut found = String::new();
        for _ in 0..100 {
            found = send_to_state(state.clone(), "t", get.clone()).await;
            if found.starts_with("HTTP/1.1 200") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let message = &json_body(&found)["message"];
        assert_eq!(message["sender"], own);
        assert_eq!(message["recipients"][0]["address"], "me@example.net");
        assert_eq!(message["recipients"][0]["outcome"], "waiting");
        assert!(message["header_id"].is_string());
    }

    /// The work of some steps is done by the endpoints of other pages.
    #[tokio::test]
    async fn the_guide_sees_what_was_done_elsewhere_at_once() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        assert_eq!(guide(&state).await["domains"].as_array().unwrap().len(), 1);
        let account = r#"{"address":"bob@example.org","password":"correct horse battery"}"#;
        let made = send_to_state(state.clone(), "t", post("/api/accounts", account, "")).await;
        assert!(made.starts_with("HTTP/1.1 2"), "{made}");
        let roles = serde_json::json!({ "domain": "example.org", "mailbox": "bob@example.org" });
        let roles = json_body(&ask_guide(&state, "role-addresses", roles).await);
        assert_eq!(roles["domains"].as_array().unwrap().len(), 2);

        let key = r#"{"domain":"example.org","selector":"rmail","algorithm":"ed25519"}"#;
        let made = send_to_state(state.clone(), "t", post("/api/dkim", key, "")).await;
        assert!(made.starts_with("HTTP/1.1 2"), "{made}");
        let now = guide(&state).await;
        let mut domains = now["domains"].as_array().unwrap().iter();
        let org = domains.find(|it| it["name"] == "example.org").unwrap();
        assert_eq!(org["has_key"], true);
    }

    #[tokio::test]
    async fn postmaster_and_abuse_are_added_to_a_domain_of_this_server() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let first = guide(&state).await;
        let own = first["domains"][0]["mailboxes"][0].clone();
        assert!(
            !first["domains"][0]["missing_roles"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        for (domain, mailbox, status) in [
            ("example.net", own.clone(), 404),
            ("example.com", "nobody@example.com".into(), 400),
            ("not a domain", own.clone(), 400),
        ] {
            let body = serde_json::json!({ "domain": domain, "mailbox": mailbox });
            let refused = ask_guide(&state, "role-addresses", body).await;
            assert!(
                refused.starts_with(&format!("HTTP/1.1 {status}")),
                "{refused}"
            );
        }
        let body = serde_json::json!({ "domain": "example.com", "mailbox": own });
        let added = json_body(&ask_guide(&state, "role-addresses", body).await);
        assert_eq!(added["domains"][0]["missing_roles"], serde_json::json!([]));

        // As it is typed, and not as DNS has it.
        let account = r#"{"address":"ich@b\u00fccher.example","password":"correct horse battery"}"#;
        let made = send_to_state(state.clone(), "t", post("/api/accounts", account, "")).await;
        assert!(made.starts_with("HTTP/1.1 2"), "{made}");
        let body = serde_json::json!({
            "domain": "b\u{fc}cher.example",
            "mailbox": "ich@b\u{fc}cher.example",
        });
        let added = json_body(&ask_guide(&state, "role-addresses", body).await);
        let mut domains = added["domains"].as_array().unwrap().iter();
        let own = domains
            .find(|it| it["name"] == "xn--bcher-kva.example")
            .unwrap();
        assert_eq!(own["missing_roles"], serde_json::json!([]));
    }

    /// What was found out is still there after the restart that the guide
    /// itself asks for.
    #[tokio::test]
    async fn a_restart_does_not_undo_a_step() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let at = 1_700_000_000;
        let kept = serde_json::json!({
            "at": at,
            "host": guide(&state).await["hostname"],
            "addresses": { "Found": ["203.0.113.10"] },
            "seen_from": [],
            "reverse": [],
            "domains": {},
        });
        let run = state.mail_root.join("run");
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join("names.json"), kept.to_string()).unwrap();
        let guide = guide(&state).await;
        assert_eq!(guide["looked_up_at"], at);
        let checks = guide_step(&guide, "name")["checks"].as_array().unwrap();
        let name = checks.iter().find(|it| it["id"] == "host_name").unwrap();
        assert_eq!(name["result"], "ok", "{name}");
        assert!(!state.checkup.has_names().await, "it asked DNS");
    }

    /// Whoever asks for it, on whichever page: without a domain nobody else is
    /// contacted unless a button that says so is pressed.
    #[tokio::test]
    async fn others_are_not_asked_while_there_is_no_domain() {
        let td = tempdir().unwrap();
        let state = checkup_state(td.path());
        let db = state.db_path.clone().unwrap();
        rmail_common::settings::open(&db)
            .unwrap()
            .execute("DELETE FROM mailboxes", [])
            .unwrap();
        checkup_as_doctor(&state).await;
        let get = "GET /api/dns-checks HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string();
        // The second as the button on the page of the domains does it.
        for request in [get, post("/api/dns-checks", "", "")] {
            let checks = json_body(&send_to_state(state.clone(), "t", request).await);
            assert_eq!(checks["outbound"], serde_json::Value::Null);
            assert_eq!(checks["outbound_not_asked"], true);
            assert!(!state.mail_root.join("run/deliverability.json").exists());
        }
    }

    #[tokio::test]
    async fn dns_checks_are_admin_only_and_need_a_database() {
        let td = tempdir().unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            None,
            Some(("admin".into(), hash("correct horse battery"))),
            ReadinessConfig::default(),
        ));
        let anonymous = send_to_state(
            state.clone(),
            "t",
            "GET /api/dns-checks HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");

        let basic = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "admin:correct horse battery",
        );
        // Re-checking sends DNS queries, so it is not open to cross-site posts.
        let no_csrf = send_to_state(
            state.clone(),
            "t",
            format!(
                "POST /api/dns-checks HTTP/1.1\r\nAuthorization: Basic {basic}\r\nContent-Length: 0\r\n\r\n"
            ),
        )
        .await;
        assert!(no_csrf.starts_with("HTTP/1.1 403"), "{no_csrf}");

        // Without a database there are no domains to check, and nothing is looked up.
        let no_db = send_to_state(
            state,
            "t",
            format!("GET /api/dns-checks HTTP/1.1\r\nAuthorization: Basic {basic}\r\n\r\n"),
        )
        .await;
        assert!(no_db.starts_with("HTTP/1.1 400"), "{no_db}");
        assert!(no_db.contains("no database is configured"), "{no_db}");
    }

    #[tokio::test]
    async fn login_issues_session_and_throttles_guessing() {
        let td = tempdir().unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            None,
            Some(("admin".into(), hash("correct horse battery"))),
            ReadinessConfig::default(),
        ));
        let peer = "192.0.2.10:5555";
        let login = send_to_state(
            state.clone(),
            peer,
            post(
                "/api/login",
                r#"{"username":"admin","password":"correct horse battery"}"#,
                "",
            ),
        )
        .await;
        assert!(login.starts_with("HTTP/1.1 200"), "{login}");
        assert!(login.contains("HttpOnly; SameSite=Strict"), "{login}");
        let cookie = cookie_from(&login);

        let session = send_to_state(
            state.clone(),
            peer,
            format!("GET /api/session HTTP/1.1\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await;
        assert!(session.contains("\"authenticated\":true"), "{session}");
        let summary = send_to_state(
            state.clone(),
            peer,
            format!("GET /api/queue/summary HTTP/1.1\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await;
        assert!(summary.starts_with("HTTP/1.1 200"), "{summary}");

        let logout = send_to_state(
            state.clone(),
            peer,
            post("/api/logout", "", &format!("Cookie: {cookie}\r\n")),
        )
        .await;
        assert!(logout.starts_with("HTTP/1.1 200"), "{logout}");
        let after_logout = send_to_state(
            state.clone(),
            peer,
            format!("GET /api/queue/summary HTTP/1.1\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await;
        assert!(after_logout.starts_with("HTTP/1.1 401"), "{after_logout}");

        let attacker = "198.51.100.7:4444";
        for _ in 0..5 {
            let response = send_to_state(
                state.clone(),
                attacker,
                post(
                    "/api/login",
                    r#"{"username":"admin","password":"wrong"}"#,
                    "",
                ),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        }
        let locked = send_to_state(
            state,
            attacker,
            post(
                "/api/login",
                r#"{"username":"admin","password":"correct horse battery"}"#,
                "",
            ),
        )
        .await;
        assert!(locked.starts_with("HTTP/1.1 429"), "{locked}");
    }

    #[tokio::test]
    async fn setup_mode_sets_credentials_and_settings_are_editable() {
        let td = tempdir().unwrap();
        let db_path = td.path().join("rmail.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let db = db_path.to_string_lossy().into_owned();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            Some(db.clone()),
            None,
            ReadinessConfig::default(),
        ));
        let session = send_to_state(
            state.clone(),
            "t",
            "GET /api/session HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(session.contains("\"setup_required\":true"), "{session}");
        // The setup screen checks passwords against the policy before submitting.
        let policy: serde_json::Value =
            serde_json::from_str(session.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(policy["password_policy"]["min_length"], 10, "{session}");
        assert_eq!(
            policy["password_policy"]["forbid_username"], true,
            "{session}"
        );

        assert!(session.contains("\"authenticated\":false"), "{session}");

        // Creating the account is all there is, whoever asks.
        for (method, path) in [
            ("GET", "/api/settings"),
            ("POST", "/api/settings/clashes"),
            ("GET", "/api/accounts"),
            ("POST", "/api/accounts"),
            ("POST", "/api/admin/credentials"),
            ("GET", "/logs"),
        ] {
            let refused = send_to_state(
                state.clone(),
                "127.0.0.1:9",
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            )
            .await;
            assert!(refused.starts_with("HTTP/1.1 401"), "{path}: {refused}");
        }

        let mut conn = rmail_common::settings::open(&db).unwrap();
        let code = rmail_common::admin_setup::start(&mut conn)
            .unwrap()
            .unwrap();
        let setup = |code: &str, password: &str| {
            let body = json!({"code": code, "username": "root", "password": password});
            post("/api/setup", &body.to_string(), "")
        };
        let short = send_to_state(state.clone(), "t", setup(&code, "short")).await;
        assert!(short.starts_with("HTTP/1.1 422"), "{short}");
        let guess = setup("aaaa-aaaa-aaaa-aaaa", "a much longer password");
        let guessed = send_to_state(state.clone(), "t", guess).await;
        assert!(guessed.starts_with("HTTP/1.1 403"), "{guessed}");
        let good = setup(&code, "a much longer password");
        // A name someone else pointed at this machine.
        let rebound = good.replace("Host: localhost", "Host: evil.example:18080");
        let rebound = send_to_state(state.clone(), "t", rebound).await;
        assert!(rebound.starts_with("HTTP/1.1 403"), "{rebound}");
        let good = good.replace("Host: localhost", "Host: [::1]:18080");
        let created = send_to_state(state.clone(), "t", good.clone()).await;
        let again = send_to_state(state.clone(), "t", good).await;
        assert!(again.starts_with("HTTP/1.1 409"), "{again}");
        assert!(created.starts_with("HTTP/1.1 200"), "{created}");
        let cookie = cookie_from(&created);

        // Setup mode is over: anonymous requests are now rejected.
        let anonymous = send_to_state(
            state.clone(),
            "t",
            "GET /api/settings HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");

        let settings = send_to_state(
            state.clone(),
            "t",
            format!("GET /api/settings HTTP/1.1\r\nCookie: {cookie}\r\n\r\n"),
        )
        .await;
        assert!(settings.starts_with("HTTP/1.1 200"), "{settings}");
        assert!(
            settings.contains("security.smtp_max_recipients"),
            "{settings}"
        );
        assert!(
            !settings.contains("argon2"),
            "admin hash leaked: {settings}"
        );

        // Two services on one address: said, but nothing is stored or refused.
        let ask = async |body: &str| {
            send_to_state(
                state.clone(),
                "t",
                format!(
                    "POST /api/settings/clashes HTTP/1.1\r\nX-Rmail-Admin: 1\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
            .await
        };
        let none = ask(r#"{"changes":{}}"#).await;
        assert!(none.starts_with("HTTP/1.1 200"), "{none}");
        assert!(none.ends_with("\r\n\r\n[]"), "{none}");
        let both = ask(r#"{"changes":{"global.listeners.http":["127.0.0.1:80"],"global.listeners.webmail":["0.0.0.0:80"]}}"#).await;
        assert!(both.starts_with("HTTP/1.1 200"), "{both}");
        assert!(
            both.contains(r#""setting":"global.listeners.webmail""#),
            "{both}"
        );
        assert!(
            both.contains(r#""other":"global.listeners.webmail""#),
            "{both}"
        );
        let half = ask(r#"{"changes":{"global.listeners.http":["127.0.0"]}}"#).await;
        assert!(half.starts_with("HTTP/1.1 422"), "{half}");
        assert_eq!(
            rmail_common::settings::get(
                &rmail_common::settings::open(&db).unwrap(),
                "global.listeners.webmail"
            )
            .unwrap(),
            None
        );

        let body = r#"{"changes":{"security.smtp_max_recipients":0}}"#;
        let invalid = send_to_state(
            state.clone(),
            "t",
            format!(
                "PUT /api/settings HTTP/1.1\r\nX-Rmail-Admin: 1\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(invalid.starts_with("HTTP/1.1 422"), "{invalid}");
        let body = r#"{"changes":{"security.smtp_max_recipients":42}}"#;
        let saved = send_to_state(
            state,
            "t",
            format!(
                "PUT /api/settings HTTP/1.1\r\nX-Rmail-Admin: 1\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(saved.starts_with("HTTP/1.1 200"), "{saved}");
        let conn = rmail_common::settings::open(&db).unwrap();
        assert_eq!(
            rmail_common::settings::get(&conn, "security.smtp_max_recipients").unwrap(),
            Some(json!(42))
        );
    }

    #[tokio::test]
    async fn the_sign_in_says_that_the_server_is_busy() {
        let td = tempdir().unwrap();
        let db_path = td.path().join("rmail.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            Some(db_path.to_string_lossy().into_owned()),
            Some(("root".into(), "plain:secret".into())),
            ReadinessConfig::default(),
        ));
        let send = |request: String| send_to_state(state.clone(), "192.0.2.77:1", request);
        let login = || {
            post(
                "/api/login",
                r#"{"username":"root","password":"secret"}"#,
                "",
            )
        };
        let signed_in = send(login()).await;
        assert!(signed_in.starts_with("HTTP/1.1 200"), "{signed_in}");
        let cookie = format!("Cookie: {}\r\n", cookie_from(&signed_in));
        // Readers wait only while there is no log, which needs a file that
        // nothing else has open.
        let open = || rmail_common::sqlite_pool::connection(&db_path).unwrap();
        let copy = td.path().join("copy.db");
        open()
            .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
            .unwrap();
        for log in ["-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{log}", db_path.display()));
        }
        fs::rename(copy, &db_path).unwrap();
        let held = open();
        held.execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE")
            .unwrap();
        let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{cookie}\r\n");
        let answers = tokio::join!(
            send(login()),
            send(get("/api/session")),
            send(get("/api/queue/summary"))
        );
        for answer in [answers.0, answers.1, answers.2] {
            assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
            assert!(
                answer.contains("The server is busy. Try again in a moment."),
                "{answer}"
            );
        }
        held.execute_batch("ROLLBACK").unwrap();
        drop(held);
        assert!(send(login()).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn admin_two_factor_holds_for_every_way_in() {
        use rmail_common::two_factor;
        let td = tempdir().unwrap();
        let db_path = td.path().join("rmail.db");
        rmail_common::db::init_db(&db_path).unwrap();
        // Not test_admin(), whose requests get credentials added.
        let state = Arc::new(api::AdminState::new(
            td.path().to_path_buf(),
            Some(db_path.to_string_lossy().into_owned()),
            Some(("root".into(), "plain:secret".into())),
            ReadinessConfig::default(),
        ));
        let send = |request: String| send_to_state(state.clone(), "t", request);
        let basic = |password: &str| {
            let pair = base64::Engine::encode(
                &base64::prelude::BASE64_STANDARD,
                format!("root:{password}"),
            );
            format!("Authorization: Basic {pair}\r\n")
        };
        let get = |auth: &str| {
            format!("GET /api/admin/two-factor HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n")
        };
        let field = |response: &str, name: &str| -> String {
            let body: serde_json::Value =
                serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            body[name].as_str().unwrap().to_string()
        };
        let login = r#"{"username":"root","password":"secret"}"#;
        let before = cookie_from(&send(post("/api/login", login, "")).await);
        let cookie = format!("Cookie: {before}\r\n");
        // Without it, Basic takes the password (and keeps it in its cache).
        assert!(
            send(get(&basic("secret")))
                .await
                .starts_with("HTTP/1.1 200")
        );

        // Only a console session, with the password, starts it.
        let start = |body: &str, auth: &str| post("/api/admin/two-factor/start", body, auth);
        let password = r#"{"password":"secret"}"#;
        let refused = send(start(password, &basic("secret"))).await;
        assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
        let wrong = send(start(r#"{"password":"guess"}"#, &cookie)).await;
        assert!(wrong.starts_with("HTTP/1.1 403"), "{wrong}");
        let started = send(start(password, &cookie)).await;
        assert!(started.contains("<svg"), "{started}");
        let key = two_factor::base32_decode(&field(&started, "secret")).unwrap();
        // Each code passes once, so later ones come from the next step.
        let code = |ahead: i64| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            format!("{:06}", two_factor::code_at(&key, now / 30 + ahead))
        };
        let body = json!({ "code": code(0) }).to_string();
        let on = send(post("/api/admin/two-factor/confirm", &body, &cookie)).await;
        assert!(on.contains("recovery_codes"), "{on}");
        let recovery: serde_json::Value =
            serde_json::from_str(on.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let recovery = recovery["recovery_codes"][0].as_str().unwrap().to_string();

        // Earlier sessions ended, this one goes on with its new cookie.
        assert!(send(get(&cookie)).await.starts_with("HTTP/1.1 401"));
        let cookie = format!("Cookie: {}\r\n", cookie_from(&on));
        assert!(send(get(&cookie)).await.starts_with("HTTP/1.1 200"));
        // The password alone is not enough anywhere.
        assert!(
            send(get(&basic("secret")))
                .await
                .starts_with("HTTP/1.1 401")
        );
        let asked = send(post("/api/login", login, "")).await;
        assert!(asked.starts_with("HTTP/1.1 401"), "{asked}");
        assert!(asked.contains("\"two_factor\":true"), "{asked}");
        assert!(!asked.contains("Set-Cookie: rmail_admin="), "{asked}");
        let with_code = |code: &str| {
            let body = json!({"username": "root", "password": "secret", "code": code});
            post("/api/login", &body.to_string(), "")
        };
        let wrong = send(with_code("not-a-code")).await;
        assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
        // The code is right, but cannot be noted as used right now.
        {
            let held = rmail_common::sqlite_pool::connection(&db_path).unwrap();
            held.execute_batch("BEGIN IMMEDIATE").unwrap();
            let busy = send(with_code(&code(1))).await;
            assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");
            assert!(busy.contains("Try again in a moment"), "{busy}");
            let unknown = api::security::code_passes(&state, code(1)).await;
            let error = unknown.expect_err("neither right nor wrong");
            assert!(rmail_common::sqlite_pool::is_busy(&error), "{error:#}");
            held.execute_batch("ROLLBACK").unwrap();
        }
        assert!(send(with_code(&code(1))).await.starts_with("HTTP/1.1 200"));
        assert!(send(with_code(&code(1))).await.starts_with("HTTP/1.1 401"));
        assert!(send(with_code(&recovery)).await.starts_with("HTTP/1.1 200"));

        // An app password works for scripts, not for changing the sign-in.
        let body = r#"{"name":"Prometheus","password":"secret"}"#;
        let made = send(post("/api/admin/app-passwords", body, &cookie)).await;
        assert!(made.starts_with("HTTP/1.1 200"), "{made}");
        let app = basic(&field(&made, "password"));
        let listed = send(get(&app)).await;
        assert!(listed.contains("Prometheus"), "{listed}");
        for (path, body) in [
            ("/api/admin/app-passwords", body.to_string()),
            ("/api/admin/two-factor/disable", password.to_string()),
            ("/api/admin/two-factor/recovery-codes", password.to_string()),
            (
                "/api/admin/credentials",
                json!({"username": "root", "current_password": "secret", "new_password": "a much longer password"}).to_string(),
            ),
        ] {
            let refused = send(post(path, &body, &app)).await;
            assert!(refused.starts_with("HTTP/1.1 403"), "{path}: {refused}");
        }

        // Resetting users' does not reach the administrator's.
        for name in [
            "admin console",
            "Admin Console ",
            "root",
            "nobody@example.test",
        ] {
            let body = json!({ "address": name }).to_string();
            for auth in [&app, &cookie] {
                let refused = send(post("/api/accounts/two-factor-reset", &body, auth)).await;
                assert!(refused.starts_with("HTTP/1.1 400"), "{name}: {refused}");
            }
        }
        assert!(
            two_factor::status(&db_path, &two_factor::Admin)
                .unwrap()
                .enabled
        );

        // A new password ends app passwords too, unless told not to.
        let change = |keep: bool| {
            let body = json!({
                "username": "root",
                "current_password": "secret",
                "new_password": "secret-but-longer-1",
                "keep_app_passwords": keep,
            });
            post("/api/admin/credentials", &body.to_string(), &cookie)
        };
        let kept = send(change(true)).await;
        assert!(kept.starts_with("HTTP/1.1 200"), "{kept}");
        assert!(send(get(&app)).await.starts_with("HTTP/1.1 200"));
        let cookie = format!("Cookie: {}\r\n", cookie_from(&kept));
        let body = json!({
            "username": "root",
            "current_password": "secret-but-longer-1",
            "new_password": "secret-but-longer-2",
        });
        let changed = send(post("/api/admin/credentials", &body.to_string(), &cookie)).await;
        assert!(changed.starts_with("HTTP/1.1 200"), "{changed}");
        assert!(send(get(&app)).await.starts_with("HTTP/1.1 401"));
        let login = r#"{"username":"root","password":"secret-but-longer-2"}"#;

        // The way back in without phone or codes: rmail_ctl.
        assert!(two_factor::disable(&db_path, &two_factor::Admin).unwrap());
        assert!(
            send(post("/api/login", login, ""))
                .await
                .starts_with("HTTP/1.1 200")
        );
    }

    #[tokio::test]
    async fn updating_quota_keeps_existing_password() {
        let td = tempdir().unwrap();
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let db = Some(db_path.to_string_lossy().into_owned());
        for (method, body) in [
            (
                "POST",
                r#"{"address":"keep@example.test","password":"secret-password"}"#,
            ),
            ("PATCH", r#"{"address":"keep@example.test","quota_mib":10}"#),
        ] {
            let request = post("/api/accounts", body, "").replacen("POST", method, 1);
            let response = send_request_with_db(mail_root.clone(), request, db.clone()).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        let mailbox = rmail_common::db::get_mailbox(&db_path, "keep@example.test")
            .unwrap()
            .unwrap();
        assert!(mailbox.password_hash.is_some() && mailbox.scram.is_some());
        assert_eq!(mailbox.quota_bytes, Some(10 * 1024 * 1024));

        let body = r#"{"address":"missing@example.test","quota_mib":1}"#;
        let patch = format!(
            "PATCH /api/accounts HTTP/1.1\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = send_request_with_db(mail_root, patch, db).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }

    #[tokio::test]
    async fn accounts_are_changed_as_they_are_stored() {
        let td = tempdir().unwrap();
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        rmail_common::sqlite_pool::connection(&db_path)
            .unwrap()
            .execute(
                "INSERT INTO mailboxes (address) VALUES ('Old@example.test'), ('ann@example.test'),
                     ('Ann@example.test')",
                [],
            )
            .unwrap();
        let db = Some(db_path.to_string_lossy().into_owned());
        let send = |method: &str, path: &str, body: &str| {
            let request = post(path, body, "").replacen("POST", method, 1);
            send_request_with_db(mail_root.clone(), request, db.clone())
        };
        let new = r#"{"address":"New@example.test","password":"secret-password"}"#;
        assert!(
            send("POST", "/api/accounts", new)
                .await
                .starts_with("HTTP/1.1 200")
        );
        for taken in ["NEW@example.test", "old@example.test"] {
            let body = format!(r#"{{"address":"{taken}","password":"secret-password"}}"#);
            let response = send("POST", "/api/accounts", &body).await;
            assert!(response.contains("already"), "{response}");
        }
        for named in ["old@example.test", "New@example.test", "Ann@example.test"] {
            let body = format!(r#"{{"address":"{named}","quota_mib":1}}"#);
            let response = send("PATCH", "/api/accounts", &body).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        let mut names: Vec<_> = std::fs::read_dir(mail_root.join("example.test"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["Ann", "Old", "new"]);
        let gone = r#"{"address":"Ann@example.test"}"#;
        let response = send("DELETE", "/api/accounts", gone).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let left: Vec<_> = rmail_common::db::list_mailboxes(&db_path)
            .unwrap()
            .into_iter()
            .map(|mailbox| mailbox.address)
            .collect();
        assert_eq!(
            left,
            ["Old@example.test", "ann@example.test", "new@example.test"]
        );

        // Targets elsewhere keep their case.
        let alias = r#"{"address":"Team@example.test","targets":["Al.Far@Far.test"]}"#;
        send("POST", "/api/routing/alias", alias).await;
        let catchall = r#"{"domain":"example.test","target":"Al.Far@Far.test"}"#;
        send("POST", "/api/routing/catchall", catchall).await;
        assert_eq!(
            rmail_common::db::list_aliases(&db_path).unwrap(),
            [(
                "team@example.test".to_string(),
                vec!["Al.Far@far.test".to_string()]
            )]
        );
        assert_eq!(
            rmail_common::db::get_catchall(&db_path, "example.test").unwrap(),
            Some("Al.Far@far.test".to_string())
        );
    }

    #[tokio::test]
    async fn creating_an_existing_mailbox_is_refused_and_keeps_its_password() {
        let td = tempdir().unwrap();
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let db = Some(db_path.to_string_lossy().into_owned());
        let create = |address: &str, password: &str| {
            let body =
                json!({"address": address, "password": password, "quota_mib": 5}).to_string();
            send_request_with_db(
                mail_root.clone(),
                post("/api/accounts", &body, ""),
                db.clone(),
            )
        };
        let response = create("taken@example.test", "first-password").await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let before = rmail_common::db::get_mailbox(&db_path, "taken@example.test")
            .unwrap()
            .unwrap();

        let response = create("Taken@Example.Test", "second-password").await;
        assert!(response.starts_with("HTTP/1.1 409"), "{response}");
        assert!(
            response.contains("taken@example.test already has a mailbox"),
            "{response}"
        );
        let after = rmail_common::db::get_mailbox(&db_path, "taken@example.test")
            .unwrap()
            .unwrap();
        assert_eq!(after.password_hash, before.password_hash);
        assert_eq!(after.scram, before.scram);
    }

    #[tokio::test]
    async fn a_new_password_revokes_app_passwords_unless_asked_not_to() {
        use rmail_common::two_factor;
        const WHO: &str = "ann@example.test";
        let td = tempdir().unwrap();
        let mail_root = td.path().join("mail");
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let save = async |method: &str, body: serde_json::Value| {
            let request = post("/api/accounts", &body.to_string(), "").replacen("POST", method, 1);
            let db = Some(db_path.to_string_lossy().into_owned());
            let response = send_request_with_db(mail_root.clone(), request, db).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        };
        save(
            "POST",
            json!({"address": WHO, "password": "first-password"}),
        )
        .await;
        let (_, phone) = two_factor::create_app_password(&db_path, WHO, "Phone").unwrap();
        let works = || two_factor::check_app_password(&db_path, WHO, &phone).unwrap();
        // Other changes, and a new password that should not, leave it.
        save("PATCH", json!({"address": WHO, "quota_mib": 5})).await;
        assert!(works());
        save(
            "PATCH",
            json!({"address": WHO, "password": "second-password", "keep_app_passwords": true}),
        )
        .await;
        assert!(works());
        save(
            "PATCH",
            json!({"address": WHO, "password": "third-password"}),
        )
        .await;
        assert!(!works());
    }

    #[tokio::test]
    async fn queue_actions_reject_path_like_names() {
        let td = tempdir().unwrap();
        let response = send_request(
            td.path().to_path_buf(),
            post(
                "/api/queue/action",
                r#"{"action":"delete","spool":"failed","names":["../../x.eml"]}"#,
                "",
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }

    #[tokio::test]
    async fn feedback_reports_are_listed_and_deleted() {
        let td = tempdir().unwrap();
        let db_path = td.path().join("config.db");
        rmail_common::db::init_db(&db_path).unwrap();
        let report = rmail_common::feedback::FeedbackReport {
            feedback_type: "abuse".into(),
            reporter: Some("feedback@arf.example".into()),
            report_message_id: Some("r1@arf.example".into()),
            incidents: 2,
            ..Default::default()
        };
        let attribution = rmail_common::feedback::Attribution {
            account: Some("alice@example.test".into()),
            domain: Some("example.test".into()),
            method: Some("original-mail-from".into()),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let id = rmail_common::feedback::record(
            &db_path,
            "fbl@example.test",
            &report,
            &attribution,
            true,
            now,
        )
        .unwrap()
        .unwrap();
        let db = Some(db_path.to_string_lossy().into_owned());
        let listed = send_request_with_db(
            td.path().to_path_buf(),
            "GET /api/feedback?account=alice@example.test HTTP/1.1\r\nHost: localhost\r\n\r\n"
                .into(),
            db.clone(),
        )
        .await;
        assert!(listed.starts_with("HTTP/1.1 200"), "{listed}");
        let body: serde_json::Value =
            serde_json::from_str(listed.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["reports"][0]["account"], "alice@example.test");
        assert_eq!(body["senders"][0]["complaints"], 2);
        assert_eq!(body["threshold"], 5);

        let body = format!(r#"{{"id":{id}}}"#);
        let delete = |body: String| {
            format!(
                "DELETE /api/feedback HTTP/1.1\r\nHost: localhost\r\nX-Rmail-Admin: 1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let deleted =
            send_request_with_db(td.path().to_path_buf(), delete(body.clone()), db.clone()).await;
        assert!(deleted.starts_with("HTTP/1.1 200"), "{deleted}");
        let again = send_request_with_db(td.path().to_path_buf(), delete(body), db).await;
        assert!(again.starts_with("HTTP/1.1 404"), "{again}");
    }

    fn organization_db(td: &std::path::Path) -> String {
        let db_path = td.join("rmail.sqlite");
        rmail_common::db::init_db(&db_path).expect("init db");
        db_path.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn organization_overview_lists_catalog_and_reports_missing_daemon() {
        let td = tempdir().unwrap();
        let db = organization_db(td.path());
        let response = send_request_with_db(
            td.path().to_path_buf(),
            "GET /api/organization HTTP/1.1\r\nHost: localhost\r\n\r\n".into(),
            Some(db),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("bge-small-en-v1.5-q8_0.gguf"),
            "{response}"
        );
        assert!(response.contains("\"running\":false"), "{response}");
    }

    #[tokio::test]
    async fn organization_overview_never_returns_api_keys() {
        let td = tempdir().unwrap();
        let db = organization_db(td.path());
        let mut conn = rmail_common::settings::open(&db).unwrap();
        rmail_common::settings::write_raw(
            &mut conn,
            &BTreeMap::from([
                (
                    "classifier.openrouter_api_key".to_string(),
                    Some(serde_json::Value::from("sk-or-secret-123")),
                ),
                (
                    "classifier.chat_provider".to_string(),
                    Some(serde_json::Value::from("jev")),
                ),
            ]),
        )
        .unwrap();
        let response = send_request_with_db(
            td.path().to_path_buf(),
            "GET /api/organization HTTP/1.1\r\nHost: localhost\r\n\r\n".into(),
            Some(db),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            !response.contains("sk-or-secret-123"),
            "API key leaked: {response}"
        );
        assert!(
            response.contains("\"openrouter_api_key\":true"),
            "{response}"
        );
        assert!(response.contains("\"chat_provider\":\"jev\""), "{response}");
    }

    #[tokio::test]
    async fn organization_activate_requires_installed_models_of_the_right_kind() {
        let td = tempdir().unwrap();
        let db = organization_db(td.path());
        let models = rmail_common::classifier_models::models_dir(td.path());
        fs::create_dir_all(&models).unwrap();
        fs::write(models.join("embed.gguf"), b"gguf").unwrap();

        let missing = send_request_with_db(
            td.path().to_path_buf(),
            post(
                "/api/organization/activate",
                r#"{"embed_model":"absent.gguf"}"#,
                "",
            ),
            Some(db.clone()),
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 422"), "{missing}");

        let traversal = send_request_with_db(
            td.path().to_path_buf(),
            post(
                "/api/organization/activate",
                r#"{"embed_model":"../rmail.sqlite"}"#,
                "",
            ),
            Some(db.clone()),
        )
        .await;
        assert!(traversal.starts_with("HTTP/1.1 422"), "{traversal}");

        let ok = send_request_with_db(
            td.path().to_path_buf(),
            post(
                "/api/organization/activate",
                r#"{"enabled":true,"embed_model":"embed.gguf"}"#,
                "",
            ),
            Some(db.clone()),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("\"reloaded\":false"), "{ok}");
        let conn = rmail_common::settings::open(&db).unwrap();
        assert_eq!(
            rmail_common::settings::get_string(&conn, "classifier.embed_model")
                .unwrap()
                .as_deref(),
            Some("embed.gguf")
        );

        let refused = send_request_with_db(
            td.path().to_path_buf(),
            post("/api/organization/delete", r#"{"file":"embed.gguf"}"#, ""),
            Some(db.clone()),
        )
        .await;
        assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
        assert!(models.join("embed.gguf").exists());
    }

    #[tokio::test]
    async fn organization_rejects_unsafe_downloads() {
        let td = tempdir().unwrap();
        let db = organization_db(td.path());
        for body in [
            r#"{"file":"m.gguf","url":"http://example.test/m.gguf","kind":"embedding"}"#,
            r#"{"file":"../m.gguf","url":"https://example.test/m.gguf","kind":"embedding"}"#,
            r#"{"catalog_id":"nope"}"#,
        ] {
            let response = send_request_with_db(
                td.path().to_path_buf(),
                post("/api/organization/download", body, ""),
                Some(db.clone()),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 400"), "{body}: {response}");
        }
    }

    #[tokio::test]
    async fn organization_tests_are_proxied_to_the_daemon_socket() {
        let td = tempdir().unwrap();
        let db = organization_db(td.path());
        let socket = rmail_common::classifier_control::socket_path(td.path());
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            tokio::io::AsyncBufReadExt::read_line(&mut tokio::io::BufReader::new(read), &mut line)
                .await
                .unwrap();
            let request: rmail_common::classifier_control::Request =
                serde_json::from_str(line.trim()).unwrap();
            assert_eq!(
                request,
                rmail_common::classifier_control::Request::TestChat {
                    text: "Your flight".into(),
                    folders: vec!["Travel".into(), "Receipts".into()],
                }
            );
            write
                .write_all(b"{\"ok\":true,\"data\":{\"folder\":\"Travel\",\"confidence\":0.9}}\n")
                .await
                .unwrap();
        });
        let response = send_request_with_db(
            td.path().to_path_buf(),
            post(
                "/api/organization/test",
                r#"{"kind":"chat","text":"Your flight","folders":["Travel"," ","Receipts"]}"#,
                "",
            ),
            Some(db),
        )
        .await;
        daemon.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"folder\":\"Travel\""), "{response}");
    }

    fn store_settings(db: &std::path::Path, values: &[(&str, serde_json::Value)]) {
        let mut conn = rmail_common::settings::open(db).unwrap();
        rmail_common::settings::update(
            &mut conn,
            &values
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone()))
                .collect(),
        )
        .unwrap();
    }

    fn discovery_state(td: &tempfile::TempDir, mode: &str) -> Arc<api::AdminState> {
        let db = td.path().join("rmail.db");
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "alice@example.com", None, None, None).unwrap();
        let config = td.path().join("rmail.toml");
        fs::write(
            &config,
            format!(
                "[global]\nmail_root = \"{root}\"\ndb_path = \"{db}\"\n",
                root = td.path().display(),
                db = db.display(),
            ),
        )
        .unwrap();
        store_settings(
            &db,
            &[
                ("global.hostname", json!("mail.example.com")),
                ("global.listeners.imaps", json!(["[::]:993"])),
                ("global.listeners.submission", json!(["[::]:587"])),
                ("security.mta_sts_mode", json!(mode)),
            ],
        );
        let mut state = api::AdminState::new(
            td.path().to_path_buf(),
            Some(db.display().to_string()),
            test_admin(),
            ReadinessConfig::default(),
        );
        state.config_path = Some(config.display().to_string());
        Arc::new(state)
    }

    #[tokio::test]
    async fn discovery_endpoints_answer_for_hosted_domains_only() {
        let td = tempdir().unwrap();
        let state = discovery_state(&td, "testing");

        let policy = send_to_state(
            state.clone(),
            "t",
            "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.com\r\n\r\n".into(),
        )
        .await;
        assert!(policy.starts_with("HTTP/1.1 200"), "{policy}");
        let lower = policy.to_ascii_lowercase();
        assert!(lower.contains("cache-control: no-store"), "{policy}");
        assert!(
            lower.contains("x-content-type-options: nosniff"),
            "{policy}"
        );
        assert!(
            policy.ends_with(
                "version: STSv1\r\nmode: testing\r\nmx: mail.example.com\r\nmax_age: 604800\r\n"
            ),
            "{policy}"
        );
        for request in [
            "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.other.test\r\n\r\n",
            "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] {
            let response = send_to_state(state.clone(), "t", request.into()).await;
            assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        }

        let tb = send_to_state(
            state.clone(),
            "t",
            "GET /mail/config-v1.1.xml?emailaddress=alice@example.com HTTP/1.1\r\nHost: autoconfig.example.com\r\n\r\n".into(),
        )
        .await;
        assert!(tb.starts_with("HTTP/1.1 200"), "{tb}");
        assert!(tb.contains("<hostname>mail.example.com</hostname>"), "{tb}");
        assert!(
            tb.contains("<port>993</port>") && tb.contains("<port>587</port>"),
            "{tb}"
        );
        let unknown = send_to_state(
            state.clone(),
            "t",
            "GET /mail/config-v1.1.xml?emailaddress=x@unknown.test HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(unknown.starts_with("HTTP/1.1 404"), "{unknown}");

        // Outlook posts without the admin CSRF header.
        let body = "<Autodiscover><Request><EMailAddress>alice@example.com</EMailAddress></Request></Autodiscover>";
        let pox = send_to_state(
            state.clone(),
            "t",
            format!(
                "POST /autodiscover/autodiscover.xml HTTP/1.1\r\nHost: autodiscover.example.com\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(pox.starts_with("HTTP/1.1 200"), "{pox}");
        assert!(
            pox.contains("<LoginName>alice@example.com</LoginName>"),
            "{pox}"
        );

        // Unicode domains match the ASCII form stored for a hosted IDN.
        rmail_common::db::add_mailbox(
            td.path().join("rmail.db"),
            "bob@bücher.example",
            None,
            None,
            None,
        )
        .unwrap();
        let tb = send_to_state(
            state.clone(),
            "t",
            "GET /mail/config-v1.1.xml?emailaddress=bob%40B%C3%BCcher.example HTTP/1.1\r\n\r\n"
                .into(),
        )
        .await;
        assert!(tb.starts_with("HTTP/1.1 200"), "{tb}");
        let body = "<Autodiscover><Request><EMailAddress>bob@bücher.example</EMailAddress></Request></Autodiscover>";
        let pox = send_to_state(
            state.clone(),
            "t",
            format!(
                "POST /autodiscover/autodiscover.xml HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(pox.starts_with("HTTP/1.1 200"), "{pox}");

        // Autoconfig is also served over plain HTTP; MTA-STS is not.
        let http = send_http(
            state.clone(),
            "GET /mail/config-v1.1.xml?emailaddress=alice@example.com HTTP/1.1\r\nHost: autoconfig.example.com\r\n\r\n",
        )
        .await;
        assert!(http.starts_with("HTTP/1.1 200"), "{http}");
        assert!(
            http.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{http}"
        );
        let http_sts = send_http(
            state,
            "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.com\r\n\r\n",
        )
        .await;
        assert!(http_sts.starts_with("HTTP/1.1 301"), "{http_sts}");
    }

    #[tokio::test]
    async fn zone_file_and_auth_test_answer_only_for_hosted_domains() {
        let td = tempdir().unwrap();
        let mut state = Arc::into_inner(discovery_state(&td, "testing")).unwrap();
        state.file_admin = Some(("admin".into(), hash("correct horse battery")));
        let state = Arc::new(state);
        let basic = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "admin:correct horse battery",
        );
        let get =
            |path: &str| format!("GET {path} HTTP/1.1\r\nAuthorization: Basic {basic}\r\n\r\n");

        // What the summary of a new mailbox tells its user to enter.
        let records = send_to_state(state.clone(), "t", get("/api/discovery")).await;
        assert!(
            records.contains(r#""imap":{"port":993,"security":"tls"}"#)
                && records.contains(r#""smtp":{"port":587,"security":"starttls"}"#),
            "{records}"
        );

        let zone = send_to_state(
            state.clone(),
            "t",
            get("/api/discovery/zone?domain=Example.com"),
        )
        .await;
        assert!(zone.starts_with("HTTP/1.1 200"), "{zone}");
        let lower = zone.to_ascii_lowercase();
        assert!(
            lower.contains("content-disposition: attachment; filename=\"example.com.zone\""),
            "{zone}"
        );
        assert!(zone.contains("$ORIGIN example.com."), "{zone}");
        assert!(
            zone.contains("example.com.\tIN\tMX\t10 mail.example.com."),
            "{zone}"
        );
        assert!(
            zone.contains("example.com.\tIN\tTXT\t\"v=spf1 mx -all\""),
            "{zone}"
        );

        // An internationalized domain is found however it is spelled.
        rmail_common::db::add_mailbox(
            td.path().join("rmail.db"),
            "anna@xn--bcher-kva.example",
            None,
            None,
            None,
        )
        .unwrap();
        for spelling in ["xn--bcher-kva.example", "b%C3%BCcher.example"] {
            let idn = send_to_state(
                state.clone(),
                "t",
                get(&format!("/api/discovery/zone?domain={spelling}")),
            )
            .await;
            assert!(idn.starts_with("HTTP/1.1 200"), "{spelling}: {idn}");
            assert!(idn.contains("$ORIGIN xn--bcher-kva.example."), "{idn}");
        }

        // Not hosted here, or no domain at all: nothing to export, and the
        // request's text never reaches a header.
        for path in [
            "/api/discovery/zone?domain=elsewhere.example",
            "/api/discovery/zone?domain=x%22%0d%0aX-Injected:%201",
            "/api/discovery/zone",
        ] {
            let missing = send_to_state(state.clone(), "t", get(path)).await;
            assert!(missing.starts_with("HTTP/1.1 404"), "{path}: {missing}");
            assert!(!missing.contains("X-Injected"), "{missing}");
        }
        let anonymous = send_to_state(
            state.clone(),
            "t",
            "GET /api/discovery/zone?domain=example.com HTTP/1.1\r\n\r\n".into(),
        )
        .await;
        assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");

        // The authentication test refuses other people's domains before
        // looking anything up.
        let foreign = send_to_state(
            state,
            "t",
            post(
                "/api/dns-checks/test",
                r#"{"domain":"elsewhere.example"}"#,
                &format!("Authorization: Basic {basic}\r\n"),
            ),
        )
        .await;
        assert!(foreign.starts_with("HTTP/1.1 404"), "{foreign}");
        assert!(foreign.contains("not hosted here"), "{foreign}");
    }

    #[tokio::test]
    async fn mta_sts_is_not_published_when_mode_is_none() {
        let td = tempdir().unwrap();
        let response = send_to_state(
            discovery_state(&td, "none"),
            "t",
            "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.com\r\n\r\n".into(),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }

    /// `{outcome, ...}` of the messages API for this query, or its refusal.
    async fn messages(root: &Path, db: &Path, credentials: &str, query: &str) -> (u16, String) {
        let response = send_request_with_db(
            root.to_path_buf(),
            format!("GET /api/messages{query} HTTP/1.1\r\nHost: localhost\r\n{credentials}\r\n"),
            Some(db.to_string_lossy().into_owned()),
        )
        .await;
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, body.to_string())
    }

    #[tokio::test]
    async fn messages_api_searches_and_tells_histories() {
        use rmail_common::message_trace::{Facts, Outcome};
        use rmail_common::tracking::{TrackingEvent, TrackingHub, record};

        let td = tempdir().unwrap();
        let root = td.path();
        let db = root.join("rmail.db");
        rmail_common::db::init_db(&db).unwrap();
        // Nothing has been recorded: an answer, not an error.
        let (status, body) = messages(root, &db, "", "").await;
        assert_eq!(status, 200, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["messages"], json!([]));
        assert_eq!(page["kept"]["searchable_since_ms"], json!(null));
        assert_eq!(page["kept"]["days"], json!(30));

        drop(TrackingHub::start(root, "smtpd").unwrap());
        let events = (0..3).map(|number| {
            let facts = Facts {
                sender: Some("ann@remote.test".to_string()),
                ..Facts::of(format!("bob{number}@example.test"), Outcome::Delivered)
            };
            TrackingEvent::about(
                "smtpd",
                format!("message-{number}"),
                "message",
                "stored",
                facts,
            )
        });
        record(root, events.collect()).unwrap();

        let (status, body) =
            messages(root, &db, "", "?q=ann%40remote.test&role=sender&limit=2").await;
        assert_eq!(status, 200, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["messages"].as_array().unwrap().len(), 2);
        let next = page["next"].as_str().unwrap();
        let (_, body) = messages(
            root,
            &db,
            "",
            &format!("?q=remote.test&after={next}&limit=2"),
        )
        .await;
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["messages"][0]["id"], "message-0");
        assert_eq!(page["next"], json!(null));
        for (query, count) in [
            ("?q=remote.test&role=recipient", 0),
            ("?q=bob1&outcome=delivered", 1),
            ("?outcome=waiting", 0),
            ("?q=%25", 0),
            ("?to=5", 0),
        ] {
            let (status, body) = messages(root, &db, "", query).await;
            assert_eq!(status, 200, "{query}: {body}");
            let page: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(page["messages"].as_array().unwrap().len(), count, "{query}");
        }
        for query in [
            "?role=boss",
            "?outcome=lost",
            "?from=yesterday",
            "?after=x",
            "?limit=-1",
            "/show",
        ] {
            let (status, body) = messages(root, &db, "", query).await;
            assert_eq!(status, 400, "{query}: {body}");
        }

        let (status, body) = messages(root, &db, "", "/show?id=message-1").await;
        assert_eq!(status, 200, "{body}");
        let history: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            history["message"]["recipients"][0]["address"],
            "bob1@example.test"
        );
        assert_eq!(history["steps"].as_array().unwrap().len(), 1);
        let (status, _) = messages(root, &db, "", "/show?id=message-9").await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn messages_api_is_for_administrators_only() {
        let td = tempdir().unwrap();
        let root = td.path();
        let db = root.join("rmail.db");
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "user@example.test", Some("plain:secret"), None, None)
            .unwrap();
        let basic = |who: &str| {
            let encoded = base64::Engine::encode(&base64::prelude::BASE64_STANDARD, who);
            format!("Authorization: Basic {encoded}\r\n")
        };
        for credentials in [
            // Anonymous: a header that keeps `as_test_admin` from signing in.
            "Authorization: \r\n".to_string(),
            "Cookie: rmail_admin=made-up\r\n".to_string(),
            basic("user@example.test:secret"),
            basic("admin:secret"),
        ] {
            for query in ["", "?q=user%40example.test", "/show?id=message-1"] {
                let (status, body) = messages(root, &db, &credentials, query).await;
                assert_eq!(status, 401, "{credentials}{query}: {body}");
            }
        }
        let (status, _) = messages(root, &db, &basic("admin:test"), "").await;
        assert_eq!(status, 200);
    }
}
