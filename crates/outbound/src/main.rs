use anyhow::Context;
use chrono::Utc;
use once_cell::sync::Lazy;
use rmail_common::config::OutboundConfig;
use rmail_common::message_trace::{Facts, Link, Outcome};
use rmail_common::tracking::{TrackingEvent, TrackingHub, new_tracking_id};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{error::Error, fmt};
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OnceCell};
use tokio::task::JoinSet;
use trust_dns_resolver::TokioAsyncResolver;
use trust_dns_resolver::error::{ResolveError, ResolveErrorKind};
use trust_dns_resolver::proto::op::{Query, ResponseCode};
use trust_dns_resolver::proto::rr::{Name, RecordType};
mod dane;
#[cfg(test)]
mod dns_tests;
mod hybrid;
mod local;

use hybrid::KeyExchange;

// Trait object helper so the outbound worker can swap plain and TLS streams dynamically.
trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

const MAX_QUEUE_METADATA_BYTES: usize = 64 * 1024;
const BDAT_CHUNK_BYTES: usize = 64 * 1024;
/// Message lines are sent with DATA in blocks of about this size.
const DATA_BLOCK_BYTES: usize = 32 * 1024;
const MAX_MTA_STS_POLICY_BYTES: usize = 64 * 1024;
const MAX_MTA_STS_CACHE_ENTRIES: usize = 1_024;
const DNS_CACHE_ENTRIES: usize = 4_096;
const DNS_POSITIVE_MAX_TTL: Duration = Duration::from_secs(60 * 60);
const DNS_NEGATIVE_MIN_TTL: Duration = Duration::from_secs(5);
const DNS_NEGATIVE_MAX_TTL: Duration = Duration::from_secs(5 * 60);

static OUTBOUND_RESOLVER: OnceCell<TokioAsyncResolver> = OnceCell::const_new();
/// Name sent in EHLO/HELO: `global.hostname` or the system hostname
/// (RFC 5321 section 4.1.1.1 requires the client's FQDN).
static HELO_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `security.dane_enabled`: authenticate MX hosts with DNSSEC TLSA records.
static DANE_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The settings database, which holds the delivery routes.
static DB_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
/// To know return addresses of forwarded mail, as smtpd does.
static SRS: std::sync::OnceLock<rmail_common::recipient::Srs> = std::sync::OnceLock::new();

fn helo_name() -> &'static str {
    HELO_NAME.get_or_init(rmail_common::config::system_hostname)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MtaStsMode {
    Enforce,
    Testing,
    None,
}

#[derive(Debug, Clone)]
struct MtaStsPolicy {
    mode: MtaStsMode,
    mx: Vec<String>,
    max_age: Duration,
}

impl MtaStsPolicy {
    /// The policy as TLS reports name it, a line per field.
    fn describe(&self) -> String {
        let mode = match self.mode {
            MtaStsMode::Enforce => "enforce",
            MtaStsMode::Testing => "testing",
            MtaStsMode::None => "none",
        };
        let mut lines = vec!["version: STSv1".to_string(), format!("mode: {mode}")];
        lines.extend(self.mx.iter().map(|mx| format!("mx: {mx}")));
        lines.push(format!("max_age: {}", self.max_age.as_secs()));
        lines.join("\n")
    }
}

#[derive(Debug, Clone)]
struct CachedMtaStsPolicy {
    /// The `id` in the `_mta-sts` TXT record when the policy was fetched.
    id: String,
    policy: MtaStsPolicy,
    expires: Instant,
}

static MTA_STS_CACHE: Lazy<Mutex<HashMap<String, CachedMtaStsPolicy>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn configure_resolver_options(
    mut options: trust_dns_resolver::config::ResolverOpts,
    require_dnssec: bool,
) -> trust_dns_resolver::config::ResolverOpts {
    options.validate = require_dnssec;
    // For names that `host_addresses` leaves to the search list. The default
    // asks for AAAA only when there is no A record.
    options.ip_strategy = trust_dns_resolver::config::LookupIpStrategy::Ipv4AndIpv6;
    options.cache_size = DNS_CACHE_ENTRIES;
    options.positive_max_ttl = Some(DNS_POSITIVE_MAX_TTL);
    options.negative_min_ttl = Some(DNS_NEGATIVE_MIN_TTL);
    options.negative_max_ttl = Some(DNS_NEGATIVE_MAX_TTL);
    options
}

async fn outbound_resolver() -> anyhow::Result<&'static TokioAsyncResolver> {
    OUTBOUND_RESOLVER
        .get_or_try_init(|| async {
            let require_dnssec = std::env::var("RMAIL_REQUIRE_DNSSEC")
                .map(|value| {
                    let value = value.to_ascii_lowercase();
                    value != "0" && value != "false"
                })
                .unwrap_or(false);
            let (config, options) = trust_dns_resolver::system_conf::read_system_conf()
                .context("reading system dns config")?;
            TokioAsyncResolver::tokio(config, configure_resolver_options(options, require_dnssec))
                .context("creating dns resolver")
        })
        .await
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MessageRequirements {
    smtp_utf8: bool,
    eight_bit_mime: bool,
    binary_mime: bool,
}

#[derive(Debug)]
struct QueuedMessage {
    envelope_from: Option<String>,
    envelope_to: String,
    body_offset: u64,
    body_len: u64,
    requirements: MessageRequirements,
    require_tls: bool,
    dsn: rmail_common::outbound::DsnOptions,
    relay: RelayParameters,
    /// The sender was not authenticated when the message was accepted, so
    /// reports about it never return the body.
    unverified_sender: bool,
    /// This server wrote the message, to report on another.
    own_report: bool,
}

/// Envelope parameters passed on to next hops that advertise them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RelayParameters {
    /// RFC 6710 MT-PRIORITY.
    mt_priority: Option<i8>,
    /// RFC 2852 DELIVERBY deadline.
    deliver_by: Option<rmail_common::outbound::DeliverBy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DestinationKey {
    host: String,
    port: u16,
    /// The relay account a pooled session authenticated as.
    user: Option<String>,
}

/// A next hop for one delivery: an MX host, or a relay from a route.
struct Target {
    host: String,
    port: u16,
    implicit_tls: bool,
    /// AUTH PLAIN credentials for a relay route.
    auth: Option<(String, String)>,
}

impl Target {
    fn mx(host: &str) -> Self {
        Self {
            host: host.trim_end_matches('.').to_string(),
            port: 25,
            implicit_tls: false,
            auth: None,
        }
    }
}

struct SmtpConnection {
    reader: BufReader<Box<dyn AsyncStream>>,
    capabilities: SmtpCapabilities,
    tls: dane::TlsAuth,
    connection_id: String,
    peer_addr: Option<String>,
    local_addr: Option<String>,
    /// MAIL FROM transactions started on this session (RFC 9422 MAILMAX).
    transactions: u32,
    /// Why a server that offers TLS is spoken to without it.
    tls_failure: Option<String>,
}

/// What to do with a server's offer of STARTTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartTls {
    /// Encrypt or fail: something demands TLS for this delivery.
    Insist,
    /// Encrypt if that works.
    Prefer,
    /// Encryption was tried on an earlier connection and failed.
    Skip,
}

/// TLS failed in a way that ends the connection. The server may still take
/// mail without TLS on a new one.
#[derive(Debug)]
struct TlsUnusable {
    reason: String,
    /// The hybrid key exchange may be the reason ([`hybrid::HelloRefused`]).
    hello_refused: bool,
    /// Our own server refused the message without TLS.
    refused_by_us: bool,
}

impl TlsUnusable {
    fn new(reason: String) -> Self {
        Self {
            reason,
            hello_refused: false,
            refused_by_us: false,
        }
    }
}

impl fmt::Display for TlsUnusable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl Error for TlsUnusable {}

/// The error of a session that goes on `without` something because of
/// `tls_failure`. A refusal may then only mean that the server insists on TLS,
/// which works again soon, so it is not a verdict on the message unless it
/// says so.
fn blame_tls(error: anyhow::Error, tls_failure: &str, without: &str) -> anyhow::Error {
    match error.downcast_ref::<SmtpReplyError>() {
        Some(reply) if reply.is_permanent() && !reply.concerns_the_message() => {
            let reason = format!("{tls_failure}; without {without}: {reply}");
            let refused_by_us = reply.from_us;
            TlsUnusable {
                refused_by_us,
                ..TlsUnusable::new(reason)
            }
            .into()
        }
        _ => error,
    }
}

struct DeliveryTrace<'a> {
    hub: &'a TrackingHub,
    connection_id: &'a str,
    message_id: &'a str,
    peer_addr: Option<String>,
    local_addr: Option<String>,
    bytes_in: u64,
    bytes_out: u64,
}

impl DeliveryTrace<'_> {
    fn emit(&self, kind: &str, phase: &str, detail: Option<String>, code: Option<u16>) {
        let mut event = TrackingEvent::new("outbound", self.connection_id, "outbound", kind, phase);
        event.message_id = Some(self.message_id.to_string());
        event.peer_addr = self.peer_addr.clone();
        event.local_addr = self.local_addr.clone();
        event.detail = detail;
        event.smtp_code = code;
        event.bytes_in = self.bytes_in;
        event.bytes_out = self.bytes_out;
        self.hub.emit(event);
    }

    fn command(&mut self, phase: &str, command: &str, bytes: usize) {
        self.bytes_out = self.bytes_out.saturating_add(bytes as u64);
        self.emit("command", phase, Some(command.trim_end().to_string()), None);
    }

    fn reply(&mut self, phase: &str, code: u16, response: &str) {
        rmail_common::metrics::inc_smtp_response(
            rmail_common::metrics::SmtpDirection::Outbound,
            code,
        );
        self.bytes_in = self.bytes_in.saturating_add(response.len() as u64);
        self.emit(
            "reply",
            phase,
            Some(response.trim().to_string()),
            Some(code),
        );
    }
}

#[derive(Clone)]
struct ConnectionPool {
    idle: Arc<Mutex<HashMap<DestinationKey, Vec<SmtpConnection>>>>,
    max_per_destination: usize,
    max_total: usize,
}

impl ConnectionPool {
    fn new(max_per_destination: usize, max_total: usize) -> Self {
        Self {
            idle: Arc::new(Mutex::new(HashMap::new())),
            max_per_destination,
            max_total,
        }
    }

    async fn take(&self, key: &DestinationKey) -> Option<SmtpConnection> {
        let mut idle = self.idle.lock().await;
        let connection = idle.get_mut(key).and_then(Vec::pop);
        if idle.get(key).is_some_and(Vec::is_empty) {
            idle.remove(key);
        }
        connection
    }

    async fn recycle(&self, key: DestinationKey, connection: SmtpConnection) {
        // The next message tries TLS again.
        if connection.tls_failure.is_some() {
            return;
        }
        // RFC 9422: a session that used up the server's MAILMAX is closed.
        if connection
            .capabilities
            .mail_max
            .is_some_and(|max| connection.transactions >= max)
        {
            return;
        }
        let mut idle = self.idle.lock().await;
        let total = idle.values().map(Vec::len).sum::<usize>();
        if total >= self.max_total {
            return;
        }
        let connections = idle.entry(key).or_default();
        if connections.len() < self.max_per_destination {
            connections.push(connection);
        }
    }
}

// Simple outbound delivery worker: scans <mail_root>/outbound/queue, moves files to inflight,
// parses envelope metadata (X-RMail-Envelope-From/To) and performs a minimal SMTP conversation
// to the recipient domain. Failures are moved to failed/ for manual inspection / retry.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rmail_common::logfile::record_exit(run().await)
}

async fn run() -> anyhow::Result<()> {
    let mail_root = std::env::var("RMAIL_MAIL_ROOT").unwrap_or_else(|_| "./mail".to_string());
    let base = PathBuf::from(mail_root);
    rmail_common::logfile::open(&base, "outbound")?;
    let _metrics_task = rmail_common::metrics::spawn_prometheus_snapshot_task(&base, "outbound")?;
    let maildrop_dir = base.join("outbound").join("maildrop");
    let queue_dir = maildrop_dir.join("queue");
    let inflight_dir = maildrop_dir.join("inflight");
    let sent_dir = base.join("outbound").join("sent");
    let failed_dir = base.join("outbound").join("failed");

    tokio::fs::create_dir_all(&queue_dir).await?;
    tokio::fs::create_dir_all(&inflight_dir).await?;
    tokio::fs::create_dir_all(&sent_dir).await?;
    tokio::fs::create_dir_all(&failed_dir).await?;
    let mut tls_report_setup: Option<(PathBuf, String)> = None;
    let mut submission_address = None;
    let mut queue_policy = OutboundConfig::default();
    let tracking_config = match std::env::var("RMAIL_CONFIG") {
        Ok(path) => {
            let cfg = rmail_common::config::Config::load(&path)
                .with_context(|| format!("loading configuration from {path}"))?;
            rmail_common::runtime::set_log_level(cfg.global.log_level.as_deref());
            let _ = HELO_NAME.set(cfg.global.server_hostname());
            if let Err(error) = rmail_common::settings::record_service_start(&cfg, "outbound") {
                rmail_common::structured_log!("warn", "outbound", "service_state_failed", { "error": format!("{error:#}") });
            }
            DANE_ENABLED.store(cfg.security.dane_enabled, Ordering::Relaxed);
            queue_policy = cfg.outbound;
            // DSNs and TLS reports are DKIM-signed like any queued mail.
            rmail_common::dkim::use_database(&cfg.global.db_path);
            let _ = DB_PATH.set(PathBuf::from(&cfg.global.db_path));
            let srs_key = rmail_common::settings::open(&cfg.global.db_path)
                .and_then(|mut conn| rmail_common::settings::internal_secret(&mut conn, "srs_key"))
                .context("loading the SRS key")?;
            let _ = SRS.set(rmail_common::recipient::Srs {
                domain: cfg.security.srs_domain.clone(),
                key: srs_key.into_bytes(),
            });
            // Scheduled messages are released through the submission
            // service, as their senders' own submissions.
            submission_address = rmail_common::local_submit::local_submission_address(
                &cfg.global.submission_listeners(),
            );
            if cfg.security.tls_rpt_enabled {
                tls_report_setup = Some((
                    PathBuf::from(&cfg.global.db_path),
                    cfg.global.server_hostname(),
                ));
            }
            cfg.global.tracking
        }
        Err(_) => rmail_common::config::TrackingConfig::default(),
    };
    let tracking = Arc::new(TrackingHub::start_with_config(
        &base,
        "outbound",
        tracking_config,
    ));

    let recovered = tokio::task::spawn_blocking({
        let maildrop_dir = maildrop_dir.clone();
        move || rmail_queue_manager::recover_abandoned_inflight(&maildrop_dir)
    })
    .await
    .context("joining inflight recovery task")??;
    if recovered != 0 {
        rmail_common::structured_log!(
            "info",
            "outbound",
            "inflight_recovered",
            { "messages": recovered }
        );
    }

    let library = tokio::task::spawn_blocking(hybrid::library)
        .await
        .context("asking OpenSSL what it can do")?;
    rmail_common::structured_log!(
        "info",
        "outbound",
        "tls_library",
        { "name": library.name, "offers_hybrid": library.offers_hybrid }
    );
    // Only the security check reads it.
    if let Err(error) = library.save(&base) {
        rmail_common::structured_log!("warn", "outbound", "tls_library_not_noted", { "error": format!("{error:#}") });
    }

    rmail_common::structured_log!(
        "info",
        "outbound",
        "queue_opened",
        { "path": queue_dir.display().to_string() }
    );
    let per_dest_limit = positive_env("RMAIL_PER_DEST_LIMIT", 5);
    let max_concurrent_deliveries = positive_env("RMAIL_OUTBOUND_CONCURRENCY", 20);
    let max_idle_per_destination = positive_env("RMAIL_IDLE_CONNECTIONS_PER_DEST", 2);
    let max_idle_connections =
        positive_env("RMAIL_MAX_IDLE_CONNECTIONS", max_concurrent_deliveries);
    let dead_letter_days: u64 = std::env::var("RMAIL_DEAD_LETTER_DAYS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let dead_letter_secs = (dead_letter_days.saturating_mul(24 * 3600)) as i64;
    rmail_common::structured_log!(
        "info",
        "outbound",
        "worker_started",
        {
            "max_concurrent_deliveries": max_concurrent_deliveries,
            "per_destination_limit": per_dest_limit,
            "max_idle_per_destination": max_idle_per_destination,
            "max_idle_connections": max_idle_connections
        }
    );

    let (stop_releasing, release_stopped) = tokio::sync::oneshot::channel::<()>();
    let release_handle = submission_address.map(|address| {
        tokio::spawn(release_held_task(base.clone(), address, async {
            let _ = release_stopped.await;
        }))
    });
    let tls_report_db = tls_report_setup.as_ref().map(|(path, _)| path.clone());
    let tls_report_handle = tls_report_setup
        .map(|(db_path, hostname)| tokio::spawn(tls_report_task(base.clone(), db_path, hostname)));
    let mut deliveries = JoinSet::new();
    let shutdown_signal = rmail_common::runtime::wait_for_shutdown_signal();
    tokio::pin!(shutdown_signal);
    let connections = ConnectionPool::new(max_idle_per_destination, max_idle_connections);
    rmail_common::heartbeat::spawn(&base, "outbound");
    let mut queue = rmail_queue_manager::QueueIndex::new(&maildrop_dir);
    let mut next_metrics = Instant::now();
    let mut next_dead_letter_cleanup = Instant::now() + Duration::from_secs(60);
    loop {
        let now = Instant::now();
        if now >= next_metrics {
            let md = maildrop_dir.clone();
            tokio::task::spawn_blocking(move || match rmail_queue_manager::collect_metrics(&md) {
                Ok(metrics) => rmail_common::structured_log!(
                    "info", "outbound", "queue_metrics",
                    {
                        "queued": metrics.queued,
                        "inflight": metrics.inflight,
                        "sent": metrics.sent,
                        "failed": metrics.failed,
                        "dead": metrics.dead
                    }
                ),
                Err(error) => rmail_common::structured_log!(
                    "error", "outbound", "metrics_collection_failed",
                    { "error": error.to_string() }
                ),
            });
            next_metrics = now + Duration::from_secs(60);
        }
        if now >= next_dead_letter_cleanup {
            let md = maildrop_dir.clone();
            let secs = dead_letter_secs;
            let sent_secs = queue_policy.sent_retention_seconds();
            tokio::task::spawn_blocking(move || {
                match rmail_queue_manager::remove_old_sent(&md, sent_secs) {
                    Ok(0) => {}
                    Ok(removed) => rmail_common::structured_log!(
                        "info", "outbound", "sent_cleanup",
                        { "messages_removed": removed }
                    ),
                    Err(error) => rmail_common::structured_log!(
                        "error", "outbound", "sent_cleanup_failed",
                        { "error": format!("{error:#}") }
                    ),
                }
                match rmail_queue_manager::dead_letter_cleanup(&md, secs) {
                    Ok(moved) => rmail_common::structured_log!(
                        "info", "outbound", "dead_letter_cleanup",
                        { "messages_moved": moved }
                    ),
                    Err(error) => rmail_common::structured_log!(
                        "error", "outbound", "dead_letter_cleanup_failed",
                        { "error": error.to_string() }
                    ),
                }
            });
            next_dead_letter_cleanup = now + Duration::from_secs(60);
        }

        queue = start_etrn_queue_runs(&base, &maildrop_dir, queue).await;
        // Set when there is room for a delivery but no message to deliver.
        let mut look_again = None;
        while deliveries.len() < max_concurrent_deliveries {
            let claimed;
            (queue, claimed) = claim_one(&maildrop_dir, queue, per_dest_limit).await;
            let (inflight_eml, inflight_json) = match claimed {
                Ok(claimed) => claimed,
                Err(wait) => {
                    look_again = Some(wait);
                    break;
                }
            };
            deliveries.spawn(process_claim(
                inflight_eml,
                inflight_json,
                base.clone(),
                queue_dir.clone(),
                sent_dir.clone(),
                failed_dir.clone(),
                connections.clone(),
                tracking.clone(),
                queue_policy,
            ));
        }

        if deliveries.is_empty() {
            tokio::select! {
                signal = &mut shutdown_signal => {
                    signal?;
                    break;
                }
                _ = tokio::time::sleep(look_again.unwrap_or_default()) => {}
            }
            continue;
        }

        // A message that arrives, or falls due, does not wait for the
        // deliveries under way: one of them may take minutes.
        let next_maintenance = next_metrics.min(next_dead_letter_cleanup);
        let next_look = look_again.map_or(next_maintenance, |wait| {
            next_maintenance.min(Instant::now() + wait)
        });
        tokio::select! {
            signal = &mut shutdown_signal => {
                signal?;
                break;
            }
            completed = deliveries.join_next() => {
                if let Some(Err(error)) = completed {
                    rmail_common::structured_log!(
                        "error", "outbound", "delivery_task_join_failed",
                        { "error": error.to_string() }
                    );
                }
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_look)) => {}
        }
    }

    rmail_common::structured_log!(
        "info", "outbound", "shutdown_requested",
        { "active_deliveries": deliveries.len() }
    );
    // Started first: it has until systemd loses patience, counted from now.
    drop(stop_releasing);
    let drained = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(completed) = deliveries.join_next().await {
            if let Err(error) = completed {
                rmail_common::structured_log!(
                    "error", "outbound", "shutdown_delivery_join_failed",
                    { "error": error.to_string() }
                );
            }
        }
    })
    .await
    .is_ok();
    if !drained {
        rmail_common::structured_log!(
            "warn", "outbound", "shutdown_drain_timed_out",
            { "recoverable_inflight_deliveries": deliveries.len() }
        );
        deliveries.abort_all();
        while deliveries.join_next().await.is_some() {}
    }
    if let Some(handle) = tls_report_handle {
        handle.abort();
    }
    if let Some(handle) = release_handle {
        let _ = handle.await;
    }
    if let Some(db_path) = tls_report_db
        && let Err(error) = rmail_common::tlsrpt::flush(&db_path)
    {
        rmail_common::structured_log!(
            "error", "outbound", "tlsrpt_flush_failed", { "error": error.to_string() }
        );
    }
    tracking.finish(Duration::from_secs(5));
    Ok(())
}

/// Make queued mail for the nodes named in ETRN requests (RFC 1985) due
/// now. Runs in the claim loop, so no message is claimed meanwhile; the
/// idle loop polls every few seconds, which bounds how long a run waits.
async fn start_etrn_queue_runs(
    base: &Path,
    maildrop_dir: &Path,
    mut queue: rmail_queue_manager::QueueIndex,
) -> rmail_queue_manager::QueueIndex {
    let base = base.to_path_buf();
    let run = tokio::task::spawn_blocking(move || {
        let started = rmail_common::etrn::take_requests(&base).and_then(|nodes| {
            let messages = queue.start_queue_runs(&nodes)?;
            Ok((nodes, messages))
        });
        (queue, started)
    })
    .await;
    let (queue, started) = match run {
        Ok((queue, started)) => (queue, Ok(started)),
        Err(error) => (
            rmail_queue_manager::QueueIndex::new(maildrop_dir),
            Err(error),
        ),
    };
    match started {
        Ok(Ok((nodes, _))) if nodes.is_empty() => {}
        Ok(Ok((nodes, messages))) => rmail_common::structured_log!(
            "info", "outbound", "etrn_queue_run_started",
            {
                "nodes": nodes.iter().map(rmail_common::etrn::Node::display).collect::<Vec<_>>(),
                "messages": messages
            }
        ),
        Ok(Err(error)) => rmail_common::structured_log!(
            "error", "outbound", "etrn_queue_run_failed", { "error": format!("{error:#}") }
        ),
        Err(error) => rmail_common::structured_log!(
            "error", "outbound", "etrn_queue_run_failed", { "error": error.to_string() }
        ),
    }
    queue
}

/// Release scheduled messages (RFC 4865 FUTURERELEASE, JMAP delayed send)
/// when their time comes; see `rmail_common::hold`.
async fn release_held_task(
    base: PathBuf,
    submission: std::net::SocketAddr,
    stop: impl Future<Output = ()>,
) {
    let root = base.clone();
    match tokio::task::spawn_blocking(move || rmail_common::hold::recover(&root)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(recovered)) => rmail_common::structured_log!(
            "info", "outbound", "held_recovered", { "messages": recovered }
        ),
        Ok(Err(error)) => rmail_common::structured_log!(
            "error", "outbound", "held_recovery_failed", { "error": format!("{error:#}") }
        ),
        Err(error) => rmail_common::structured_log!(
            "error", "outbound", "held_recovery_failed", { "error": error.to_string() }
        ),
    }
    rmail_common::hold::Releaser::new(&base, submission)
        .run(stop, rmail_common::hold::STOP_GRACE)
        .await;
}

/// How long to wait after a claim failed.
const CLAIM_RETRY: Duration = Duration::from_secs(5);

fn positive_env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

/// Choose a retry delay from the SMTP reply class, with longer minimum delays
/// for conditions that are unlikely to clear quickly. The three-digit reply is
/// authoritative for transient/permanent classification; enhanced status only
/// refines retry pacing for transient replies.
fn retry_backoff_seconds(attempts: u32, enhanced_status: Option<&str>, longest: i64) -> i64 {
    let exponential = rmail_queue_manager::next_backoff_seconds(attempts, longest);
    let delay = match enhanced_status {
        Some(status) if status.starts_with("4.2.") => exponential.max(15 * 60),
        Some(status) if status.starts_with("4.7.") => exponential.max(5 * 60),
        Some(status) if status.starts_with("4.4.") => exponential.max(2 * 60),
        _ => exponential,
    };
    delay.min(longest)
}

/// How soon to try again when a mailbox or database of this server was in use
/// by somebody else, which is a matter of moments.
const LOCAL_BUSY_SECONDS: i64 = 15;

/// When a message whose control record has no usable arrival time was queued: its
/// file's modification time. Without this, a lost or damaged record would
/// read as a message from 1970 and expire at once.
async fn arrival_from_file(path: &Path) -> i64 {
    let now = Utc::now().timestamp();
    tokio::fs::metadata(path)
        .await
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|age| age.as_secs() as i64)
        .filter(|modified| (1..=now).contains(modified))
        .unwrap_or(now)
}

/// Claim the next message, or tell how long to wait before asking again. The
/// queue's index comes back with the answer; after a panic it is a new one.
async fn claim_one(
    maildrop_dir: &Path,
    mut queue: rmail_queue_manager::QueueIndex,
    per_dest_limit: usize,
) -> (
    rmail_queue_manager::QueueIndex,
    Result<(PathBuf, PathBuf), Duration>,
) {
    let claim = tokio::task::spawn_blocking(move || {
        let claimed = match queue.claim(per_dest_limit) {
            Ok(Some(claimed)) => Ok(claimed),
            Ok(None) => Err(queue.look_again()),
            Err(error) => {
                rmail_common::structured_log!(
                    "error", "outbound", "queue_claim_failed",
                    { "error": error.to_string() }
                );
                Err(CLAIM_RETRY)
            }
        };
        (queue, claimed)
    })
    .await;
    claim.unwrap_or_else(|error| {
        rmail_common::structured_log!(
            "error", "outbound", "queue_claim_join_failed",
            { "error": error.to_string() }
        );
        (
            rmail_queue_manager::QueueIndex::new(maildrop_dir),
            Err(CLAIM_RETRY),
        )
    })
}

async fn write_control(
    path: &Path,
    control: &rmail_common::outbound::QueueControl,
) -> anyhow::Result<()> {
    let path = path.to_path_buf();
    let control = control.clone();
    tokio::task::spawn_blocking(move || rmail_queue_manager::write_control_atomic(&path, &control))
        .await
        .context("joining control-sidecar write")??;
    Ok(())
}

async fn move_spool_message(source: &Path, destination: &Path) -> anyhow::Result<()> {
    let source = source.to_path_buf();
    let destination = destination.to_path_buf();
    tokio::task::spawn_blocking(move || {
        rmail_queue_manager::move_message_and_control(&source, &destination)
    })
    .await
    .context("joining spool transition")??;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_claim(
    inflight_eml: PathBuf,
    inflight_json: PathBuf,
    base: PathBuf,
    queue_dir: PathBuf,
    sent_dir: PathBuf,
    failed_dir: PathBuf,
    connections: ConnectionPool,
    tracking: Arc<TrackingHub>,
    policy: OutboundConfig,
) {
    let fname = inflight_eml
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("unknown")
        .to_string();
    let mut control = match tokio::fs::read_to_string(&inflight_json).await {
        Ok(serialized) => serde_json::from_str(&serialized)
            .unwrap_or_else(|_| rmail_common::outbound::QueueControl::default_with_timestamp(0)),
        Err(_) => rmail_common::outbound::QueueControl::default_with_timestamp(0),
    };
    // Neither time can be in the future, unless the clock was wrong when it
    // was written. Left alone, it would put off expiry until then.
    let now = Utc::now().timestamp();
    if (1..=now).contains(&control.created_at) {
        let waited = now.saturating_sub(control.queued_since());
        rmail_common::metrics::observe_queue_delay(Duration::from_secs(waited.max(0) as u64));
    } else {
        control.created_at = arrival_from_file(&inflight_eml).await;
    }
    control.requeued_at = control.requeued_at.map(|at| at.min(now));
    control.attempts = control.attempts.saturating_add(1);
    let connection_id = new_tracking_id("outbound");
    let tracking_message_id = control.tracking_id.clone();
    if let Err(error) = write_control(&inflight_json, &control).await {
        rmail_common::structured_log!(
            "error", "outbound", "attempt_persist_failed",
            {
                "connection_id": connection_id,
                "message_id": tracking_message_id,
                "spool_file": fname,
                "error": error.to_string()
            }
        );
        let destination = queue_dir.join(&fname);
        if let Err(error) = move_spool_message(&inflight_eml, &destination).await {
            rmail_common::structured_log!(
                "error", "outbound", "queue_return_failed",
                {
                    "connection_id": connection_id,
                    "message_id": tracking_message_id,
                    "spool_file": fname,
                    "error": error.to_string()
                }
            );
        }
        return;
    }

    let inspected = inspect_queued_message(&inflight_eml).await;
    let deliver_by = inspected
        .as_ref()
        .ok()
        .and_then(|message| message.relay.deliver_by);
    let null_sender = inspected
        .as_ref()
        .is_ok_and(|message| message.envelope_from.is_none());
    let envelope = inspected.as_ref().ok().map(|message| Facts {
        sender: Some(message.envelope_from.clone().unwrap_or_default()),
        recipient: Some(message.envelope_to.clone()),
        queue_file: Some(fname.clone()),
        ..Default::default()
    });
    let emit = |phase: &str, outcome, detail: Option<String>, code: Option<u16>, facts: Facts| {
        let mut event =
            TrackingEvent::new("outbound", &connection_id, "outbound", "delivery", phase);
        event.message_id = Some(tracking_message_id.clone());
        event.detail = detail;
        event.smtp_code = code;
        event.facts = envelope.as_ref().map(|envelope| {
            Box::new(Facts {
                sender: envelope.sender.clone(),
                recipient: envelope.recipient.clone(),
                queue_file: envelope.queue_file.clone(),
                outcome: Some(outcome),
                ..facts
            })
        });
        tracking.emit(event);
    };
    let attempt = Facts {
        attempt: Some(control.attempts),
        ..Default::default()
    };
    let note = format!("attempt {} for {fname}", control.attempts);
    emit("attempting", Outcome::Waiting, Some(note), None, attempt);
    let own_report = inspected.as_ref().is_ok_and(|message| message.own_report);
    let queued = inspected.as_ref().ok().map(|message| {
        let queued = local::Message {
            from: message.envelope_from.clone(),
            to: message.envelope_to.clone(),
            body: Vec::new(),
            own_report,
            require_tls: message.require_tls,
            tracking_id: control.tracking_id.clone(),
        };
        (queued, message.body_offset)
    });
    // Sent to the address, it would reach those who have it once more.
    let partly_filed = !control.filed_for.is_empty();
    let outcome = match inspected {
        Ok(_) if partly_filed => Err(anyhow::anyhow!(local::NOT_TO_ALL)),
        Ok(message) => {
            process_file(
                &inflight_eml,
                message,
                &connections,
                &tracking,
                &control.tracking_id,
            )
            .await
        }
        Err(error) => Err(error),
    };
    let now = Utc::now().timestamp();
    // RFC 2852 section 4.1.3: past a BY;R deadline no further attempts are
    // made and the failure DSN says 5.4.7.
    let return_deadline_passed = deliver_by.is_some_and(|by| {
        by.mode == rmail_common::outbound::DeliverByMode::Return && now >= by.deadline
    });
    // RFC 5321 section 4.5.4.1: what counts is how long the message has been
    // tried, not how often.
    let age = now.saturating_sub(control.queued_since());
    let lifetime = policy.lifetime_seconds(null_sender);
    let expires_at = control.queued_since().saturating_add(lifetime);
    // Set while the message waits for something on this server to be put
    // right; until then it is not given up.
    let mut undecided = false;
    // Set when a database of this server was only in use just now.
    let mut busy_here = false;
    let outcome = match (outcome, queued) {
        (Err(failure), Some((queued, body_offset)))
            if !return_deadline_passed
                && (partly_filed || went_astray(&failure, own_report, age, now >= expires_at)) =>
        {
            let (filed_for, filed) = file_locally(
                &base,
                &inflight_eml,
                body_offset,
                queued,
                &control.filed_for,
            )
            .await;
            control.filed_for = filed_for;
            match filed {
                Ok(local::Filed::Done) => Ok(Handoff {
                    remote_mta: helo_name().to_string(),
                    dsn: false,
                    deliver_by_relayed: false,
                    filed: true,
                }),
                // What the address stands for has changed.
                Ok(local::Filed::NotHere) if partly_filed => {
                    Err(permanent_delivery_error(local::NOT_TO_ALL, None))
                }
                Ok(local::Filed::NotHere) => Err(failure),
                Ok(local::Filed::Waiting { reason, full }) => {
                    // Its sender hears of it when its time is over. Nobody
                    // hears of a report that is given up.
                    undecided = !full && null_sender;
                    busy_here = rmail_common::sqlite_pool::is_busy(&reason);
                    // Without the reason itself, which names files here.
                    let mut said = if full {
                        "the mailbox is full"
                    } else {
                        "the mailbox cannot be written at the moment"
                    }
                    .to_string();
                    if !control.filed_for.is_empty() {
                        said = format!("{}; {said}", local::NOT_TO_ALL);
                    }
                    Err(reason.context(said))
                }
                Err(error) => {
                    undecided = true;
                    busy_here = rmail_common::sqlite_pool::is_busy(&error);
                    rmail_common::structured_log!(
                        "error", "outbound", "local_lookup_failed",
                        {
                            "connection_id": connection_id,
                            "message_id": tracking_message_id,
                            "spool_file": fname,
                            "error": format!("{error:#}")
                        }
                    );
                    Err(anyhow::anyhow!(
                        "{failure}; whether the recipient is on this server cannot be looked up at the moment"
                    ))
                }
            }
        }
        (outcome, _) => outcome,
    };
    match outcome {
        Ok(handoff) => {
            let facts = Facts {
                host: Some(handoff.remote_mta.clone()),
                ..Default::default()
            };
            let note = Some(fname.clone());
            emit("delivered", Outcome::Delivered, note, Some(250), facts);
            // RFC 3461 §6.2.3: a DSN-capable next hop now owns success
            // reports. RFC 2852 asks for a relayed DSN when the deadline
            // stops being tracked or a trace was requested.
            let kind = if handoff.filed {
                DeliveryNotificationKind::Delivered
            } else {
                DeliveryNotificationKind::Relayed {
                    remote_mta: &handoff.remote_mta,
                    deliver_by: handoff.deliver_by_relayed,
                }
            };
            if (!handoff.dsn || handoff.deliver_by_relayed)
                && let Err(error) =
                    queue_delivery_notification(&base, &inflight_eml, &control, kind).await
            {
                rmail_common::structured_log!(
                    "error", "outbound", "success_dsn_queue_failed",
                    {
                        "connection_id": connection_id,
                        "message_id": tracking_message_id,
                        "spool_file": fname,
                        "error": error.to_string()
                    }
                );
            }
            let destination = sent_dir.join(&fname);
            if let Err(error) = move_spool_message(&inflight_eml, &destination).await {
                rmail_common::structured_log!(
                    "error", "outbound", "sent_transition_failed",
                    {
                        "connection_id": connection_id,
                        "message_id": tracking_message_id,
                        "spool_file": fname,
                        "error": error.to_string()
                    }
                );
            }
        }
        Err(failure) => {
            let smtp_failure = failure
                .chain()
                .find_map(|cause| cause.downcast_ref::<SmtpReplyError>());
            let policy_failure = failure
                .chain()
                .find_map(|cause| cause.downcast_ref::<PermanentDeliveryError>());
            let permanent = is_definitive(&failure) || return_deadline_passed;
            control.last_smtp_code = smtp_failure.map(|failure| failure.code);
            control.last_enhanced_status = smtp_failure
                .and_then(|failure| failure.enhanced_status.clone())
                .or_else(|| policy_failure.and_then(|failure| failure.enhanced_status.clone()))
                .or_else(|| {
                    let full = failure.is::<rmail_common::imap_state::StorageQuotaExceeded>();
                    full.then(|| "4.2.2".to_string())
                });
            let mut error_message = failure.to_string();
            if return_deadline_passed && policy_failure.is_none() {
                control.last_enhanced_status = Some("5.4.7".to_string());
                error_message = format!("delivery time expired (DELIVERBY); {error_message}");
            }
            let terminal = permanent || (now >= expires_at && !undecided);
            if terminal && !permanent {
                error_message = format!(
                    "not delivered within {} hours; {error_message}",
                    lifetime / 3600
                );
            }
            control.last_error = Some(error_message.clone());
            rmail_common::structured_log!(
                "warn", "outbound", "delivery_failed",
                {
                    "connection_id": connection_id,
                    "message_id": tracking_message_id,
                    "spool_file": fname,
                    "attempt": control.attempts,
                    "smtp_code": control.last_smtp_code,
                    "enhanced_status": control.last_enhanced_status,
                    "error": error_message
                }
            );

            let destination = if terminal {
                control.next_try = None;
                failed_dir.join(&fname)
            } else {
                let mut next_try = now
                    + if busy_here {
                        LOCAL_BUSY_SECONDS
                    } else {
                        retry_backoff_seconds(
                            control.attempts,
                            control.last_enhanced_status.as_deref(),
                            policy.max_retry_interval_seconds(),
                        )
                    };
                // The last attempt is made when the message expires, not up
                // to a whole interval later.
                if !undecided {
                    next_try = next_try.min(expires_at);
                }
                // Try again when a DELIVERBY deadline falls before the next
                // retry, so its DSN goes out on time.
                if let Some(by) = deliver_by.filter(|by| by.deadline > now) {
                    next_try = next_try.min(by.deadline);
                }
                control.next_try = Some(next_try);
                queue_dir.join(&fname)
            };
            let (phase, outcome) = if terminal {
                ("failed", Outcome::Bounced)
            } else {
                ("retry_scheduled", Outcome::Waiting)
            };
            let facts = Facts {
                due_at: control.next_try,
                ..Default::default()
            };
            emit(
                phase,
                outcome,
                control.last_error.clone(),
                control.last_smtp_code,
                facts,
            );
            let send_delay_notification = !terminal
                && !control.delay_notification_sent
                && policy
                    .delay_notice_seconds()
                    .is_some_and(|notice_after| age >= notice_after);
            if send_delay_notification {
                control.delay_notification_sent = true;
            }
            // RFC 2852 section 4.1.3: one delayed DSN (4.4.7) when a BY;N
            // deadline passes; delivery attempts go on.
            let send_deadline_notification = !terminal
                && !control.deliver_by_notified
                && deliver_by.is_some_and(|by| {
                    by.mode == rmail_common::outbound::DeliverByMode::Notify && now >= by.deadline
                });
            if send_deadline_notification {
                control.deliver_by_notified = true;
            }

            if let Err(error) = write_control(&inflight_json, &control).await {
                rmail_common::structured_log!(
                    "error", "outbound", "failure_state_persist_failed",
                    {
                        "connection_id": connection_id,
                        "message_id": tracking_message_id,
                        "spool_file": fname,
                        "error": error.to_string()
                    }
                );
                return;
            }
            if send_delay_notification
                && let Err(error) = queue_delivery_notification(
                    &base,
                    &inflight_eml,
                    &control,
                    DeliveryNotificationKind::Delay,
                )
                .await
            {
                rmail_common::structured_log!(
                    "error", "outbound", "delay_dsn_queue_failed",
                    {
                        "connection_id": connection_id,
                        "message_id": tracking_message_id,
                        "spool_file": fname,
                        "error": error.to_string()
                    }
                );
            }
            if send_deadline_notification
                && let Err(error) = queue_delivery_notification(
                    &base,
                    &inflight_eml,
                    &control,
                    DeliveryNotificationKind::DeadlinePassed,
                )
                .await
            {
                rmail_common::structured_log!(
                    "error", "outbound", "deliver_by_dsn_queue_failed",
                    {
                        "connection_id": connection_id,
                        "message_id": tracking_message_id,
                        "spool_file": fname,
                        "error": error.to_string()
                    }
                );
            }
            match move_spool_message(&inflight_eml, &destination).await {
                Ok(()) if terminal => {
                    if let Err(error) =
                        queue_failure_notification(&base, &destination, &control).await
                    {
                        rmail_common::structured_log!(
                            "error", "outbound", "failure_dsn_queue_failed",
                            {
                                "connection_id": connection_id,
                                "message_id": tracking_message_id,
                                "spool_file": fname,
                                "error": error.to_string()
                            }
                        );
                    }
                }
                Ok(()) => {}
                Err(error) => {
                    rmail_common::structured_log!(
                        "error", "outbound", "failure_transition_failed",
                        {
                            "connection_id": connection_id,
                            "message_id": tracking_message_id,
                            "spool_file": fname,
                            "error": error.to_string()
                        }
                    );
                }
            }
        }
    }
}

/// Whether to look for the recipient on this server ([`local`]) after an
/// attempt failed: it did so on the way to a server, rather than at one, and
/// for long enough. What a server answered stands, since the sender hears of
/// it. Nobody hears of an `own_report` that is given up, so for one of those
/// the answer of another server does not count: it is not the one that has
/// the mailbox. Our own refuses for the recipient, by their rules.
fn went_astray(failure: &anyhow::Error, own_report: bool, age: i64, expired: bool) -> bool {
    let refused_by_us = failure.chain().any(|cause| {
        cause
            .downcast_ref::<SmtpReplyError>()
            .is_some_and(|reply| reply.from_us)
            || cause
                .downcast_ref::<TlsUnusable>()
                .is_some_and(|failure| failure.refused_by_us)
    });
    if refused_by_us {
        return false;
    }
    let reply = failure
        .chain()
        .find_map(|cause| cause.downcast_ref::<SmtpReplyError>());
    if let Some(reply) = reply {
        return own_report && (reply.is_permanent() || expired);
    }
    expired || is_definitive(failure) || (age >= local::PATIENCE && !ends_attempt(failure))
}

/// File a message that found no server in the mailboxes its recipient stands
/// for, if they are on this server ([`local::file`]). Also returns who has it
/// now: those in `have`, and whom it reached.
async fn file_locally(
    base: &Path,
    eml: &Path,
    body_offset: u64,
    mut message: local::Message,
    have: &[String],
) -> (Vec<String>, anyhow::Result<local::Filed>) {
    let have = have.to_vec();
    let Some(db_path) = DB_PATH.get() else {
        return (have, Ok(local::Filed::NotHere));
    };
    let read = async {
        let mut body = open_message_body(eml, body_offset).await?;
        body.read_to_end(&mut message.body).await?;
        anyhow::Ok(())
    };
    if let Err(error) = read.await {
        return (have, Err(error));
    }
    let mail_root = base.to_path_buf();
    let mut reached = have.clone();
    tokio::task::spawn_blocking(move || {
        let srs = SRS.get().cloned().unwrap_or_default();
        let filed = local::file(db_path, &mail_root, &srs, &message, &mut reached);
        (reached, filed)
    })
    .await
    .unwrap_or_else(|error| (have, Err(error.into())))
}

async fn process_file(
    path: &Path,
    message: QueuedMessage,
    connections: &ConnectionPool,
    tracking: &TrackingHub,
    tracking_id: &str,
) -> anyhow::Result<Handoff> {
    if let Some(by) = message.relay.deliver_by
        && by.mode == rmail_common::outbound::DeliverByMode::Return
        && Utc::now().timestamp() >= by.deadline
    {
        return Err(permanent_delivery_error(
            "delivery time expired (DELIVERBY)",
            Some("5.4.7"),
        ));
    }
    deliver_to_remote(path, message, connections, tracking, tracking_id).await
}

async fn inspect_queued_message(path: &Path) -> anyhow::Result<QueuedMessage> {
    let file = File::open(path)
        .await
        .with_context(|| format!("opening queued message {}", path.display()))?;
    let file_len = file.metadata().await?.len();
    let mut reader = BufReader::new(file);
    let metadata = read_queue_metadata(&mut reader).await?;
    let body_offset = metadata.len() as u64;
    if body_offset > file_len {
        anyhow::bail!("queued message metadata extends beyond the file");
    }
    let QueueMetadata {
        envelope_from,
        envelope_to,
        require_tls,
        dsn,
        relay,
        unverified_sender,
        own_report,
    } = parse_queue_metadata(&metadata)?;
    let body_len = file_len - body_offset;
    let requirements =
        scan_message_requirements(path, body_offset, envelope_from.as_deref(), &envelope_to)
            .await?;
    Ok(QueuedMessage {
        envelope_from,
        envelope_to,
        body_offset,
        body_len,
        requirements,
        require_tls,
        dsn,
        relay,
        unverified_sender,
        own_report,
    })
}

async fn read_queue_metadata(reader: &mut BufReader<File>) -> anyhow::Result<Vec<u8>> {
    let mut metadata = Vec::new();
    loop {
        let (consumed, complete) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                anyhow::bail!("queued message has no metadata terminator");
            }
            if metadata.len() >= MAX_QUEUE_METADATA_BYTES {
                anyhow::bail!("queued message metadata is too large");
            }
            let remaining = MAX_QUEUE_METADATA_BYTES - metadata.len();
            let mut consumed = 0;
            let mut complete = false;
            for byte in available.iter().copied().take(remaining) {
                metadata.push(byte);
                consumed += 1;
                if metadata.ends_with(b"\r\n\r\n") || metadata.ends_with(b"\n\n") {
                    complete = true;
                    break;
                }
            }
            (consumed, complete)
        };
        reader.consume(consumed);
        if complete {
            return Ok(metadata);
        }
        if metadata.len() >= MAX_QUEUE_METADATA_BYTES {
            anyhow::bail!("queued message metadata is too large");
        }
    }
}

/// What the lines before a queued message say, see [`QueuedMessage`].
struct QueueMetadata {
    envelope_from: Option<String>,
    envelope_to: String,
    require_tls: bool,
    dsn: rmail_common::outbound::DsnOptions,
    relay: RelayParameters,
    unverified_sender: bool,
    own_report: bool,
}

fn parse_queue_metadata(metadata: &[u8]) -> anyhow::Result<QueueMetadata> {
    let metadata =
        std::str::from_utf8(metadata).context("queued message metadata is not valid UTF-8")?;
    let mut envelope_from = None;
    let mut envelope_to = None;
    let mut require_tls = false;
    let mut dsn = rmail_common::outbound::DsnOptions::default();
    let mut relay = RelayParameters::default();
    let mut unverified_sender = false;
    let mut own_report = false;
    for raw_line in metadata.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.contains('\r') || line.starts_with([' ', '\t']) {
            anyhow::bail!("invalid queued message metadata line");
        }
        if let Some(value) = line.strip_prefix("X-RMail-Envelope-From:") {
            if envelope_from.is_some() {
                anyhow::bail!("queued message has multiple envelope senders");
            }
            let value = value.trim();
            if value.is_empty() {
                anyhow::bail!("queued message envelope sender is empty");
            }
            envelope_from = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("X-RMail-Envelope-To:") {
            if envelope_to.is_some() {
                anyhow::bail!("queued message has multiple envelope recipients");
            }
            let value = value.trim();
            if value.is_empty() {
                anyhow::bail!("queued message envelope recipient is empty");
            }
            envelope_to = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("X-RMail-Require-TLS:") {
            if require_tls || !value.trim().eq_ignore_ascii_case("yes") {
                anyhow::bail!("invalid or duplicate REQUIRETLS queue metadata");
            }
            require_tls = true;
        } else if let Some(value) = line.strip_prefix("X-RMail-Unverified-Sender:") {
            if unverified_sender || !value.trim().eq_ignore_ascii_case("yes") {
                anyhow::bail!("invalid or duplicate unverified-sender queue metadata");
            }
            unverified_sender = true;
        } else if let Some(value) = line.strip_prefix("X-RMail-Own-Report:") {
            if own_report || !value.trim().eq_ignore_ascii_case("yes") {
                anyhow::bail!("invalid or duplicate own-report queue metadata");
            }
            own_report = true;
        } else if let Some(value) = line.strip_prefix("X-RMail-DSN-Envelope-ID:") {
            if dsn.envelope_id.is_some() {
                anyhow::bail!("duplicate DSN envelope ID queue metadata");
            }
            dsn.envelope_id = Some(rmail_common::outbound::decode_xtext(value.trim())?);
        } else if let Some(value) = line.strip_prefix("X-RMail-DSN-Return:") {
            if dsn.return_content.is_some() {
                anyhow::bail!("duplicate DSN return queue metadata");
            }
            dsn.return_content = Some(if value.trim().eq_ignore_ascii_case("FULL") {
                rmail_common::outbound::DsnReturn::Full
            } else if value.trim().eq_ignore_ascii_case("HDRS") {
                rmail_common::outbound::DsnReturn::Headers
            } else {
                anyhow::bail!("invalid DSN return queue metadata");
            });
        } else if let Some(value) = line.strip_prefix("X-RMail-DSN-Notify:") {
            if dsn.notify.is_some() {
                anyhow::bail!("duplicate DSN notify queue metadata");
            }
            let value = value.trim();
            let mut notify = rmail_common::outbound::DsnNotify::default();
            for item in value.split(',') {
                if item.eq_ignore_ascii_case("NEVER") {
                    notify.never = true;
                } else if item.eq_ignore_ascii_case("SUCCESS") {
                    notify.success = true;
                } else if item.eq_ignore_ascii_case("FAILURE") {
                    notify.failure = true;
                } else if item.eq_ignore_ascii_case("DELAY") {
                    notify.delay = true;
                } else {
                    anyhow::bail!("invalid DSN notify queue metadata");
                }
            }
            if notify.never == (notify.success || notify.failure || notify.delay) {
                anyhow::bail!("invalid DSN notify combination in queue metadata");
            }
            dsn.notify = Some(notify);
        } else if let Some(value) = line.strip_prefix("X-RMail-MT-Priority:") {
            let priority: i8 = value
                .trim()
                .parse()
                .context("invalid MT-PRIORITY queue metadata")?;
            if relay.mt_priority.is_some() || !(-9..=9).contains(&priority) {
                anyhow::bail!("invalid or duplicate MT-PRIORITY queue metadata");
            }
            relay.mt_priority = Some(priority);
        } else if let Some(value) = line.strip_prefix("X-RMail-Deliver-By:") {
            if relay.deliver_by.is_some() {
                anyhow::bail!("duplicate DELIVERBY queue metadata");
            }
            relay.deliver_by = Some(rmail_common::outbound::DeliverBy::decode(value)?);
        } else if let Some(value) = line.strip_prefix("X-RMail-DSN-Original-Recipient:") {
            if dsn.original_recipient.is_some() {
                anyhow::bail!("duplicate DSN original recipient queue metadata");
            }
            let (address_type, address) = value
                .trim()
                .split_once(';')
                .context("invalid DSN original recipient queue metadata")?;
            if address_type.is_empty()
                || !address_type
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                anyhow::bail!("invalid DSN original recipient address type");
            }
            dsn.original_recipient = Some((
                address_type.to_ascii_lowercase(),
                rmail_common::outbound::decode_xtext(address)?,
            ));
        }
    }
    let envelope_to = envelope_to
        .ok_or_else(|| anyhow::anyhow!("no envelope recipient found in queued message"))?;
    Ok(QueueMetadata {
        envelope_from,
        envelope_to,
        require_tls,
        dsn,
        relay,
        unverified_sender,
        own_report,
    })
}

struct MessageAnalyzer {
    header_complete: bool,
    previous_header_bytes: [u8; 3],
    header_contains_non_ascii: bool,
    contains_non_ascii: bool,
    requires_binarymime: bool,
    pending_cr: bool,
    line_len: usize,
}

impl MessageAnalyzer {
    fn observe(&mut self, byte: u8) {
        if byte > 0x7f {
            self.contains_non_ascii = true;
            if !self.header_complete {
                self.header_contains_non_ascii = true;
            }
        }
        if !self.header_complete {
            if byte == b'\n'
                && (self.previous_header_bytes[2] == b'\n'
                    || self.previous_header_bytes == *b"\r\n\r")
            {
                self.header_complete = true;
            }
            self.previous_header_bytes = [
                self.previous_header_bytes[1],
                self.previous_header_bytes[2],
                byte,
            ];
        }

        if self.requires_binarymime {
            return;
        }
        if self.pending_cr {
            self.pending_cr = false;
            if byte == b'\n' {
                if self.line_len > 998 {
                    self.requires_binarymime = true;
                }
                self.line_len = 0;
                return;
            }
            self.requires_binarymime = true;
        }
        match byte {
            b'\r' => self.pending_cr = true,
            b'\n' | 0 => self.requires_binarymime = true,
            _ => {
                self.line_len = self.line_len.saturating_add(1);
                if self.line_len > 998 {
                    self.requires_binarymime = true;
                }
            }
        }
    }

    fn finish(mut self, envelope_from: Option<&str>, recipient: &str) -> MessageRequirements {
        if self.pending_cr || self.line_len > 998 {
            self.requires_binarymime = true;
        }
        MessageRequirements {
            smtp_utf8: envelope_from.is_some_and(|sender| !sender.is_ascii())
                || !recipient.is_ascii()
                || self.header_contains_non_ascii,
            eight_bit_mime: self.contains_non_ascii && !self.requires_binarymime,
            binary_mime: self.requires_binarymime,
        }
    }
}

async fn scan_message_requirements(
    path: &Path,
    body_offset: u64,
    envelope_from: Option<&str>,
    recipient: &str,
) -> anyhow::Result<MessageRequirements> {
    let mut file = open_message_body(path, body_offset).await?;
    let mut analyzer = MessageAnalyzer {
        header_complete: false,
        previous_header_bytes: [0; 3],
        header_contains_non_ascii: false,
        contains_non_ascii: false,
        requires_binarymime: false,
        pending_cr: false,
        line_len: 0,
    };
    let mut buffer = [0u8; BDAT_CHUNK_BYTES];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        for byte in &buffer[..read] {
            analyzer.observe(*byte);
        }
    }
    Ok(analyzer.finish(envelope_from, recipient))
}

async fn open_message_body(path: &Path, body_offset: u64) -> anyhow::Result<File> {
    let mut file = File::open(path)
        .await
        .with_context(|| format!("opening queued message body {}", path.display()))?;
    file.seek(SeekFrom::Start(body_offset)).await?;
    Ok(file)
}

async fn queue_failure_notification(
    mail_root: &Path,
    failed_message: &Path,
    control: &rmail_common::outbound::QueueControl,
) -> anyhow::Result<()> {
    queue_delivery_notification(
        mail_root,
        failed_message,
        control,
        DeliveryNotificationKind::Failure,
    )
    .await
}

#[derive(Clone, Copy)]
enum DeliveryNotificationKind<'a> {
    /// Handed to a next hop that does not support DSN (RFC 3461 §6.2.3.3);
    /// a DSN-capable next hop reports success itself.
    Relayed {
        remote_mta: &'a str,
        /// Required by RFC 2852 section 4.1.4 (BY;N to a next hop without
        /// DELIVERBY, or the T trace modifier) rather than by NOTIFY.
        deliver_by: bool,
    },
    /// Filed in its mailbox right here.
    Delivered,
    Delay,
    /// RFC 2852 BY;N: the deadline passed; delivery attempts go on.
    DeadlinePassed,
    Failure,
}

/// The next hop that accepted a message.
struct Handoff {
    remote_mta: String,
    /// The next hop advertised DSN, so NOTIFY/RET/ENVID/ORCPT went with it.
    dsn: bool,
    /// RFC 2852 section 4.1.4 asks for a relayed DSN for this hand-off.
    deliver_by_relayed: bool,
    /// There was none: the message is in its mailbox ([`local::file`]).
    filed: bool,
}

async fn queue_delivery_notification(
    mail_root: &Path,
    queued_message: &Path,
    control: &rmail_common::outbound::QueueControl,
    kind: DeliveryNotificationKind<'_>,
) -> anyhow::Result<()> {
    let message = inspect_queued_message(queued_message).await?;
    let Some(original_sender) = message.envelope_from.clone() else {
        // RFC 5321 null reverse paths are used for bounces specifically to
        // prevent notification loops. Do not generate a second notification.
        return Ok(());
    };
    let requested = match (message.dsn.notify.as_ref(), kind) {
        (Some(notify), _) if notify.never => false,
        (
            _,
            DeliveryNotificationKind::Relayed {
                deliver_by: true, ..
            },
        ) => true,
        (
            Some(notify),
            DeliveryNotificationKind::Relayed { .. } | DeliveryNotificationKind::Delivered,
        ) => notify.success,
        (
            Some(notify),
            DeliveryNotificationKind::Delay | DeliveryNotificationKind::DeadlinePassed,
        ) => notify.delay,
        (Some(notify), DeliveryNotificationKind::Failure) => notify.failure,
        (None, DeliveryNotificationKind::Failure | DeliveryNotificationKind::DeadlinePassed) => {
            true
        }
        // RFC 3461 section 4.1 leaves delay reports to the server when no
        // NOTIFY was given. With days of retries the sender should hear of a
        // delay, but only a verified one: anyone can forge the others.
        (None, DeliveryNotificationKind::Delay) => !message.unverified_sender,
        (None, DeliveryNotificationKind::Relayed { .. } | DeliveryNotificationKind::Delivered) => {
            false
        }
    };
    if !requested {
        return Ok(());
    }
    let return_full = returns_full_content(&message, kind);
    let returned_content =
        match read_returned_content(queued_message, message.body_offset, return_full).await {
            Ok(content) => content,
            Err(error) => {
                rmail_common::structured_log!(
                    "warn", "outbound", "dsn_original_content_unavailable",
                    {
                        "spool_file": queued_message.display().to_string(),
                        "error": error.to_string()
                    }
                );
                Vec::new()
            }
        };
    let notification = build_failure_notification(
        &original_sender,
        &message.envelope_to,
        control,
        &message.dsn,
        message.relay.deliver_by,
        kind,
        return_full,
        &returned_content,
    );
    let mail_root = mail_root.to_path_buf();
    // RFC 6710 section 4.6: a DSN goes at the priority of its message.
    let options = rmail_common::outbound::QueueOptions {
        mt_priority: message.relay.mt_priority,
        // RFC 8689 section 5: a report is protected like its message, even
        // if it is lost because the way back does not support that.
        require_tls: message.require_tls,
        tracking_id: Some(new_tracking_id("message")),
        ..Default::default()
    };
    let link = Link::new(
        "outbound",
        &control.tracking_id,
        options.tracking_id.as_deref().unwrap_or_default(),
    );
    tokio::task::spawn_blocking(move || {
        rmail_common::outbound::queue_bounce(&mail_root, &original_sender, &notification, options)
            .map(|file| {
                for event in link.queued(&original_sender, &file, None) {
                    rmail_common::tracking::note(&mail_root, event);
                }
            })
    })
    .await
    .context("joining delivery-notification queue operation")??;
    Ok(())
}

/// Whether a report carries the whole message or only its headers. Only one
/// about a failure can carry it all (RFC 3461 section 4.3).
fn returns_full_content(message: &QueuedMessage, kind: DeliveryNotificationKind<'_>) -> bool {
    matches!(kind, DeliveryNotificationKind::Failure)
        && rmail_common::outbound::failure_returns_content(
            message.unverified_sender,
            message.require_tls,
            &message.dsn,
        )
}

async fn read_returned_content(
    path: &Path,
    body_offset: u64,
    return_full: bool,
) -> anyhow::Result<Vec<u8>> {
    let file = open_message_body(path, body_offset).await?;
    let mut reader = BufReader::new(file);
    if return_full {
        let mut content = Vec::new();
        reader.read_to_end(&mut content).await?;
        Ok(content)
    } else {
        let headers = read_queue_metadata(&mut reader).await?;
        Ok(rmail_common::trace_headers::returned_headers(&headers).to_vec())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_failure_notification(
    original_sender: &str,
    final_recipient: &str,
    control: &rmail_common::outbound::QueueControl,
    dsn: &rmail_common::outbound::DsnOptions,
    deliver_by: Option<rmail_common::outbound::DeliverBy>,
    kind: DeliveryNotificationKind<'_>,
    return_full: bool,
    returned_content: &[u8],
) -> Vec<u8> {
    let date = Utc::now().to_rfc2822();
    let arrival_date = chrono::DateTime::from_timestamp(control.created_at, 0)
        .filter(|_| control.created_at > 0)
        .map_or_else(|| date.clone(), |arrival| arrival.to_rfc2822());
    // RFC 3464 §2.2.2: the reporting MTA's own name, as sent in EHLO.
    let reporting_mta = sanitize_header_value(helo_name());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let boundary = format!("rmail-dsn-{}-{nonce}", std::process::id());
    let message_id = rmail_common::outbound::new_message_id(&reporting_mta);
    let status = match kind {
        DeliveryNotificationKind::Relayed { .. } | DeliveryNotificationKind::Delivered => "2.0.0",
        DeliveryNotificationKind::Delay => {
            control.last_enhanced_status.as_deref().unwrap_or("4.4.7")
        }
        // RFC 2852 section 4.1.3: "delivery time expired".
        DeliveryNotificationKind::DeadlinePassed => "4.4.7",
        DeliveryNotificationKind::Failure => {
            control.last_enhanced_status.as_deref().unwrap_or_else(|| {
                if control.last_smtp_code.is_some_and(|code| code / 100 == 5) {
                    "5.0.0"
                } else {
                    "4.4.7"
                }
            })
        }
    };
    // Why earlier attempts failed says nothing about a message that arrived.
    let failed_before = !matches!(kind, DeliveryNotificationKind::Delivered);
    let diagnostic = control
        .last_error
        .as_deref()
        .filter(|_| failed_before)
        .map(sanitize_header_value)
        .unwrap_or_else(|| match kind {
            DeliveryNotificationKind::Relayed { .. } | DeliveryNotificationKind::Delivered => {
                "250 message accepted".to_string()
            }
            DeliveryNotificationKind::Delay | DeliveryNotificationKind::DeadlinePassed => {
                "delivery is still being retried".to_string()
            }
            DeliveryNotificationKind::Failure => {
                "delivery failed without a diagnostic response".to_string()
            }
        });
    let (subject, action, human_message) = match kind {
        DeliveryNotificationKind::Relayed {
            deliver_by: true, ..
        } => (
            "Delivery Status Notification (Relayed)",
            "relayed",
            "was relayed to the next server; this server no longer tracks its delivery time.",
        ),
        DeliveryNotificationKind::Relayed { .. } => (
            "Delivery Status Notification (Relayed)",
            "relayed",
            "was relayed to a server that does not send delivery notifications; no further notification will follow.",
        ),
        DeliveryNotificationKind::Delivered => (
            "Delivery Status Notification (Success)",
            "delivered",
            "was successful.",
        ),
        DeliveryNotificationKind::Delay => (
            "Delivery Status Notification (Delay)",
            "delayed",
            "has been delayed; delivery attempts will continue.",
        ),
        DeliveryNotificationKind::DeadlinePassed => (
            "Delivery Status Notification (Delay)",
            "delayed",
            "was not completed by the requested delivery time; delivery attempts will continue.",
        ),
        DeliveryNotificationKind::Failure => (
            "Delivery Status Notification (Failure)",
            "failed",
            "could not be delivered.",
        ),
    };
    let sender = sanitize_header_value(original_sender);
    let recipient = sanitize_header_value(final_recipient);
    let original_recipient = dsn
        .original_recipient
        .as_ref()
        .map(|(address_type, address)| {
            format!(
                "Original-Recipient: {}; {}\r\n",
                sanitize_header_value(address_type),
                sanitize_header_value(address)
            )
        })
        .unwrap_or_default();
    let envelope_id = dsn
        .envelope_id
        .as_deref()
        .map(sanitize_header_value)
        .map(|value| format!("Original-Envelope-Id: {value}\r\n"))
        .unwrap_or_default();
    // RFC 2852 section 5: the per-message Deliver-By-Date field.
    let deliver_by_date = deliver_by
        .and_then(|by| chrono::DateTime::from_timestamp(by.deadline, 0))
        .map(|deadline| format!("Deliver-By-Date: {}\r\n", deadline.to_rfc2822()))
        .unwrap_or_default();
    let remote_mta = match kind {
        DeliveryNotificationKind::Relayed { remote_mta, .. } => {
            format!("Remote-MTA: dns; {}\r\n", sanitize_header_value(remote_mta))
        }
        _ => String::new(),
    };
    let returned_type = if return_full {
        "message/rfc822"
    } else {
        // RFC 6522 section 4.
        "text/rfc822-headers"
    };
    let mut notification = format!(
        "From: Mail Delivery Subsystem <MAILER-DAEMON@{reporting_mta}>\r\n\
         To: <{sender}>\r\n\
         Subject: {subject}\r\n\
         Date: {date}\r\n\
         Message-ID: {message_id}\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         This is an automatically generated Delivery Status Notification.\r\n\
         Delivery to <{recipient}> {human_message}\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: message/delivery-status\r\n\
         \r\n\
         Reporting-MTA: dns; {reporting_mta}\r\n\
         {envelope_id}\
         Arrival-Date: {arrival_date}\r\n\
         {deliver_by_date}\
         \r\n\
         {original_recipient}\
         Final-Recipient: rfc822; {recipient}\r\n\
         Action: {action}\r\n\
         Status: {status}\r\n\
         {remote_mta}\
         Diagnostic-Code: smtp; {diagnostic}\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: {returned_type}\r\n\
         \r\n"
    )
    .into_bytes();
    notification.extend_from_slice(returned_content);
    if !returned_content.is_empty() && !returned_content.ends_with(b"\n") {
        notification.extend_from_slice(b"\r\n");
    }
    notification.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    notification
}

fn sanitize_header_value(value: &str) -> String {
    let mut sanitized = String::with_capacity(value.len());
    let mut previous_was_space = false;
    for character in value.chars() {
        let character = if character == '\r' || character == '\n' || character.is_control() {
            ' '
        } else {
            character
        };
        if character == ' ' && previous_was_space {
            continue;
        }
        sanitized.push(character);
        previous_was_space = character == ' ';
        if sanitized.len() >= 900 {
            break;
        }
    }
    sanitized.trim().to_string()
}

/// How long to wait for the server in each phase of a session, from the
/// minimums in RFC 5321 section 4.5.3.2. Giving up sooner after the message
/// was sent makes duplicates: the server may be about to accept it.
mod phase {
    use std::time::Duration;

    pub const GREETING: Duration = Duration::from_secs(5 * 60);
    /// EHLO, HELO and AUTH, for which the RFC names no limit.
    pub const HELLO: Duration = Duration::from_secs(5 * 60);
    /// The reply to STARTTLS, and then the handshake.
    pub const STARTTLS: Duration = Duration::from_secs(2 * 60);
    pub const MAIL: Duration = Duration::from_secs(5 * 60);
    pub const RCPT: Duration = Duration::from_secs(5 * 60);
    pub const DATA_START: Duration = Duration::from_secs(2 * 60);
    /// Sending one block of the message.
    pub const DATA_BLOCK: Duration = Duration::from_secs(3 * 60);
    /// After the final dot or BDAT LAST.
    pub const DATA_DONE: Duration = Duration::from_secs(10 * 60);
    /// Checking that an idle session still works; a new one is cheap.
    pub const NOOP: Duration = Duration::from_secs(60);
    /// No further MX host is tried once an attempt has taken this long.
    pub const ATTEMPT: Duration = Duration::from_secs(30 * 60);
}

/// The time allowed for sending a message. Every block has a limit of its
/// own, but a server that takes each one just in time could still hold the
/// delivery slot for days, so the whole transfer must average 4 KiB/s after
/// a head start of ten minutes.
struct TransferDeadline(tokio::time::Instant);

impl TransferDeadline {
    fn for_size(bytes: u64) -> Self {
        const HEAD_START_SECS: u64 = 600;
        const MIN_BYTES_PER_SEC: u64 = 4096;
        // A size that needs more than a year is not a real one.
        let seconds = (HEAD_START_SECS + bytes / MIN_BYTES_PER_SEC).min(31_536_000);
        Self(tokio::time::Instant::now() + Duration::from_secs(seconds))
    }

    /// `limit`, or what is left of the whole transfer's time if that is less.
    fn cap(&self, limit: Duration) -> Duration {
        limit.min(
            self.0
                .saturating_duration_since(tokio::time::Instant::now()),
        )
    }
}

/// Send `data` and flush it, giving up when the server has not taken it all
/// within `limit`.
async fn send(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    data: &[u8],
    limit: Duration,
) -> anyhow::Result<()> {
    tokio::time::timeout(limit, async {
        reader.get_mut().write_all(data).await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out sending to the SMTP server"))??;
    Ok(())
}

/// Read one reply, all of whose lines must arrive within `limit`.
async fn read_response<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: Duration,
) -> anyhow::Result<(u16, String)> {
    tokio::time::timeout(limit, read_reply(reader))
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for SMTP reply"))?
}

async fn read_reply<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<(u16, String)> {
    let mut full = String::new();
    let mut expected_code = None;
    for _ in 0..100 {
        let line = read_reply_line(reader).await?;
        let line = std::str::from_utf8(&line)
            .map_err(|_| anyhow::anyhow!("SMTP reply is not valid ASCII/UTF-8"))?;
        full.push_str(line);
        let code = std::str::from_utf8(&line.as_bytes()[..3])
            .ok()
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| anyhow::anyhow!("invalid SMTP reply code"))?;
        if !(200..=599).contains(&code) {
            anyhow::bail!("SMTP reply code is outside the valid range");
        }
        if expected_code
            .replace(code)
            .is_some_and(|expected| expected != code)
        {
            anyhow::bail!("inconsistent SMTP multiline reply codes");
        }
        match line.as_bytes()[3] {
            b' ' => return Ok((code, full)),
            b'-' => {}
            _ => anyhow::bail!("invalid SMTP reply separator"),
        }
    }
    anyhow::bail!("SMTP multiline reply has too many lines")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SmtpReplyError {
    command: &'static str,
    code: u16,
    enhanced_status: Option<String>,
    response: String,
    /// This server's own smtpd said so.
    from_us: bool,
}

impl SmtpReplyError {
    fn new(command: &'static str, code: u16, response: String) -> Self {
        Self {
            command,
            code,
            enhanced_status: parse_enhanced_status(&response),
            response,
            from_us: false,
        }
    }

    /// Whether the message was refused for good. A relay that rejects our
    /// credentials says nothing about the message: it waits in the queue
    /// until the route is corrected.
    fn is_permanent(&self) -> bool {
        self.code / 100 == 5 && !self.is_refused_login()
    }

    /// Whether the reply is about the addresses or the message, and not
    /// about the session: a missing STARTTLS is reported as 530, as a policy
    /// (5.7.x) or protocol (5.5.x) error, or with no enhanced code at all.
    fn concerns_the_message(&self) -> bool {
        self.code != 530
            && self
                .enhanced_status
                .as_deref()
                .and_then(|status| status.split('.').nth(1))
                .is_some_and(|subject| matches!(subject, "1" | "2" | "3" | "4" | "6"))
    }

    fn is_refused_login(&self) -> bool {
        self.code / 100 == 5 && self.command == "AUTH"
    }
}

impl fmt::Display for SmtpReplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} rejected: {}", self.command, self.code)?;
        if let Some(status) = &self.enhanced_status {
            write!(formatter, " {status}")?;
        }
        let detail = self.response.lines().last().unwrap_or("");
        let detail = detail.get(4..).unwrap_or("").trim();
        if !detail.is_empty() {
            write!(formatter, " ({detail})")?;
        }
        Ok(())
    }
}

impl Error for SmtpReplyError {}

#[derive(Debug)]
struct PermanentDeliveryError {
    message: String,
    enhanced_status: Option<String>,
}

impl fmt::Display for PermanentDeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for PermanentDeliveryError {}

/// Whether an attempt's error is a verdict on the message, not a failure to
/// reach or trust a server.
fn is_definitive(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<PermanentDeliveryError>().is_some()
            || cause
                .downcast_ref::<SmtpReplyError>()
                .is_some_and(SmtpReplyError::is_permanent)
    })
}

/// The connection failed after the whole message was sent, so the server may
/// have accepted it (RFC 1047). Trying again at once would often deliver a
/// second copy; the message waits for its next retry instead.
#[derive(Debug)]
struct OutcomeUnknown(anyhow::Error);

impl fmt::Display for OutcomeUnknown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Error for OutcomeUnknown {}

/// Whether an attempt stops at this error instead of going on to another
/// server or policy.
fn ends_attempt(error: &anyhow::Error) -> bool {
    is_definitive(error) || error.downcast_ref::<OutcomeUnknown>().is_some()
}

fn permanent_delivery_error(
    message: impl Into<String>,
    enhanced_status: Option<&str>,
) -> anyhow::Error {
    PermanentDeliveryError {
        message: message.into(),
        enhanced_status: enhanced_status.map(str::to_string),
    }
    .into()
}

fn parse_enhanced_status(response: &str) -> Option<String> {
    response.lines().find_map(|line| {
        line.get(4..)?.split_ascii_whitespace().find_map(|token| {
            let token = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            let mut parts = token.split('.');
            let class = parts.next()?;
            let subject = parts.next()?;
            let detail = parts.next()?;
            if parts.next().is_none()
                && matches!(class, "2" | "4" | "5")
                && !subject.is_empty()
                && !detail.is_empty()
                && subject.chars().all(|c| c.is_ascii_digit())
                && detail.chars().all(|c| c.is_ascii_digit())
            {
                Some(format!("{class}.{subject}.{detail}"))
            } else {
                None
            }
        })
    })
}

fn rejected(command: &'static str, code: u16, response: String) -> anyhow::Error {
    SmtpReplyError::new(command, code, response).into()
}

async fn read_reply_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Vec<u8>> {
    const MAX_REPLY_LINE_BYTES: usize = 512;
    let mut line = Vec::new();
    loop {
        let (consumed, newline) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                anyhow::bail!("connection closed in SMTP reply");
            }
            let consumed = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(available.len(), |index| index + 1);
            if line.len().saturating_add(consumed) > MAX_REPLY_LINE_BYTES {
                anyhow::bail!("SMTP reply line is too long");
            }
            line.extend_from_slice(&available[..consumed]);
            (consumed, available[..consumed].ends_with(b"\n"))
        };
        reader.consume(consumed);
        if newline {
            if !line.ends_with(b"\r\n") || line.len() < 6 {
                anyhow::bail!("malformed SMTP reply line");
            }
            return Ok(line);
        }
    }
}

#[cfg(test)]
async fn smtp_send_with_reader(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    envelope_from: Option<&str>,
    recipient: &str,
    body: &[u8],
    capabilities: &SmtpCapabilities,
) -> anyhow::Result<()> {
    let requirements = requirements_for_bytes(envelope_from, recipient, body);
    smtp_begin_transaction(
        reader,
        envelope_from,
        recipient,
        &requirements,
        false,
        None,
        capabilities,
        &RelayParameters::default(),
        None,
    )
    .await?;

    if capabilities.chunking {
        let command = format!("BDAT {} LAST\r\n", body.len());
        reader.get_mut().write_all(command.as_bytes()).await?;
        reader.get_mut().write_all(body).await?;
        reader.get_mut().flush().await?;
        let (code, resp) = read_response(&mut *reader, phase::DATA_DONE).await?;
        if code / 100 != 2 {
            return Err(rejected("BDAT", code, resp));
        }
    } else {
        // DATA fallback for servers that do not advertise RFC 3030 CHUNKING.
        reader.get_mut().write_all(b"DATA\r\n").await?;
        reader.get_mut().flush().await?;
        let (code, resp) = read_response(&mut *reader, phase::DATA_DONE).await?;
        if code != 354 {
            return Err(rejected("DATA", code, resp));
        }

        for segment in body.split_inclusive(|b| *b == b'\n') {
            let mut line = segment;
            if line.ends_with(b"\n") {
                line = &line[..line.len() - 1];
                if line.ends_with(b"\r") {
                    line = &line[..line.len() - 1];
                }
            }
            if line.starts_with(b".") {
                reader.get_mut().write_all(b".").await?;
            }
            reader.get_mut().write_all(line).await?;
            reader.get_mut().write_all(b"\r\n").await?;
        }
        reader.get_mut().write_all(b".\r\n").await?;
        reader.get_mut().flush().await?;

        let (code, resp) = read_response(&mut *reader, phase::DATA_DONE).await?;
        if code / 100 != 2 {
            return Err(rejected("DATA body", code, resp));
        }
    }

    smtp_quit(reader).await;

    Ok(())
}

async fn smtp_send_file_with_reader(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    message_path: &Path,
    message: &QueuedMessage,
    envelope_from: Option<&str>,
    recipient: &str,
    capabilities: &SmtpCapabilities,
    mut trace: Option<&mut DeliveryTrace<'_>>,
) -> anyhow::Result<()> {
    // RFC 2852 section 4.1.4: BY;N relayed to a next hop without
    // DELIVERBY asks a DSN-capable one for failure and delay reports.
    let mut dsn = message.dsn.clone();
    if message.relay.deliver_by.is_some()
        && capabilities.deliver_by.is_none()
        && dsn.notify.is_none()
    {
        dsn.notify = Some(rmail_common::outbound::DsnNotify {
            failure: true,
            delay: true,
            ..Default::default()
        });
    }
    smtp_begin_transaction(
        reader,
        envelope_from,
        recipient,
        &message.requirements,
        message.require_tls,
        Some(&dsn),
        capabilities,
        &message.relay,
        trace.as_deref_mut(),
    )
    .await?;

    if capabilities.chunking {
        stream_bdat_file(
            reader,
            message_path,
            message.body_offset,
            message.body_len,
            trace,
        )
        .await
    } else {
        stream_data_file(
            reader,
            message_path,
            message.body_offset,
            message.body_len,
            trace,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn smtp_begin_transaction(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    envelope_from: Option<&str>,
    recipient: &str,
    requirements: &MessageRequirements,
    require_tls: bool,
    dsn: Option<&rmail_common::outbound::DsnOptions>,
    capabilities: &SmtpCapabilities,
    relay: &RelayParameters,
    mut trace: Option<&mut DeliveryTrace<'_>>,
) -> anyhow::Result<()> {
    let mailcmd = build_mail_from_command_for_requirements(
        envelope_from,
        requirements,
        require_tls,
        dsn,
        capabilities,
        relay,
    )?;

    let rcptcmd = build_rcpt_command(recipient, dsn, capabilities)?;
    if capabilities.pipelining {
        // RFC 2920: send MAIL and RCPT in one group, then read both replies
        // in order so the session stays in step even when MAIL fails.
        send(
            reader,
            format!("{mailcmd}{rcptcmd}").as_bytes(),
            phase::MAIL,
        )
        .await?;
        if let Some(trace) = trace.as_deref_mut() {
            trace.command("mail", &mailcmd, mailcmd.len());
            trace.command("rcpt", &rcptcmd, rcptcmd.len());
        }
        let (mail_code, mail_reply) = read_response(&mut *reader, phase::MAIL).await?;
        let (rcpt_code, rcpt_reply) = read_response(&mut *reader, phase::RCPT).await?;
        if let Some(trace) = trace {
            trace.reply("mail", mail_code, &mail_reply);
            trace.reply("rcpt", rcpt_code, &rcpt_reply);
        }
        if mail_code / 100 != 2 {
            return Err(rejected("MAIL FROM", mail_code, mail_reply));
        }
        if rcpt_code / 100 != 2 {
            return Err(rejected("RCPT TO", rcpt_code, rcpt_reply));
        }
        return Ok(());
    }

    send(reader, mailcmd.as_bytes(), phase::MAIL).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.command("mail", &mailcmd, mailcmd.len());
    }
    let (code, resp) = read_response(&mut *reader, phase::MAIL).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.reply("mail", code, &resp);
    }
    if code / 100 != 2 {
        return Err(rejected("MAIL FROM", code, resp));
    }

    send(reader, rcptcmd.as_bytes(), phase::RCPT).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.command("rcpt", &rcptcmd, rcptcmd.len());
    }
    let (code, resp) = read_response(&mut *reader, phase::RCPT).await?;
    if let Some(trace) = trace {
        trace.reply("rcpt", code, &resp);
    }
    if code / 100 != 2 {
        return Err(rejected("RCPT TO", code, resp));
    }

    Ok(())
}

fn build_rcpt_command(
    recipient: &str,
    dsn: Option<&rmail_common::outbound::DsnOptions>,
    capabilities: &SmtpCapabilities,
) -> anyhow::Result<String> {
    let mut rcptcmd = format!("RCPT TO:<{}>", recipient);
    if capabilities.dsn
        && let Some(dsn) = dsn
    {
        if let Some(notify) = dsn.notify.as_ref() {
            rcptcmd.push_str(" NOTIFY=");
            if notify.never {
                rcptcmd.push_str("NEVER");
            } else {
                let values = [
                    (notify.success, "SUCCESS"),
                    (notify.failure, "FAILURE"),
                    (notify.delay, "DELAY"),
                ]
                .into_iter()
                .filter_map(|(enabled, name)| enabled.then_some(name))
                .collect::<Vec<_>>()
                .join(",");
                rcptcmd.push_str(&values);
            }
        }
        if let Some((address_type, address)) = dsn.original_recipient.as_ref() {
            rcptcmd.push_str(" ORCPT=");
            rcptcmd.push_str(address_type);
            rcptcmd.push(';');
            rcptcmd.push_str(&rmail_common::outbound::encode_xtext(address)?);
        }
    }
    rcptcmd.push_str("\r\n");
    Ok(rcptcmd)
}

#[cfg(test)]
async fn smtp_quit(reader: &mut BufReader<Box<dyn AsyncStream>>) {
    if reader.get_mut().write_all(b"QUIT\r\n").await.is_ok()
        && reader.get_mut().flush().await.is_ok()
    {
        let _ = read_response(&mut *reader, phase::DATA_DONE).await;
    }
}

async fn stream_bdat_file(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    message_path: &Path,
    body_offset: u64,
    body_len: u64,
    mut trace: Option<&mut DeliveryTrace<'_>>,
) -> anyhow::Result<()> {
    let mut file = open_message_body(message_path, body_offset).await?;
    let deadline = TransferDeadline::for_size(body_len);
    let mut remaining = body_len;
    let mut buffer = [0u8; BDAT_CHUNK_BYTES];
    loop {
        let chunk_len = remaining.min(buffer.len() as u64) as usize;
        let last = remaining == chunk_len as u64;
        let command = if last {
            format!("BDAT {chunk_len} LAST\r\n")
        } else {
            format!("BDAT {chunk_len}\r\n")
        };
        send(reader, command.as_bytes(), deadline.cap(phase::DATA_BLOCK)).await?;
        if let Some(trace) = trace.as_deref_mut() {
            trace.command("bdat", &command, command.len());
        }
        if chunk_len != 0 {
            file.read_exact(&mut buffer[..chunk_len]).await?;
            let sent = send(
                reader,
                &buffer[..chunk_len],
                deadline.cap(phase::DATA_BLOCK),
            )
            .await;
            if last {
                sent.map_err(OutcomeUnknown)?;
            } else {
                sent?;
            }
            if let Some(trace) = trace.as_deref_mut() {
                trace.bytes_out = trace.bytes_out.saturating_add(chunk_len as u64);
            }
        }
        let limit = if last {
            phase::DATA_DONE
        } else {
            deadline.cap(phase::DATA_BLOCK)
        };
        let reply = read_response(&mut *reader, limit).await;
        let (code, response) = if last {
            reply.map_err(OutcomeUnknown)?
        } else {
            reply?
        };
        if let Some(trace) = trace.as_deref_mut() {
            trace.reply("bdat", code, &response);
        }
        if code / 100 != 2 {
            return Err(rejected("BDAT", code, response));
        }
        if last {
            return Ok(());
        }
        remaining -= chunk_len as u64;
    }
}

async fn stream_data_file(
    reader: &mut BufReader<Box<dyn AsyncStream>>,
    message_path: &Path,
    body_offset: u64,
    body_len: u64,
    mut trace: Option<&mut DeliveryTrace<'_>>,
) -> anyhow::Result<()> {
    let file = open_message_body(message_path, body_offset).await?;
    let mut body = BufReader::new(file);
    send(reader, b"DATA\r\n", phase::DATA_START).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.command("data", "DATA", 6);
    }
    let (code, response) = read_response(&mut *reader, phase::DATA_START).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.reply("data", code, &response);
    }
    if code != 354 {
        return Err(rejected("DATA", code, response));
    }

    let deadline = TransferDeadline::for_size(body_len);
    let mut block = Vec::with_capacity(DATA_BLOCK_BYTES + 1_002);
    let mut line = Vec::with_capacity(1_000);
    loop {
        if !read_data_line(&mut body, &mut line).await? {
            break;
        }
        let line = if line.ends_with(b"\r\n") {
            &line[..line.len() - 2]
        } else {
            // The requirements scan only permits DATA for canonical CRLF lines or
            // a final unterminated line. A different shape means the spool changed.
            if line.ends_with(b"\n") || line.contains(&0) {
                anyhow::bail!("queued message changed while streaming DATA");
            }
            line.as_slice()
        };
        if line.starts_with(b".") {
            block.push(b'.');
        }
        block.extend_from_slice(line);
        block.extend_from_slice(b"\r\n");
        if block.len() >= DATA_BLOCK_BYTES {
            send(reader, &block, deadline.cap(phase::DATA_BLOCK)).await?;
            if let Some(trace) = trace.as_deref_mut() {
                trace.bytes_out = trace.bytes_out.saturating_add(block.len() as u64);
            }
            block.clear();
        }
    }
    block.extend_from_slice(b".\r\n");
    send(reader, &block, deadline.cap(phase::DATA_BLOCK))
        .await
        .map_err(OutcomeUnknown)?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.bytes_out = trace.bytes_out.saturating_add(block.len() as u64);
    }
    let (code, response) = read_response(&mut *reader, phase::DATA_DONE)
        .await
        .map_err(OutcomeUnknown)?;
    if let Some(trace) = trace {
        trace.reply("data_complete", code, &response);
    }
    if code / 100 != 2 {
        return Err(rejected("DATA body", code, response));
    }

    Ok(())
}

async fn read_data_line(reader: &mut BufReader<File>, line: &mut Vec<u8>) -> anyhow::Result<bool> {
    const MAX_DATA_LINE_BYTES: usize = 1_000;
    line.clear();
    loop {
        let (consumed, found_newline, eof) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                (0, false, true)
            } else {
                let consumed = available
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(available.len(), |index| index + 1);
                if line.len().saturating_add(consumed) > MAX_DATA_LINE_BYTES {
                    anyhow::bail!("queued DATA line is too long");
                }
                line.extend_from_slice(&available[..consumed]);
                (consumed, available[..consumed].ends_with(b"\n"), false)
            }
        };
        if eof {
            return Ok(!line.is_empty());
        }
        reader.consume(consumed);
        if found_newline {
            return Ok(true);
        }
    }
}

#[cfg(test)]
fn build_mail_from_command(
    envelope_from: Option<&str>,
    recipient: &str,
    body: &[u8],
    capabilities: &SmtpCapabilities,
) -> anyhow::Result<String> {
    let requirements = requirements_for_bytes(envelope_from, recipient, body);
    build_mail_from_command_for_requirements(
        envelope_from,
        &requirements,
        false,
        None,
        capabilities,
        &RelayParameters::default(),
    )
}

#[cfg(test)]
fn requirements_for_bytes(
    envelope_from: Option<&str>,
    recipient: &str,
    body: &[u8],
) -> MessageRequirements {
    let mut analyzer = MessageAnalyzer {
        header_complete: false,
        previous_header_bytes: [0; 3],
        header_contains_non_ascii: false,
        contains_non_ascii: false,
        requires_binarymime: false,
        pending_cr: false,
        line_len: 0,
    };
    for byte in body {
        analyzer.observe(*byte);
    }
    analyzer.finish(envelope_from, recipient)
}

fn build_mail_from_command_for_requirements(
    envelope_from: Option<&str>,
    requirements: &MessageRequirements,
    require_tls: bool,
    dsn: Option<&rmail_common::outbound::DsnOptions>,
    capabilities: &SmtpCapabilities,
    relay: &RelayParameters,
) -> anyhow::Result<String> {
    if requirements.smtp_utf8 && !capabilities.smtp_utf8 {
        anyhow::bail!("remote server does not support required SMTPUTF8");
    }
    if requirements.eight_bit_mime && !capabilities.eight_bit_mime {
        anyhow::bail!("remote server does not support required 8BITMIME");
    }
    if requirements.binary_mime && (!capabilities.chunking || !capabilities.binary_mime) {
        anyhow::bail!("remote server does not support required CHUNKING and BINARYMIME");
    }
    if require_tls && !capabilities.require_tls {
        return Err(permanent_delivery_error(
            "remote server does not advertise REQUIRETLS",
            Some("5.7.30"),
        ));
    }

    let mfrom = envelope_from.unwrap_or("");
    let mut mailcmd = format!("MAIL FROM:<{mfrom}>");
    if requirements.binary_mime {
        mailcmd.push_str(" BODY=BINARYMIME");
    } else if requirements.eight_bit_mime {
        mailcmd.push_str(" BODY=8BITMIME");
    }
    if requirements.smtp_utf8 {
        mailcmd.push_str(" SMTPUTF8");
    }
    if require_tls {
        mailcmd.push_str(" REQUIRETLS");
    }
    // RFC 6710 section 4.2: the priority goes to next hops that support it.
    if capabilities.mt_priority
        && let Some(priority) = relay.mt_priority
    {
        mailcmd.push_str(&format!(" MT-PRIORITY={priority}"));
    }
    if let Some(by) = relay.deliver_by
        && let Some(parameter) = deliver_by_parameter(by, capabilities, Utc::now().timestamp())?
    {
        mailcmd.push(' ');
        mailcmd.push_str(&parameter);
    }
    if capabilities.dsn
        && let Some(dsn) = dsn
    {
        if let Some(envelope_id) = dsn.envelope_id.as_deref() {
            mailcmd.push_str(" ENVID=");
            mailcmd.push_str(&rmail_common::outbound::encode_xtext(envelope_id)?);
        }
        if let Some(return_content) = dsn.return_content {
            mailcmd.push_str(" RET=");
            mailcmd.push_str(
                if return_content == rmail_common::outbound::DsnReturn::Full {
                    "FULL"
                } else {
                    "HDRS"
                },
            );
        }
    }
    mailcmd.push_str("\r\n");
    Ok(mailcmd)
}

/// The BY parameter for relaying a message with a DELIVERBY deadline, if
/// any (RFC 2852 section 4.1.4). The by-time is what remains at `now`. A
/// BY;R message may only go to a next hop that supports DELIVERBY with a
/// minimum the remaining time meets; otherwise it fails permanently.
fn deliver_by_parameter(
    by: rmail_common::outbound::DeliverBy,
    capabilities: &SmtpCapabilities,
    now: i64,
) -> anyhow::Result<Option<String>> {
    let remaining = (by.deadline - now).clamp(-999_999_999, 999_999_999);
    let returning = by.mode == rmail_common::outbound::DeliverByMode::Return;
    match capabilities.deliver_by {
        None if returning => Err(permanent_delivery_error(
            "next hop does not support DELIVERBY, which BY;R requires",
            Some("5.4.7"),
        )),
        None => Ok(None),
        Some(minimum) if returning && (remaining <= 0 || remaining < minimum) => {
            Err(permanent_delivery_error(
                format!(
                    "delivery time expired: {remaining}s left, next hop requires at least {minimum}s"
                ),
                Some("5.4.7"),
            ))
        }
        Some(_) => Ok(Some(format!("BY={remaining};{}", by.mode_text()))),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SmtpCapabilities {
    /// The server has our own name: mail for a mailbox of ours came home.
    is_us: bool,
    eight_bit_mime: bool,
    smtp_utf8: bool,
    starttls: bool,
    chunking: bool,
    binary_mime: bool,
    require_tls: bool,
    dsn: bool,
    auth_plain: bool,
    /// RFC 2920: MAIL and RCPT may be sent together.
    pipelining: bool,
    /// RFC 9422 LIMITS MAILMAX: transactions the server accepts per session.
    mail_max: Option<u32>,
    /// RFC 6710 MT-PRIORITY.
    mt_priority: bool,
    /// RFC 2852 DELIVERBY with its min-by-time (0 when none is given).
    deliver_by: Option<i64>,
}

fn parse_ehlo_capabilities(response: &str) -> SmtpCapabilities {
    let mut capabilities = SmtpCapabilities {
        is_us: response
            .get(4..)
            .and_then(|greeting| greeting.split_ascii_whitespace().next())
            .is_some_and(|name| name.eq_ignore_ascii_case(helo_name())),
        ..Default::default()
    };
    for line in response.lines() {
        if line.len() < 4 || !line.as_bytes().starts_with(b"250") {
            continue;
        }
        let keyword = line
            .get(4..)
            .unwrap_or("")
            .split_ascii_whitespace()
            .next()
            .unwrap_or("");
        if keyword.eq_ignore_ascii_case("8BITMIME") {
            capabilities.eight_bit_mime = true;
        } else if keyword.eq_ignore_ascii_case("SMTPUTF8") {
            capabilities.smtp_utf8 = true;
        } else if keyword.eq_ignore_ascii_case("STARTTLS") {
            capabilities.starttls = true;
        } else if keyword.eq_ignore_ascii_case("CHUNKING") {
            capabilities.chunking = true;
        } else if keyword.eq_ignore_ascii_case("BINARYMIME") {
            capabilities.binary_mime = true;
        } else if keyword.eq_ignore_ascii_case("REQUIRETLS") {
            capabilities.require_tls = true;
        } else if keyword.eq_ignore_ascii_case("DSN") {
            capabilities.dsn = true;
        } else if keyword.eq_ignore_ascii_case("PIPELINING") {
            capabilities.pipelining = true;
        } else if keyword.eq_ignore_ascii_case("MT-PRIORITY") {
            capabilities.mt_priority = true;
        } else if keyword.eq_ignore_ascii_case("DELIVERBY") {
            // A malformed min-by-time is read as none; the next hop then
            // rejects a BY time it cannot accept.
            capabilities.deliver_by = Some(
                line.get(4..)
                    .unwrap_or("")
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|minimum| minimum.parse::<i64>().ok())
                    .filter(|minimum| *minimum >= 0)
                    .unwrap_or(0),
            );
        } else if keyword.eq_ignore_ascii_case("LIMITS") {
            // RFC 9422: malformed or unknown limits are ignored.
            capabilities.mail_max = line
                .get(4..)
                .unwrap_or("")
                .split_ascii_whitespace()
                .skip(1)
                .filter_map(|limit| limit.split_once('='))
                .find(|(name, _)| name.eq_ignore_ascii_case("MAILMAX"))
                .and_then(|(_, value)| value.parse::<u32>().ok())
                .filter(|max| (1..=999_999).contains(max));
        } else if keyword.eq_ignore_ascii_case("AUTH") {
            capabilities.auth_plain = line
                .get(4..)
                .unwrap_or("")
                .split_ascii_whitespace()
                .skip(1)
                .any(|mechanism| mechanism.eq_ignore_ascii_case("PLAIN"));
        }
    }
    capabilities
}

fn parse_mta_sts_dns_id(records: &[String]) -> Option<String> {
    let mut ids = records.iter().filter_map(|record| {
        let mut version = false;
        let mut id = None;
        for field in record.split(';').map(str::trim) {
            if field.eq_ignore_ascii_case("v=STSv1") {
                version = true;
            } else if let Some((name, value)) = field.split_once('=')
                && name.eq_ignore_ascii_case("id")
                && !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                id = Some(value.to_string());
            }
        }
        version.then_some(id).flatten()
    });
    let id = ids.next()?;
    ids.next().is_none().then_some(id)
}

fn parse_mta_sts_policy(text: &str) -> anyhow::Result<MtaStsPolicy> {
    let mut version = None;
    let mut mode = None;
    let mut mx = Vec::new();
    let mut max_age = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid MTA-STS policy line"))?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "version" if version.is_none() => version = Some(value.to_string()),
            "mode" if mode.is_none() => {
                mode = Some(match value.to_ascii_lowercase().as_str() {
                    "enforce" => MtaStsMode::Enforce,
                    "testing" => MtaStsMode::Testing,
                    "none" => MtaStsMode::None,
                    _ => anyhow::bail!("invalid MTA-STS mode"),
                });
            }
            "mx" => {
                let raw_pattern = value.trim_end_matches('.').to_ascii_lowercase();
                let wildcard = raw_pattern.starts_with("*.");
                let suffix = raw_pattern.strip_prefix("*.").unwrap_or(&raw_pattern);
                if raw_pattern.is_empty() || suffix.contains('*') {
                    anyhow::bail!("invalid MTA-STS MX pattern");
                }
                let suffix = rmail_common::domain::canonicalize_domain(suffix)?;
                mx.push(if wildcard {
                    format!("*.{suffix}")
                } else {
                    suffix
                });
            }
            "max_age" if max_age.is_none() => {
                max_age = Some(Duration::from_secs(value.parse::<u64>()?));
            }
            _ => {}
        }
    }
    if version.as_deref() != Some("STSv1") {
        anyhow::bail!("unsupported MTA-STS policy version");
    }
    let mode = mode.ok_or_else(|| anyhow::anyhow!("MTA-STS policy has no mode"))?;
    let max_age = max_age.ok_or_else(|| anyhow::anyhow!("MTA-STS policy has no max_age"))?;
    if mode != MtaStsMode::None && mx.is_empty() {
        anyhow::bail!("MTA-STS enforce/testing policy has no MX patterns");
    }
    Ok(MtaStsPolicy { mode, mx, max_age })
}

fn mta_sts_matches_mx(policy: &MtaStsPolicy, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    policy.mx.iter().any(|pattern| {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
        } else {
            host == *pattern
        }
    })
}

async fn mta_sts_policy_for_domain(
    resolver: &TokioAsyncResolver,
    domain: &str,
) -> Option<MtaStsPolicy> {
    if let Some(cached) = cached_mta_sts_policy(domain).await {
        return Some(cached.policy);
    }
    let id = mta_sts_dns_id(resolver, domain).await?;
    let policy = fetch_mta_sts_policy(domain).await?;
    cache_mta_sts_policy(domain, id, &policy).await;
    Some(policy)
}

async fn cached_mta_sts_policy(domain: &str) -> Option<CachedMtaStsPolicy> {
    MTA_STS_CACHE
        .lock()
        .await
        .get(domain)
        .filter(|cached| cached.expires > Instant::now())
        .cloned()
}

/// The policy that replaced the cached one, if `dns_id` names another. A
/// policy that cannot be fetched leaves the cached one in force (RFC 8461
/// section 3.3).
async fn updated_mta_sts_policy(
    domain: &str,
    dns_id: Option<String>,
    fetch: impl Future<Output = Option<MtaStsPolicy>>,
) -> Option<MtaStsPolicy> {
    let id = dns_id?;
    if cached_mta_sts_policy(domain)
        .await
        .is_some_and(|cached| cached.id == id)
    {
        return None;
    }
    let policy = fetch.await?;
    cache_mta_sts_policy(domain, id, &policy).await;
    Some(policy)
}

/// Attempt a delivery under `policy`. When an enforced policy may be what
/// stopped it, ask for a `newer` one and try again under that: RFC 8461
/// section 5.1 forbids giving up on a message before this check. Without it,
/// a domain that moved its mail would be unreachable until the old policy's
/// `max_age` ran out.
async fn attempt_with_current_policy<T, F>(
    policy: Option<MtaStsPolicy>,
    attempt: impl Fn(Option<MtaStsPolicy>) -> F,
    newer: impl Future<Output = Option<MtaStsPolicy>>,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let enforced = policy
        .as_ref()
        .is_some_and(|policy| policy.mode == MtaStsMode::Enforce);
    let error = match attempt(policy).await {
        Err(error) if enforced && !ends_attempt(&error) => error,
        result => return result,
    };
    match newer.await {
        Some(policy) => attempt(Some(policy)).await,
        None => Err(error),
    }
}

async fn mta_sts_dns_id(resolver: &TokioAsyncResolver, domain: &str) -> Option<String> {
    let lookup = resolver
        .txt_lookup(format!("_mta-sts.{domain}."))
        .await
        .ok()?;
    let records = lookup
        .iter()
        .map(|record| {
            record
                .txt_data()
                .iter()
                .flat_map(|part| part.iter().copied())
                .map(char::from)
                .collect::<String>()
        })
        .collect::<Vec<_>>();
    parse_mta_sts_dns_id(&records)
}

async fn fetch_mta_sts_policy(domain: &str) -> Option<MtaStsPolicy> {
    let response = rmail_common::tls::https_client()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?
        .get(format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    if !response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/plain"))
        })
    {
        return None;
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_MTA_STS_POLICY_BYTES as u64)
    {
        return None;
    }
    let bytes = response.bytes().await.ok()?;
    if bytes.len() > MAX_MTA_STS_POLICY_BYTES {
        return None;
    }
    parse_mta_sts_policy(std::str::from_utf8(&bytes).ok()?).ok()
}

async fn cache_mta_sts_policy(domain: &str, id: String, policy: &MtaStsPolicy) {
    let now = Instant::now();
    let mut cache = MTA_STS_CACHE.lock().await;
    cache.retain(|_, entry| entry.expires > now);
    if cache.len() >= MAX_MTA_STS_CACHE_ENTRIES
        && let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, entry)| entry.expires)
            .map(|(domain, _)| domain.clone())
    {
        cache.remove(&oldest);
    }
    let expires = now.checked_add(policy.max_age).unwrap_or(now);
    cache.insert(
        domain.to_string(),
        CachedMtaStsPolicy {
            id,
            policy: policy.clone(),
            expires,
        },
    );
}

/// Where a domain wants its TLS reports (RFC 8460 section 3).
#[derive(Debug, Default, PartialEq, Eq)]
struct TlsReportTargets {
    mail: Vec<String>,
    https: Vec<String>,
}

async fn tls_report_recipients(resolver: &TokioAsyncResolver, domain: &str) -> TlsReportTargets {
    let started = Instant::now();
    let lookup_result = resolver.txt_lookup(format!("_smtp._tls.{domain}.")).await;
    rmail_common::metrics::observe_dns_duration(started.elapsed());
    let Ok(lookup) = lookup_result else {
        return TlsReportTargets::default();
    };
    let mut https = Vec::new();
    let valid_records = lookup
        .iter()
        .filter_map(|record| {
            let value = record
                .txt_data()
                .iter()
                .flat_map(|part| part.iter().copied())
                .map(char::from)
                .collect::<String>();
            let mut valid_version = false;
            let mut recipients = Vec::new();
            for field in value.split(';').map(str::trim) {
                if field.eq_ignore_ascii_case("v=TLSRPTv1") {
                    valid_version = true;
                } else if let Some((name, addresses)) = field.split_once('=')
                    && name.eq_ignore_ascii_case("rua")
                {
                    // RFC 8460 section 5.4: https: targets get the report POSTed.
                    https.extend(
                        addresses
                            .split(',')
                            .map(str::trim)
                            .filter(|uri| {
                                uri.get(..8)
                                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
                            })
                            .filter_map(|uri| reqwest::Url::parse(uri).ok())
                            .map(String::from),
                    );
                    recipients.extend(addresses.split(',').filter_map(|uri| {
                        uri.trim()
                            .strip_prefix("mailto:")
                            .map(str::trim)
                            .filter(|address| !address.is_empty())
                            .and_then(|address| {
                                rmail_common::domain::canonicalize_mailbox_address(address).ok()
                            })
                    }));
                }
            }
            valid_version.then_some(recipients)
        })
        .collect::<Vec<_>>();
    if valid_records.len() != 1 {
        return TlsReportTargets::default();
    }
    https.truncate(10);
    // Unlike DMARC, RFC 8460 defines no record by which another domain agrees
    // to receive the reports, so every address in the policy gets them.
    let mail = valid_records.into_iter().flatten().take(10).collect();
    TlsReportTargets { mail, https }
}

/// POST a gzipped report to an https: rua target; any 2xx is success.
async fn post_tls_report(url: &str, gz: &[u8]) -> anyhow::Result<()> {
    rmail_common::tls::https_client()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/tlsrpt+gzip")
        .body(gz.to_vec())
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Flush TLS-RPT counters every few minutes and send each finished UTC day's
/// aggregate report (RFC 8460) to the domain's published rua addresses.
async fn tls_report_task(base: PathBuf, db_path: PathBuf, hostname: String) {
    let mut ticker = tokio::time::interval(Duration::from_secs(300));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut ticks = 0u32;
    loop {
        ticker.tick().await;
        let path = db_path.clone();
        match tokio::task::spawn_blocking(move || rmail_common::tlsrpt::flush(&path)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => rmail_common::structured_log!(
                "error", "outbound", "tlsrpt_flush_failed", { "error": error.to_string() }
            ),
            Err(error) => rmail_common::structured_log!(
                "error", "outbound", "tlsrpt_flush_failed", { "error": error.to_string() }
            ),
        }
        // Reports for finished days are checked hourly.
        ticks += 1;
        if ticks % 12 == 1 {
            send_due_tls_reports(&base, &db_path, &hostname).await;
            // Abuse feedback reports are kept for a limited time, whether or
            // not new ones arrive.
            let path = db_path.clone();
            let now = Utc::now().timestamp();
            if let Ok(Err(error)) =
                tokio::task::spawn_blocking(move || rmail_common::feedback::prune(&path, now)).await
            {
                rmail_common::structured_log!(
                    "error", "outbound", "feedback_prune_failed", { "error": error.to_string() }
                );
            }
        }
    }
}

/// Whether a day's counters can be dropped after a send attempt. Once any
/// copy is queued the day is settled, so recipients are never sent the same
/// report twice. With nothing queued (no `rua` found, possibly a DNS failure,
/// or every queue attempt failed) it is retried until the day is `stale`.
fn tls_report_settled(queued_copies: usize, stale: bool) -> bool {
    queued_copies > 0 || stale
}

async fn send_due_tls_reports(base: &Path, db_path: &Path, hostname: &str) {
    let today = rmail_common::tlsrpt::today();
    let stale_before = (Utc::now() - chrono::Duration::days(3))
        .format("%Y-%m-%d")
        .to_string();
    let due = {
        let path = db_path.to_path_buf();
        let today = today.clone();
        match tokio::task::spawn_blocking(move || rmail_common::db::tlsrpt_due(&path, &today)).await
        {
            Ok(Ok(due)) => due,
            _ => return,
        }
    };
    if due.is_empty() {
        return;
    }
    let Ok(resolver) = outbound_resolver().await else {
        return;
    };
    for (day, domain) in due {
        let rows = {
            let (path, day, domain) = (db_path.to_path_buf(), day.clone(), domain.clone());
            match tokio::task::spawn_blocking(move || {
                rmail_common::db::tlsrpt_rows(&path, &day, &domain)
            })
            .await
            {
                Ok(Ok(rows)) => rows,
                _ => continue,
            }
        };
        let targets = tls_report_recipients(resolver, &domain).await;
        let mut queued_copies = 0usize;
        if let Some((report_id, json)) = rmail_common::tlsrpt::build_report(
            "rMail",
            &format!("postmaster@{hostname}"),
            &day,
            &domain,
            &rows,
        ) && !(targets.mail.is_empty() && targets.https.is_empty())
            && let Ok(gz) = rmail_common::tlsrpt::gzip(&json)
        {
            for url in &targets.https {
                match post_tls_report(url, &gz).await {
                    Ok(()) => queued_copies += 1,
                    Err(error) => rmail_common::structured_log!(
                        "warn", "outbound", "tls_report_post_failed",
                        { "domain": domain, "day": day, "url": url, "error": format!("{error:#}") }
                    ),
                }
            }
            for recipient in targets.mail {
                let message = rmail_common::tlsrpt::build_message(
                    &format!("noreply-tls-rpt@{hostname}"),
                    &recipient,
                    hostname,
                    &domain,
                    &report_id,
                    &day,
                    &gz,
                );
                let base = base.to_path_buf();
                let queued = tokio::task::spawn_blocking(move || {
                    rmail_common::outbound::queue_generated(
                        &base,
                        &recipient,
                        &message,
                        Default::default(),
                    )
                })
                .await;
                if matches!(queued, Ok(Ok(_))) {
                    queued_copies += 1;
                } else {
                    rmail_common::structured_log!(
                        "error", "outbound", "tls_report_queue_failed",
                        { "domain": domain, "day": day }
                    );
                }
            }
        }
        if tls_report_settled(queued_copies, day.as_str() < stale_before.as_str()) {
            let deleted = {
                let (path, day, domain) = (db_path.to_path_buf(), day.clone(), domain.clone());
                tokio::task::spawn_blocking(move || {
                    rmail_common::db::tlsrpt_delete(&path, &day, &domain)
                })
                .await
            };
            let error = match deleted {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(format!("{error:#}")),
                Err(error) => Some(error.to_string()),
            };
            if let Some(error) = error {
                // The counters stay due, so the next run reports this day again.
                rmail_common::structured_log!(
                    "error", "outbound", "tls_report_delete_failed",
                    { "domain": domain, "day": day, "error": error }
                );
            }
        }
    }
}

/// The hosts that take mail for `domain`, best preference first.
async fn mx_targets(resolver: &TokioAsyncResolver, domain: &str) -> anyhow::Result<Vec<Target>> {
    // Fully qualified, so the answer is about this name and never about one
    // with a local search domain appended.
    let name = format!("{}.", domain.trim_end_matches('.'));
    let started = Instant::now();
    let mx_result = resolver.mx_lookup(name).await;
    rmail_common::metrics::observe_dns_duration(started.elapsed());
    let mut mxs: Vec<(u16, String)> = match mx_result {
        Ok(mx) => mx
            .iter()
            .map(|r| (r.preference(), r.exchange().to_utf8()))
            .collect(),
        // The resolver reports every answer without records this way, SERVFAIL
        // and REFUSED included; only the response code tells them apart.
        Err(error) => match error.kind() {
            // RFC 5321 implicit-MX fallback applies only when MX records are
            // absent, never when DNS itself is unavailable or fails validation.
            ResolveErrorKind::NoRecordsFound {
                response_code: ResponseCode::NoError,
                ..
            } => Vec::new(),
            ResolveErrorKind::NoRecordsFound {
                response_code: ResponseCode::NXDomain,
                ..
            } => {
                return Err(permanent_delivery_error(
                    format!("recipient domain {domain} does not exist"),
                    Some("5.1.2"),
                ));
            }
            _ => return Err(error).context("resolving recipient MX records"),
        },
    };
    mxs.sort_by_key(|(preference, _)| *preference);
    if mxs.iter().any(|(_, host)| host == ".") {
        return Err(permanent_delivery_error(
            format!("recipient domain {domain} publishes a Null MX record"),
            Some("5.1.10"),
        ));
    }
    if mxs.is_empty() {
        return Ok(vec![Target::mx(domain)]);
    }
    Ok(mxs.iter().map(|(_, host)| Target::mx(host)).collect())
}

async fn deliver_to_remote(
    message_path: &Path,
    message: QueuedMessage,
    connections: &ConnectionPool,
    tracking: &TrackingHub,
    tracking_id: &str,
) -> anyhow::Result<Handoff> {
    let recipient = rmail_common::domain::canonicalize_mailbox_address(&message.envelope_to)
        .context("canonicalizing recipient IDN")?;
    let envelope_from = message
        .envelope_from
        .as_deref()
        .map(rmail_common::domain::canonicalize_mailbox_address)
        .transpose()
        .context("canonicalizing sender IDN")?;
    let at = recipient
        .rfind('@')
        .ok_or_else(|| anyhow::anyhow!("invalid recipient address"))?;
    let domain = &recipient[at + 1..];

    // All outbound MX, policy, and address lookups share one bounded resolver
    // cache so DNS TTLs and negative responses survive across queue entries.
    let resolver = outbound_resolver().await?;
    // A delivery route (see rmail_common::transport) replaces the MX hosts.
    let mut targets: Vec<Target> = Vec::new();
    let route = match DB_PATH.get() {
        Some(db_path) => {
            let db_path = db_path.clone();
            let lookup_domain = domain.to_string();
            tokio::task::spawn_blocking(move || {
                rmail_common::transport::lookup(&db_path, &lookup_domain)
            })
            .await
            .context("joining the delivery route lookup")?
            .context("looking up the delivery route")?
        }
        None => None,
    };
    let relay_route = route
        .clone()
        .filter(|route| route.has_password && DB_PATH.get().is_some());
    match route.map(|route| route.action) {
        Some(rmail_common::transport::RouteAction::Relay {
            host,
            port,
            implicit_tls,
            username,
            password,
        }) => targets.push(Target {
            host,
            port,
            implicit_tls,
            auth: username.zip(password),
        }),
        Some(rmail_common::transport::RouteAction::Reject { reply }) => {
            let enhanced = reply
                .split_whitespace()
                .nth(1)
                .filter(|code| code.chars().next().is_some_and(|c| matches!(c, '4' | '5')))
                .filter(|code| code.contains('.'));
            if reply.starts_with('5') {
                return Err(permanent_delivery_error(
                    format!("delivery route refuses {domain}: {reply}"),
                    enhanced,
                ));
            }
            anyhow::bail!("delivery route defers {domain}: {reply}");
        }
        None => {}
    }

    // DANE applies to MX-derived hosts, not to transport-map next hops.
    let from_dns = targets.is_empty();
    // Without a route, deliver to the MX hosts.
    if targets.is_empty() {
        targets = mx_targets(resolver, domain).await?;
    }

    // MTA-STS governs delivery to the recipient's MX hosts, not to a relay.
    let mta_sts_policy = if from_dns {
        mta_sts_policy_for_domain(resolver, domain).await
    } else {
        None
    };
    let delivery = Delivery {
        resolver,
        message_path,
        message: &message,
        envelope_from: envelope_from.as_deref(),
        recipient: &recipient,
        domain,
        targets: &targets,
        from_dns,
        relay_route: relay_route.as_ref(),
        connections,
        tracking,
        tracking_id,
    };
    attempt_with_current_policy(
        mta_sts_policy,
        // On the heap: the future of an attempt takes some 70 KB, and there
        // may be two.
        |policy| Box::pin(attempt_delivery(&delivery, policy)),
        async {
            let id = mta_sts_dns_id(resolver, domain).await;
            updated_mta_sts_policy(domain, id, fetch_mta_sts_policy(domain)).await
        },
    )
    .await
}

/// One message on its way to the hosts that take its recipient's mail.
struct Delivery<'a> {
    resolver: &'a TokioAsyncResolver,
    message_path: &'a Path,
    message: &'a QueuedMessage,
    envelope_from: Option<&'a str>,
    recipient: &'a str,
    domain: &'a str,
    targets: &'a [Target],
    /// The targets are the domain's own MX hosts, not a delivery route.
    from_dns: bool,
    /// The route in use, when it carries relay credentials.
    relay_route: Option<&'a rmail_common::transport::Route>,
    connections: &'a ConnectionPool,
    tracking: &'a TrackingHub,
    tracking_id: &'a str,
}

/// Try the targets in turn until one accepts the message or refuses it for
/// good.
async fn attempt_delivery(
    delivery: &Delivery<'_>,
    mta_sts_policy: Option<MtaStsPolicy>,
) -> anyhow::Result<Handoff> {
    let &Delivery {
        resolver,
        message_path,
        message,
        envelope_from,
        recipient,
        domain,
        targets,
        from_dns,
        relay_route,
        connections,
        tracking,
        tracking_id,
    } = delivery;
    let mut targets = targets.iter().collect::<Vec<_>>();
    let mta_sts_text = mta_sts_policy
        .as_ref()
        .map(MtaStsPolicy::describe)
        .unwrap_or_default();
    let mta_sts_enforced = mta_sts_policy
        .as_ref()
        .is_some_and(|policy| policy.mode == MtaStsMode::Enforce);
    if let Some(policy) = mta_sts_policy.as_ref()
        && policy.mode != MtaStsMode::None
    {
        let mismatched = targets
            .iter()
            .filter(|target| !mta_sts_matches_mx(policy, &target.host))
            .map(|target| target.host.clone())
            .collect::<Vec<_>>();
        if policy.mode == MtaStsMode::Enforce {
            targets.retain(|target| mta_sts_matches_mx(policy, &target.host));
            if targets.is_empty() {
                let diagnostic = format!(
                    "no recipient MX matches the active MTA-STS policy (rejected: {})",
                    mismatched.join(", ")
                );
                rmail_common::tlsrpt::record_failure(domain, "sts", &mta_sts_text, "", &diagnostic);
                anyhow::bail!(diagnostic);
            }
        } else if !mismatched.is_empty() {
            rmail_common::structured_log!(
                "warn", "outbound", "mta_sts_testing_mismatch",
                { "domain": domain, "mx_hosts": mismatched }
            );
        }
    }
    let transport_tls_required = message.require_tls || mta_sts_enforced;
    // RFC 7672 section 2.2.1: MX host names are TLSA base domains only when
    // the MX RRset is DNSSEC-secure.
    let mx_secure = if from_dns && DANE_ENABLED.load(Ordering::Relaxed) {
        match dane::mx_is_secure(domain).await {
            Ok(secure) => secure,
            Err(error) => {
                rmail_common::tlsrpt::record_failure(domain, "tlsa", "", "", &format!("{error:#}"));
                return Err(error);
            }
        }
    } else {
        false
    };

    // Reuse an idle session for the selected destination when possible. Each
    // connection stays owned by one delivery task at a time, while the worker's
    // task limit bounds simultaneous connections and transactions.
    let mut last_delivery_error = None;
    let started = Instant::now();
    for target in targets {
        // A domain can list many hosts that each stall in every phase.
        if last_delivery_error.is_some() && started.elapsed() >= phase::ATTEMPT {
            break;
        }
        let port = target.port;
        let key = DestinationKey {
            host: target.host.trim_end_matches('.').to_ascii_lowercase(),
            port,
            user: target.auth.as_ref().map(|(user, _)| user.clone()),
        };
        let dane_lookup = if mx_secure {
            match dane::tlsa_for(&key.host, port).await {
                Ok(lookup) => lookup,
                Err(error) => {
                    // A bogus or failed TLSA lookup rules this host out.
                    rmail_common::tlsrpt::record_failure(
                        domain,
                        "tlsa",
                        "",
                        &key.host,
                        &format!("{error:#}"),
                    );
                    last_delivery_error = Some(error);
                    continue;
                }
            }
        } else {
            dane::DaneLookup::NotApplicable
        };
        // DANE takes precedence over MTA-STS (RFC 8461 section 2). REQUIRETLS
        // needs an authenticated peer, so unusable TLSA records fall back to PKIX.
        let requirement = match &dane_lookup {
            dane::DaneLookup::Secure(records) if !records.is_empty() => {
                dane::TlsRequirement::Dane(records)
            }
            // Relay credentials go only to a server whose certificate verifies.
            _ if transport_tls_required || target.auth.is_some() => dane::TlsRequirement::Pkix,
            dane::DaneLookup::Secure(_) => dane::TlsRequirement::Mandatory,
            dane::DaneLookup::NotApplicable => dane::TlsRequirement::Opportunistic,
        };
        let mut fresh_session = true;
        let connection = match connections.take(&key).await {
            Some(mut connection) if requirement.satisfied_by(connection.tls) => {
                let pooled_connection_id = connection.connection_id.clone();
                let mut noop_trace = DeliveryTrace {
                    hub: tracking,
                    connection_id: &pooled_connection_id,
                    message_id: tracking_id,
                    peer_addr: connection.peer_addr.clone(),
                    local_addr: connection.local_addr.clone(),
                    bytes_in: 0,
                    bytes_out: 0,
                };
                match smtp_noop(&mut connection, Some(&mut noop_trace)).await {
                    Ok(()) => {
                        fresh_session = false;
                        Ok(connection)
                    }
                    Err(error) => {
                        rmail_common::structured_log!(
                            "warn", "outbound", "smtp_session_discarded",
                            {
                                "connection_id": pooled_connection_id,
                                "message_id": tracking_id,
                                "host": key.host,
                                "port": key.port,
                                "error": error.to_string()
                            }
                        );
                        establish_smtp_connection(
                            resolver,
                            &key.host,
                            key.port,
                            target.implicit_tls,
                            target.auth.as_ref(),
                            requirement,
                            message.require_tls,
                            tracking,
                            tracking_id,
                        )
                        .await
                    }
                }
            }
            Some(_) | None => {
                establish_smtp_connection(
                    resolver,
                    &key.host,
                    key.port,
                    target.implicit_tls,
                    target.auth.as_ref(),
                    requirement,
                    message.require_tls,
                    tracking,
                    tracking_id,
                )
                .await
            }
        };
        if fresh_session && let Some(route) = relay_route {
            note_relay_login(route, connection.as_ref().err()).await;
        }
        // TLS-RPT counts sessions, not messages: a reused connection is not new.
        // Sessions are reported against the DANE or MTA-STS policy, if any.
        let report_policy = requirement.report_policy().or_else(|| {
            mta_sts_policy
                .as_ref()
                .is_some_and(|policy| policy.mode != MtaStsMode::None)
                .then_some("sts")
        });
        let policy_text = match (&dane_lookup, report_policy) {
            (dane::DaneLookup::Secure(records), Some("tlsa")) => dane::describe_records(records),
            _ => mta_sts_text.clone(),
        };
        if fresh_session && let Some(policy_type) = report_policy {
            match &connection {
                Ok(connection) if connection.tls != dane::TlsAuth::Plaintext => {
                    rmail_common::tlsrpt::record_success(
                        domain,
                        policy_type,
                        &policy_text,
                        &key.host,
                    );
                }
                // Only a `testing` policy gets here unencrypted: `enforce`
                // refuses plaintext above. Testing exists to report this.
                Ok(connection) => {
                    let diagnostic = connection.tls_failure.clone().unwrap_or_else(|| {
                        format!("remote host {} does not offer STARTTLS", key.host)
                    });
                    rmail_common::tlsrpt::record_failure(
                        domain,
                        policy_type,
                        &policy_text,
                        &key.host,
                        &diagnostic,
                    );
                }
                Err(error) => {
                    let diagnostic = format!("{error:#}");
                    let lower = diagnostic.to_ascii_lowercase();
                    // Refused connections and 4xx greetings are not TLS failures.
                    if lower.contains("tls") || lower.contains("certificate") {
                        rmail_common::tlsrpt::record_failure(
                            domain,
                            policy_type,
                            &policy_text,
                            &key.host,
                            &diagnostic,
                        );
                    }
                }
            }
        }
        let mut connection = match connection {
            Ok(connection) => connection,
            Err(error) => {
                last_delivery_error = Some(error);
                continue;
            }
        };
        let mut trace = DeliveryTrace {
            hub: tracking,
            connection_id: &connection.connection_id,
            message_id: tracking_id,
            peer_addr: connection.peer_addr.clone(),
            local_addr: connection.local_addr.clone(),
            bytes_in: 0,
            bytes_out: 0,
        };
        trace.emit(
            "transaction",
            "transaction_started",
            Some(format!("{}:{}", key.host, key.port)),
            None,
        );
        let capabilities = connection.capabilities;
        connection.transactions += 1;
        match smtp_send_file_with_reader(
            &mut connection.reader,
            message_path,
            message,
            envelope_from,
            recipient,
            &capabilities,
            Some(&mut trace),
        )
        .await
        {
            Ok(()) => {
                trace.emit(
                    "transaction",
                    "delivered",
                    Some(recipient.to_string()),
                    Some(250),
                );
                let handoff = Handoff {
                    remote_mta: key.host.clone(),
                    dsn: capabilities.dsn,
                    deliver_by_relayed: message
                        .relay
                        .deliver_by
                        .is_some_and(|by| by.trace || capabilities.deliver_by.is_none()),
                    filed: false,
                };
                connections.recycle(key, connection).await;
                return Ok(handoff);
            }
            Err(mut error) => {
                if let Some(reply) = error.downcast_mut::<SmtpReplyError>() {
                    reply.from_us = capabilities.is_us;
                }
                let error = match &connection.tls_failure {
                    Some(tls_failure) => blame_tls(error, tls_failure, "TLS"),
                    None => error,
                };
                trace.emit("transaction", "failed", Some(error.to_string()), None);
                // A definitive 5xx/policy failure applies to the recipient and
                // must not be hidden by trying a lower-priority MX. Transient
                // replies and transport failures should fall through to the
                // remaining MX hosts before the message is queued for retry.
                if ends_attempt(&error) {
                    return Err(error);
                }
                last_delivery_error = Some(error);
            }
        }
    }

    let error = last_delivery_error
        .unwrap_or_else(|| anyhow::anyhow!("failed to connect to any MX/A host"));
    Err(error)
}

/// Keep the route's record of refused credentials current, for the admin
/// console. `error` is why the session failed, if it did.
async fn note_relay_login(route: &rmail_common::transport::Route, error: Option<&anyhow::Error>) {
    let Some(db_path) = DB_PATH.get() else {
        return;
    };
    let refusal = error.and_then(|error| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<SmtpReplyError>())
            .filter(|reply| reply.is_refused_login())
            .map(ToString::to_string)
    });
    // A relay that could not be reached proves nothing either way.
    if refusal.is_none() && (error.is_some() || route.auth_failure.is_none()) {
        return;
    }
    let route = route.clone();
    let updated = tokio::task::spawn_blocking(move || match refusal {
        Some(refusal) => {
            rmail_common::structured_log!(
                "error", "outbound", "relay_login_refused",
                { "route": route.domain, "error": refusal }
            );
            rmail_common::transport::record_auth_failure(db_path, &route, &refusal)
        }
        None => rmail_common::transport::clear_auth_failure(db_path, &route.domain),
    })
    .await;
    let error = match updated {
        Ok(Ok(())) => return,
        Ok(Err(error)) => format!("{error:#}"),
        Err(error) => error.to_string(),
    };
    rmail_common::structured_log!(
        "error", "outbound", "relay_login_state_failed", { "error": error }
    );
}

async fn smtp_noop(
    connection: &mut SmtpConnection,
    mut trace: Option<&mut DeliveryTrace<'_>>,
) -> anyhow::Result<()> {
    send(&mut connection.reader, b"NOOP\r\n", phase::NOOP).await?;
    if let Some(trace) = trace.as_deref_mut() {
        trace.command("noop", "NOOP", 6);
    }
    let (code, response) = read_response(&mut connection.reader, phase::NOOP).await?;
    if let Some(trace) = trace {
        trace.reply("noop", code, &response);
    }
    if code / 100 != 2 {
        return Err(rejected("NOOP", code, response));
    }
    Ok(())
}

/// Open a session that satisfies `requirement`.
///
/// When nothing demands TLS, a server whose TLS does not work is used without
/// it, as one that offers none would be (RFC 7435): refusing would lose mail
/// and stop no attacker, who can hide the STARTTLS offer just as well. DANE,
/// an enforced MTA-STS policy, REQUIRETLS and relay credentials all rule the
/// fallback out.
#[allow(clippy::too_many_arguments)]
async fn establish_smtp_connection(
    resolver: &TokioAsyncResolver,
    host: &str,
    port: u16,
    implicit_tls: bool,
    auth: Option<&(String, String)>,
    requirement: dane::TlsRequirement<'_>,
    requiretls_message: bool,
    tracking: &TrackingHub,
    tracking_id: &str,
) -> anyhow::Result<SmtpConnection> {
    let may_fall_back =
        !requirement.needs_tls() && auth.is_none() && !requiretls_message && !implicit_tls;
    let open = |starttls| {
        with_or_without_hybrid(host, port, tracking_id, move |key_exchange| {
            open_smtp_session(
                resolver,
                host,
                port,
                implicit_tls,
                auth,
                requirement,
                requiretls_message,
                starttls,
                key_exchange,
                tracking,
                tracking_id,
            )
        })
    };
    if !may_fall_back {
        return open(StartTls::Insist).await;
    }
    let error = match open(StartTls::Prefer).await {
        Ok(connection) => return Ok(connection),
        Err(error) => error,
    };
    let Some(failure) = error
        .downcast_ref::<TlsUnusable>()
        .map(TlsUnusable::to_string)
    else {
        return Err(error);
    };
    log_plaintext_fallback(host, tracking_id, &failure);
    let mut connection = open(StartTls::Skip)
        .await
        .map_err(|error| blame_tls(error, &failure, "TLS"))?;
    connection.tls_failure = Some(failure);
    Ok(connection)
}

/// Open a session, and when the server may have stumbled over the hybrid key
/// exchange, once more without it. Both are opened the same way otherwise, so
/// neither accepts what the other would not.
async fn with_or_without_hybrid<F>(
    host: &str,
    port: u16,
    tracking_id: &str,
    open: impl Fn(KeyExchange) -> F,
) -> anyhow::Result<SmtpConnection>
where
    F: Future<Output = anyhow::Result<SmtpConnection>>,
{
    let error = match open(hybrid::for_host(host, port)).await {
        Ok(connection) => return Ok(connection),
        Err(error) => error,
    };
    let refused = error.is::<hybrid::HelloRefused>()
        || error
            .downcast_ref::<TlsUnusable>()
            .is_some_and(|error| error.hello_refused);
    if !refused {
        return Err(error);
    }
    let failure = format!("{error:#}");
    rmail_common::structured_log!(
        "info", "outbound", "tls_retry_without_hybrid",
        { "host": host, "message_id": tracking_id, "error": failure }
    );
    let mut connection = open(KeyExchange::Classical)
        .await
        .map_err(|error| blame_tls(error, &failure, "the hybrid key exchange"))?;
    if connection.tls == dane::TlsAuth::Plaintext {
        // This time it did not offer TLS at all.
        connection.tls_failure.get_or_insert(failure);
    } else {
        hybrid::avoid(host, port);
    }
    Ok(connection)
}

fn log_plaintext_fallback(host: &str, tracking_id: &str, failure: &str) {
    rmail_common::structured_log!(
        "warn", "outbound", "tls_fallback_to_plaintext",
        { "host": host, "message_id": tracking_id, "error": failure }
    );
}

#[allow(clippy::too_many_arguments)]
async fn open_smtp_session(
    resolver: &TokioAsyncResolver,
    host: &str,
    port: u16,
    implicit_tls: bool,
    auth: Option<&(String, String)>,
    requirement: dane::TlsRequirement<'_>,
    requiretls_message: bool,
    starttls: StartTls,
    key_exchange: KeyExchange,
    tracking: &TrackingHub,
    tracking_id: &str,
) -> anyhow::Result<SmtpConnection> {
    let stream = connect_host_with_fallback(resolver, host, port).await?;
    let peer_addr = stream.peer_addr().ok().map(|address| address.to_string());
    let local_addr = stream.local_addr().ok().map(|address| address.to_string());
    let connection_id = new_tracking_id("smtp-out");
    let mut trace = DeliveryTrace {
        hub: tracking,
        connection_id: &connection_id,
        message_id: tracking_id,
        peer_addr: peer_addr.clone(),
        local_addr: local_addr.clone(),
        bytes_in: 0,
        bytes_out: 0,
    };
    trace.emit(
        "connection",
        "connected",
        Some(format!("{host}:{port}")),
        None,
    );
    let mut tls = dane::TlsAuth::Plaintext;
    let boxed_stream: Box<dyn AsyncStream> = if implicit_tls {
        let started = Instant::now();
        let handshake = dane::connect(stream, host, requirement, key_exchange).await;
        rmail_common::metrics::observe_tls_handshake_duration(started.elapsed());
        let (tls_stream, auth) = handshake.context("implicit TLS")?;
        tls = auth;
        Box::new(tls_stream)
    } else {
        Box::new(stream)
    };
    let mut reader = BufReader::new(boxed_stream);

    let (code, banner) = read_response(&mut reader, phase::GREETING).await?;
    trace.reply("greeting", code, &banner);
    if code != 220 {
        return Err(rejected("connection greeting", code, banner));
    }

    let ehlo = format!("EHLO {}\r\n", helo_name());
    send(&mut reader, ehlo.as_bytes(), phase::HELLO).await?;
    trace.command("ehlo", ehlo.trim_end(), ehlo.len());
    let (code, ehlo_response) = read_response(&mut reader, phase::HELLO).await?;
    trace.reply("ehlo", code, &ehlo_response);
    let mut capabilities = if code != 250 {
        let helo = format!("HELO {}\r\n", helo_name());
        send(&mut reader, helo.as_bytes(), phase::HELLO).await?;
        trace.command("helo", helo.trim_end(), helo.len());
        let (code, response) = read_response(&mut reader, phase::HELLO).await?;
        trace.reply("helo", code, &response);
        if code != 250 {
            return Err(rejected("HELO", code, response));
        }
        SmtpCapabilities::default()
    } else {
        parse_ehlo_capabilities(&ehlo_response)
    };

    let mut tls_failure = None;
    if !implicit_tls && capabilities.starttls && starttls != StartTls::Skip {
        send(&mut reader, b"STARTTLS\r\n", phase::STARTTLS).await?;
        trace.command("starttls", "STARTTLS", 10);
        let (code, response) = read_response(&mut reader, phase::STARTTLS).await?;
        trace.reply("starttls", code, &response);
        if code != 220 {
            // Not a verdict on the message, so never a permanent failure,
            // whatever the reply code.
            let refusal = format!(
                "remote host {host} refused STARTTLS: {}",
                sanitize_header_value(&response)
            );
            if starttls == StartTls::Insist {
                anyhow::bail!(refusal);
            }
            // After 421 the server hangs up, so this takes a new connection.
            if code == 421 {
                return Err(TlsUnusable::new(refusal).into());
            }
            log_plaintext_fallback(host, tracking_id, &refusal);
            tls_failure = Some(refusal);
        }
        if tls_failure.is_none() {
            let inner = reader.into_inner();
            let started = Instant::now();
            let handshake = dane::connect(inner, host, requirement, key_exchange).await;
            rmail_common::metrics::observe_tls_handshake_duration(started.elapsed());
            let (tls_stream, auth) = handshake.map_err(|error| TlsUnusable {
                hello_refused: error.is::<hybrid::HelloRefused>(),
                ..TlsUnusable::new(format!("STARTTLS: {error:#}"))
            })?;
            reader = BufReader::new(Box::new(tls_stream));
            tls = auth;
            trace.emit("tls", "encrypted", Some(host.to_string()), None);

            send(&mut reader, ehlo.as_bytes(), phase::HELLO).await?;
            trace.command("ehlo", ehlo.trim_end(), ehlo.len());
            let (code, ehlo_response) = read_response(&mut reader, phase::HELLO).await?;
            trace.reply("ehlo", code, &ehlo_response);
            if code != 250 {
                let helo = format!("HELO {}\r\n", helo_name());
                send(&mut reader, helo.as_bytes(), phase::HELLO).await?;
                trace.command("helo", helo.trim_end(), helo.len());
                let (code, response) = read_response(&mut reader, phase::HELLO).await?;
                trace.reply("helo", code, &response);
                if code != 250 {
                    return Err(rejected("HELO after STARTTLS", code, response));
                }
                capabilities = SmtpCapabilities::default();
            } else {
                capabilities = parse_ehlo_capabilities(&ehlo_response);
            }
        }
    }

    if auth.is_some() && tls == dane::TlsAuth::Plaintext {
        anyhow::bail!("relay {host} does not offer TLS, so its credentials are not sent");
    }
    if requirement.needs_tls() && tls == dane::TlsAuth::Plaintext {
        if matches!(
            requirement,
            dane::TlsRequirement::Dane(_) | dane::TlsRequirement::Mandatory
        ) {
            return Err(anyhow::anyhow!(
                "remote host {host} does not offer STARTTLS required by its DANE TLSA records"
            ));
        }
        if requiretls_message {
            return Err(permanent_delivery_error(
                format!("remote host {host} does not offer STARTTLS required by REQUIRETLS"),
                Some("5.7.30"),
            ));
        }
        anyhow::bail!("remote host {host} does not offer STARTTLS required by MTA-STS");
    }

    if let Some((user, password)) = auth {
        // Relay credentials go only to a server that proved its identity, so
        // whoever intercepts the connection cannot collect them.
        if !matches!(tls, dane::TlsAuth::Pkix | dane::TlsAuth::Dane) {
            anyhow::bail!(
                "relay {host} did not present a verified certificate, so its credentials are not sent"
            );
        }
        if !capabilities.auth_plain {
            anyhow::bail!("relay {host} does not offer AUTH PLAIN");
        }
        use base64::Engine;
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{password}"));
        send(
            &mut reader,
            format!("AUTH PLAIN {token}\r\n").as_bytes(),
            phase::HELLO,
        )
        .await?;
        trace.command("auth", "AUTH PLAIN ****", 0);
        let (code, response) = read_response(&mut reader, phase::HELLO).await?;
        trace.reply("auth", code, &response);
        if code != 235 {
            return Err(rejected("AUTH", code, response));
        }
    }

    Ok(SmtpConnection {
        reader,
        capabilities,
        tls,
        connection_id,
        peer_addr,
        local_addr,
        transactions: 0,
        tls_failure,
    })
}

/// The order to try a host's addresses in: IPv4 first, then in turn IPv6
/// and IPv4. IPv4 leads because receivers commonly refuse mail from IPv6
/// senders without their own reverse DNS; alternating keeps several dead
/// addresses of one family from using up the time for the other.
fn address_order(addresses: impl IntoIterator<Item = std::net::IpAddr>) -> Vec<std::net::IpAddr> {
    let (v4, v6): (Vec<_>, Vec<_>) = addresses.into_iter().partition(|ip| ip.is_ipv4());
    let (mut v4, mut v6) = (v4.into_iter(), v6.into_iter());
    let mut ordered = Vec::new();
    loop {
        let pair = [v4.next(), v6.next()];
        if pair.iter().all(Option::is_none) {
            return ordered;
        }
        ordered.extend(pair.into_iter().flatten());
    }
}

/// How long one address family's lookup for a host may take.
const ADDRESS_LOOKUP_LIMIT: Duration = Duration::from_secs(10);
/// How long the other family may take once one has addresses.
const ADDRESS_LOOKUP_GRACE: Duration = Duration::from_secs(1);

/// The IPv4 and IPv6 addresses of a host.
///
/// The families are asked for separately: some name servers never answer
/// AAAA questions, and waiting for them must not cost the A record that is
/// already there. Fails only when no family has an address and one of them
/// could not be looked up; a host without addresses gives an empty list.
async fn host_addresses(
    resolver: &TokioAsyncResolver,
    host: &str,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    static HOSTS_FILE: Lazy<trust_dns_resolver::Hosts> = Lazy::new(trust_dns_resolver::Hosts::new);

    if let Ok(address) = host.parse() {
        return Ok(vec![address]);
    }
    if let Ok(name) = host.to_ascii_lowercase().parse::<Name>() {
        let listed = [RecordType::A, RecordType::AAAA]
            .into_iter()
            .filter_map(|family| HOSTS_FILE.lookup_static_host(&Query::query(name.clone(), family)))
            .flat_map(|found| {
                found
                    .iter()
                    .filter_map(|record| record.to_ip_addr())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        if !listed.is_empty() {
            return Ok(listed);
        }
    }

    // Fully qualified: with a search list, a host without an AAAA record
    // would get the address of a namesake in a local domain.
    let name = format!("{}.", host.trim_end_matches('.'));
    let ipv4 = family_addresses(async {
        let found = resolver.ipv4_lookup(name.clone()).await?;
        Ok(found.iter().map(|ip| std::net::IpAddr::V4(*ip)).collect())
    });
    let ipv6 = family_addresses(async {
        let found = resolver.ipv6_lookup(name.clone()).await?;
        Ok(found.iter().map(|ip| std::net::IpAddr::V6(*ip)).collect())
    });
    tokio::pin!(ipv4, ipv6);
    let wait_after = |found: &anyhow::Result<Vec<_>>| match found {
        Ok(addresses) if !addresses.is_empty() => ADDRESS_LOOKUP_GRACE,
        _ => ADDRESS_LOOKUP_LIMIT,
    };
    let timed_out = |_| Err(anyhow::anyhow!("timed out"));
    let (first, second) = tokio::select! {
        found = &mut ipv4 => {
            let other = tokio::time::timeout(wait_after(&found), ipv6).await;
            (found, other.unwrap_or_else(timed_out))
        }
        found = &mut ipv6 => {
            let other = tokio::time::timeout(wait_after(&found), ipv4).await;
            (found, other.unwrap_or_else(timed_out))
        }
    };
    // The message becomes the reason shown for the mail that waits.
    let failed = |error: anyhow::Error| anyhow::anyhow!("resolving {host}: {error:#}");
    match (first, second) {
        (Ok(mut addresses), Ok(others)) => {
            addresses.extend(others);
            if !addresses.is_empty() {
                return Ok(addresses);
            }
            // Perhaps a short name for a relay in a local search domain.
            family_addresses(async { Ok(resolver.lookup_ip(host).await?.iter().collect()) })
                .await
                .map_err(failed)
        }
        (Ok(addresses), Err(_)) | (Err(_), Ok(addresses)) if !addresses.is_empty() => Ok(addresses),
        (Err(error), _) | (_, Err(error)) => Err(failed(error)),
    }
}

/// The outcome of one address lookup within its time limit; a name that has
/// no such record gives an empty list.
async fn family_addresses(
    lookup: impl Future<Output = Result<Vec<std::net::IpAddr>, ResolveError>>,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    match tokio::time::timeout(ADDRESS_LOOKUP_LIMIT, lookup).await {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(error)) => match error.kind() {
            ResolveErrorKind::NoRecordsFound {
                response_code: ResponseCode::NoError | ResponseCode::NXDomain,
                ..
            } => Ok(Vec::new()),
            _ => Err(error.into()),
        },
        Err(_) => anyhow::bail!("timed out"),
    }
}

async fn connect_host_with_fallback(
    resolver: &TokioAsyncResolver,
    host: &str,
    port: u16,
) -> anyhow::Result<TcpStream> {
    const HOST_CONNECT_BUDGET: Duration = Duration::from_secs(30);
    const ADDRESS_CONNECT_BUDGET: Duration = Duration::from_secs(10);
    let started = Instant::now();
    let lookup_result = host_addresses(resolver, host).await;
    rmail_common::metrics::observe_dns_duration(started.elapsed());
    let addresses = lookup_result?;
    if addresses.is_empty() {
        anyhow::bail!("no addresses found for {host}:{port}");
    }

    let deadline = tokio::time::Instant::now() + HOST_CONNECT_BUDGET;
    let mut failures = Vec::new();
    for address in address_order(addresses) {
        let address = std::net::SocketAddr::new(address, port);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let budget = remaining.min(ADDRESS_CONNECT_BUDGET);
        match tokio::time::timeout(budget, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => failures.push(format!("{address}: {error}")),
            Err(_) => failures.push(format!("{address}: timed out after {}s", budget.as_secs())),
        }
    }
    anyhow::bail!(
        "failed to connect to {host}:{port} at any resolved address ({})",
        failures.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn helo_name_defaults_to_the_system_hostname() {
        let name = helo_name();
        assert_eq!(name, rmail_common::config::system_hostname());
        assert!(rmail_common::domain::canonicalize_domain(name).is_ok());
    }

    #[test]
    fn outbound_dns_cache_is_bounded_and_clamps_ttls() {
        let options =
            configure_resolver_options(trust_dns_resolver::config::ResolverOpts::default(), true);

        assert!(options.validate);
        assert_eq!(
            options.ip_strategy,
            trust_dns_resolver::config::LookupIpStrategy::Ipv4AndIpv6
        );
        assert_eq!(options.cache_size, DNS_CACHE_ENTRIES);
        assert_eq!(options.positive_max_ttl, Some(DNS_POSITIVE_MAX_TTL));
        assert_eq!(options.negative_min_ttl, Some(DNS_NEGATIVE_MIN_TTL));
        assert_eq!(options.negative_max_ttl, Some(DNS_NEGATIVE_MAX_TTL));
    }

    #[tokio::test]
    async fn outbound_deliveries_reuse_one_dns_resolver() {
        let first = outbound_resolver().await.unwrap();
        let second = outbound_resolver().await.unwrap();

        assert!(std::ptr::eq(first, second));
    }

    #[test]
    fn smtp_reply_classification_preserves_enhanced_status() {
        let transient = SmtpReplyError::new(
            "RCPT TO",
            450,
            "450 4.2.0 mailbox temporarily unavailable\r\n".into(),
        );
        assert!(!transient.is_permanent());
        assert_eq!(transient.enhanced_status.as_deref(), Some("4.2.0"));
        assert!(transient.to_string().contains("4.2.0"));

        let permanent = SmtpReplyError::new("RCPT TO", 550, "550 5.1.1 no such user\r\n".into());
        assert!(permanent.is_permanent());
        assert_eq!(permanent.enhanced_status.as_deref(), Some("5.1.1"));

        // Wrong relay credentials are the server's problem, not the message's.
        let login = SmtpReplyError::new("AUTH", 535, "535 5.7.8 bad credentials\r\n".into());
        assert!(!login.is_permanent());

        let legacy_transient = SmtpReplyError::new("DATA", 451, "451 try later\r\n".into());
        assert!(!legacy_transient.is_permanent());
        let legacy_permanent = SmtpReplyError::new("DATA", 554, "554 rejected\r\n".into());
        assert!(legacy_permanent.is_permanent());

        // The SMTP reply code, not a contradictory enhanced code, determines
        // whether a queue item may be retried.
        let contradictory = SmtpReplyError::new(
            "RCPT TO",
            450,
            "450 5.1.1 temporary transport error\r\n".into(),
        );
        assert!(!contradictory.is_permanent());
        assert_eq!(retry_backoff_seconds(1, Some("4.2.2"), 7200), 15 * 60);
        assert_eq!(retry_backoff_seconds(1, Some("4.7.0"), 7200), 5 * 60);
        assert_eq!(retry_backoff_seconds(2, Some("4.1.0"), 7200), 120);
        assert_eq!(retry_backoff_seconds(1, Some("4.2.2"), 300), 300);
    }

    /// The settings database the delivery code looks routes up in, shared by
    /// the tests of this process. Each test routes domains of its own.
    fn route_database() -> &'static Path {
        static DATABASE: Lazy<tempfile::TempDir> = Lazy::new(|| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("rmail.db");
            rmail_common::db::init_db(&path).unwrap();
            // Reports come from this host and are signed with its key.
            rmail_common::dkim::add_key(
                &path,
                helo_name(),
                "test",
                rmail_common::dkim::Algorithm::Ed25519,
                None,
            )
            .unwrap();
            rmail_common::dkim::use_database(&path);
            dir
        });
        DB_PATH.get_or_init(|| DATABASE.path().join("rmail.db"))
    }

    /// Held while a test writes to the shared database. SQLite gives up on a
    /// lock after five seconds, which many writers on a busy disk exceed.
    static ROUTE_WRITES: Mutex<()> = Mutex::const_new(());

    /// Send mail for `domain` to a loopback port instead of its MX hosts.
    async fn route_to_loopback(domain: &str, port: u16) {
        let _turn = ROUTE_WRITES.lock().await;
        rmail_common::transport::set_route(
            route_database(),
            domain,
            rmail_common::transport::RouteAction::Relay {
                host: "127.0.0.1".into(),
                port,
                implicit_tls: false,
                username: None,
                password: None,
            },
        )
        .unwrap();
    }

    /// A loopback port nothing listens on.
    async fn closed_port() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Mark of a report this server queued itself.
    const OWN: &str = "X-RMail-Own-Report: yes\r\n";

    /// Mailboxes at `domain`, and what `all` at that domain stands for.
    async fn accounts(domain: &str, mailboxes: &[&str], all: &[&str]) {
        let _turn = ROUTE_WRITES.lock().await;
        let address = |local: &str| match local.contains('@') {
            true => local.to_string(),
            false => format!("{local}@{domain}"),
        };
        for local in mailboxes {
            rmail_common::db::add_mailbox(route_database(), &address(local), None, None, None)
                .unwrap();
        }
        if !all.is_empty() {
            let targets: Vec<_> = all.iter().map(|local| address(local)).collect();
            let targets: Vec<_> = targets.iter().map(String::as_str).collect();
            rmail_common::db::add_alias(route_database(), &address("all"), &targets).unwrap();
        }
    }

    /// A server called `name` that answers RCPT with `reply`, for one session.
    async fn refusing_server(name: &str, reply: &'static str) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let name = name.to_string();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut say = format!("220 {name} ready\r\n");
            let mut line = String::new();
            loop {
                stream.get_mut().write_all(say.as_bytes()).await.unwrap();
                line.clear();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                say = match line.get(..4) {
                    Some("EHLO") => format!("250-{name} Hello\r\n250 8BITMIME\r\n"),
                    Some("RCPT") => format!("{reply}\r\n"),
                    _ => "250 2.0.0 OK\r\n".to_string(),
                };
            }
        });
        port
    }

    struct Claimed {
        _dir: tempfile::TempDir,
        base: PathBuf,
        name: String,
    }

    impl Claimed {
        /// Run one delivery attempt for a message with these spool headers
        /// and this control sidecar.
        async fn run(headers: &str, control: &str) -> Self {
            Self::run_in(headers, control, |_| {}).await
        }

        /// As [`run`](Self::run), in a mail root `prepare` has been at.
        async fn run_in(headers: &str, control: &str, prepare: impl FnOnce(&Path)) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().to_path_buf();
            prepare(&base);
            let maildrop = base.join("outbound").join("maildrop");
            let (queue, inflight) = (maildrop.join("queue"), maildrop.join("inflight"));
            let (sent, failed) = (base.join("outbound/sent"), base.join("outbound/failed"));
            for dir in [&queue, &inflight, &sent, &failed] {
                std::fs::create_dir_all(dir).unwrap();
            }
            let name = "claimed.eml".to_string();
            let eml = inflight.join(&name);
            std::fs::write(&eml, format!("{headers}\r\nSubject: hi\r\n\r\nbody\r\n")).unwrap();
            let json = rmail_common::outbound::control_path_for_eml(&eml);
            std::fs::write(&json, control).unwrap();
            let hub = Arc::new(TrackingHub::start(&base, "outbound-test").unwrap());
            // On the heap, as the worker's own tasks are: a test that makes
            // several attempts would overflow its stack.
            Box::pin(process_claim(
                eml,
                json,
                base.clone(),
                queue,
                sent,
                failed,
                ConnectionPool::new(1, 1),
                hub,
                OutboundConfig::default(),
            ))
            .await;
            Self {
                _dir: dir,
                base,
                name,
            }
        }

        /// The message's control record if it is in `spool` now.
        fn control(&self, spool: &str) -> Option<rmail_common::outbound::QueueControl> {
            let eml = self.base.join("outbound").join(spool).join(&self.name);
            eml.exists().then(|| {
                let json = rmail_common::outbound::control_path_for_eml(&eml);
                serde_json::from_str(&std::fs::read_to_string(json).unwrap()).unwrap()
            })
        }

        /// Messages in the inbox of an account of this mail root.
        fn inbox(&self, address: &str) -> usize {
            let (local, domain) = address.split_once('@').unwrap();
            rmail_common::imap_state::load_folder(&self.base, domain, local, "INBOX")
                .map_or(0, |(_, messages)| messages.len())
        }

        /// Reports queued by the attempt.
        fn reports(&self) -> Vec<String> {
            std::fs::read_dir(self.base.join("outbound/maildrop/queue"))
                .unwrap()
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|extension| extension == "eml"))
                .filter(|path| !path.ends_with(&self.name))
                .map(|path| std::fs::read_to_string(path).unwrap())
                .collect()
        }
    }

    /// A message that came in over SMTP and was forwarded, as the submission
    /// side leaves it, is followed until another server has it. It is claimed
    /// each time through the worker's index of the queue, after the recipient's
    /// server asked for it and after an administrator did.
    #[tokio::test]
    async fn the_history_shows_a_refusal_for_now_and_the_delivery_after_it() {
        use rmail_common::message_trace::{Search, history, search};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        route_to_loopback("history.test", listener.local_addr().unwrap().port()).await;
        let server = tokio::spawn(async move {
            let later = "451 4.7.1 Greylisted, \u{1b}[2J come back";
            for answer in [later, later, "250 2.1.5 OK"] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                stream
                    .get_mut()
                    .write_all(b"220 mx.history.test\r\n")
                    .await
                    .unwrap();
                let mut line = String::new();
                while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let reply = match line.split([' ', '\r']).next().unwrap() {
                        "RCPT" => answer,
                        "DATA" => "354 go on",
                        "QUIT" => break,
                        "." => "250 2.0.0 Taken",
                        "EHLO" | "MAIL" | "RSET" => "250 OK",
                        // The message itself.
                        _ => "",
                    };
                    if !reply.is_empty() {
                        let reply = format!("{reply}\r\n");
                        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
                    }
                    line.clear();
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let spool = |name: &str| base.join("outbound").join(name);
        for name in ["maildrop/queue", "maildrop/inflight", "sent", "failed"] {
            std::fs::create_dir_all(spool(name)).unwrap();
        }
        drop(TrackingHub::start(&base, "smtpd").unwrap());
        let queued = rmail_common::outbound::queue_outbound_with_options(
            &base,
            "far@history.test",
            b"Subject: hi\r\n\r\nbody\r\n",
            Some("ann@example.test"),
            rmail_common::outbound::QueueOptions {
                tracking_id: Some("message-e2e".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let name = queued.file_name().unwrap().to_owned();
        let accepted = Facts {
            sender: Some("ann@example.test".to_string()),
            targets: vec!["far@history.test".to_string()],
            ..Facts::of("team@example.test", Outcome::Unfinished)
        };
        let forwarded = Facts {
            via: Some("team@example.test".to_string()),
            queue_file: Some(name.to_string_lossy().into_owned()),
            ..Facts::of("far@history.test", Outcome::Waiting)
        };
        let step =
            |phase, facts| TrackingEvent::about("smtpd", "message-e2e", "message", phase, facts);
        rmail_common::tracking::record(
            &base,
            vec![
                step("recipient_accepted", accepted),
                step("queued", forwarded),
            ],
        )
        .unwrap();

        let far = |outcome: Outcome, state: &'static str| {
            let base = base.clone();
            async move {
                // The hub writes a moment later.
                for _ in 0..200 {
                    let by = Search {
                        text: "far@history.test".to_string(),
                        outcome: Some(outcome),
                        limit: 5,
                        ..Default::default()
                    };
                    let found = search(&base, &by).unwrap().messages;
                    if let Some(message) = found.first()
                        && message.recipients[0].state == state
                    {
                        return message.recipients[0].clone();
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                panic!("never {state}");
            }
        };
        let hub = Arc::new(TrackingHub::start(&base, "outbound").unwrap());
        let maildrop = spool("maildrop");
        let mut queue = rmail_queue_manager::QueueIndex::new(&maildrop);
        for (attempt, outcome, state) in [
            (
                1,
                Outcome::Waiting,
                "Waiting: the server for history.test did not take it yet",
            ),
            (
                2,
                Outcome::Waiting,
                "Waiting: the server for history.test did not take it in 2 attempts",
            ),
            (3, Outcome::Delivered, "Taken by 127.0.0.1"),
        ] {
            if attempt == 2 {
                let node = rmail_common::etrn::Node::Domain("history.test".to_string());
                assert_eq!(queue.start_queue_runs(&[node]).unwrap(), 1);
            } else if attempt == 3 {
                use rmail_queue_manager::spool::{Action, Spool};
                let names = [name.to_string_lossy().into_owned()];
                let done =
                    rmail_queue_manager::history::apply(&base, Spool::Queue, &names, Action::Retry)
                        .unwrap();
                rmail_common::tracking::record(&base, done.events).unwrap();
            }
            let (eml, json) = loop {
                let claimed;
                (queue, claimed) = claim_one(&maildrop, queue, 1).await;
                match claimed {
                    Ok(claimed) => break claimed,
                    Err(wait) => tokio::time::sleep(wait.min(Duration::from_millis(50))).await,
                }
            };
            Box::pin(process_claim(
                eml,
                json,
                base.clone(),
                spool("maildrop/queue"),
                spool("sent"),
                spool("failed"),
                ConnectionPool::new(1, 1),
                hub.clone(),
                OutboundConfig::default(),
            ))
            .await;
            let now = far(outcome, state).await;
            assert_eq!(now.outcome, outcome);
            if outcome == Outcome::Waiting {
                let reason = now.reason.unwrap();
                assert!(reason.contains("451 4.7.1"), "{reason}");
                assert!(now.due_at.unwrap() > Utc::now().timestamp());
                assert_eq!(now.queued.unwrap().spool, "queue");
            } else {
                assert!(now.queued.is_none());
                assert_eq!(now.reason, None);
            }
        }
        server.await.unwrap();

        let told = history(&base, "message-e2e").unwrap().unwrap();
        let steps: Vec<_> = told.steps.iter().map(|step| step.text.as_str()).collect();
        assert_eq!(
            steps,
            [
                "Accepted team@example.test as a recipient, which stands for far@history.test",
                "Put in the queue to be sent to far@history.test (through team@example.test)",
                "Started to send it for far@history.test",
                "The server for history.test did not take it for far@history.test yet",
                "Attempt 2 to send it for far@history.test",
                "The server for history.test did not take it for far@history.test yet",
                "An administrator started another attempt for far@history.test",
                "Started to send it for far@history.test",
                "127.0.0.1 took it for far@history.test",
            ]
        );
        assert!(told.steps[3].due_at.is_some());
        // Those who watch the queue read more about it than the timeline has.
        let notes: Vec<_> = told
            .events
            .iter()
            .filter(|event| matches!(event.phase.as_str(), "attempting" | "delivered"))
            .filter(|event| event.kind == "delivery")
            .map(|event| event.detail.clone().unwrap())
            .collect();
        let file = name.to_string_lossy();
        assert_eq!(
            notes,
            [
                format!("attempt 1 for {file}"),
                format!("attempt 2 for {file}"),
                format!("attempt 1 for {file}"),
                file.to_string()
            ]
        );
        assert!(
            [4, 7, 8]
                .iter()
                .all(|step| told.steps[*step].detail.is_none())
        );
        // The commands and replies are there too.
        assert!(told.events.iter().any(|event| event.kind == "reply"));
    }

    /// A report about a failure and its cause lead to each other.
    #[tokio::test]
    async fn a_bounce_is_linked_to_its_message() {
        const DAY: i64 = 24 * 3600;
        route_to_loopback("bounce.test", closed_port().await).await;
        let headers = "X-RMail-Envelope-From: sender@example.test\r\n\
                       X-RMail-Envelope-To: user@bounce.test\r\n";
        let claimed = Claimed::run(headers, &old_sidecar(40, 30 * DAY)).await;
        assert_eq!(claimed.reports().len(), 1);
        for _ in 0..200 {
            let told = rmail_common::message_trace::history(&claimed.base, "message-test")
                .unwrap()
                .unwrap();
            if let [related] = &told.related[..] {
                assert_eq!(
                    told.message.unwrap().recipients[0].outcome,
                    Outcome::Bounced
                );
                assert_eq!(related.relation, "result");
                assert_eq!(related.message.sender.as_deref(), Some(""));
                assert_eq!(related.message.recipients[0].address, "sender@example.test");
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the report was not recorded");
    }

    /// A sidecar as written before expiry went by age, `age` seconds ago.
    fn old_sidecar(attempts: u32, age: i64) -> String {
        serde_json::json!({
            "tracking_id": "message-test",
            "attempts": attempts,
            "max_attempts": 5,
            "priority": 0,
            "next_try": null,
            "last_error": null,
            "created_at": Utc::now().timestamp() - age,
        })
        .to_string()
    }

    #[tokio::test]
    async fn undeliverable_mail_is_retried_by_age_and_not_by_attempts() {
        const HOUR: i64 = 3600;
        route_to_loopback("retry.test", closed_port().await).await;
        let to = "X-RMail-Envelope-To: user@retry.test\r\n";
        let from = "X-RMail-Envelope-From: sender@example.test\r\n";

        // The old fifth and last attempt is now one of many, and the sender
        // is not bothered yet.
        let claimed = Claimed::run(&format!("{from}{to}"), &old_sidecar(4, 15 * 60)).await;
        let control = claimed.control("maildrop/queue").expect("still queued");
        assert_eq!(control.attempts, 5);
        assert!(control.next_try.unwrap() > Utc::now().timestamp());
        assert!(claimed.reports().is_empty());

        // After a day the waits are capped and the sender knows.
        let claimed = Claimed::run(&format!("{from}{to}"), &old_sidecar(30, 24 * HOUR)).await;
        let control = claimed.control("maildrop/queue").expect("still queued");
        let wait = control.next_try.unwrap() - Utc::now().timestamp();
        assert!((2 * HOUR - 60..=2 * HOUR).contains(&wait), "{wait}");
        assert!(control.delay_notification_sent);
        let reports = claimed.reports();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("Action: delayed\r\n"), "{}", reports[0]);

        // The last attempt is made at the expiry time.
        let claimed = Claimed::run(&format!("{from}{to}"), &old_sidecar(60, 119 * HOUR)).await;
        let control = claimed.control("maildrop/queue").expect("still queued");
        assert_eq!(control.next_try, Some(control.created_at + 120 * HOUR));

        let claimed = Claimed::run(&format!("{from}{to}"), &old_sidecar(61, 120 * HOUR)).await;
        let control = claimed.control("failed").expect("expired");
        assert_eq!(
            rmail_queue_manager::spool::explain(&control).as_deref(),
            Some("Given up after 120 hours. The recipient's server could not be reached.")
        );
        let reports = claimed.reports();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("Action: failed\r\n"), "{}", reports[0]);
        assert!(
            reports[0].contains("\r\n\r\nDKIM-Signature: "),
            "{}",
            reports[0]
        );

        // Bounces are given up on earlier, without a further report.
        let claimed = Claimed::run(to, &old_sidecar(10, 47 * HOUR)).await;
        assert!(claimed.control("maildrop/queue").is_some());
        let claimed = Claimed::run(to, &old_sidecar(10, 48 * HOUR)).await;
        assert!(claimed.control("failed").is_some());
        assert!(claimed.reports().is_empty());
    }

    /// Mail that finds no way to a server, for a mailbox that is here.
    #[tokio::test]
    async fn mail_for_a_mailbox_of_this_server_does_not_fail() {
        const HOUR: i64 = 3600;
        accounts("astray.test", &["ann", "full"], &[]).await;
        let user = |local: &str| format!("{local}@astray.test");
        rmail_common::db::set_mailbox_quota(route_database(), &user("full"), Some(1)).unwrap();
        let from = "X-RMail-Envelope-From: sender@example.test\r\n";
        let to = |local: &str| format!("X-RMail-Envelope-To: {}\r\n", user(local));

        // For a while its server may just be restarting.
        route_to_loopback("astray.test", closed_port().await).await;
        let claimed = Claimed::run(&to("ann"), &old_sidecar(1, HOUR / 2)).await;
        assert!(claimed.control("maildrop/queue").is_some());
        assert_eq!(claimed.inbox(&user("ann")), 0);
        // A report, and mail with a sender.
        for headers in [to("ann"), format!("{from}{}", to("ann"))] {
            let claimed = Claimed::run(&headers, &old_sidecar(3, HOUR + 1)).await;
            assert!(claimed.control("sent").is_some());
            assert_eq!(claimed.inbox(&user("ann")), 1);
            assert!(claimed.reports().is_empty());
        }
        // Mail for others fails as before, when its time is over.
        let headers = format!("{from}{}", to("nobody"));
        let claimed = Claimed::run(&headers, &old_sidecar(3, HOUR + 1)).await;
        assert!(claimed.control("maildrop/queue").is_some());
        let claimed = Claimed::run(&headers, &old_sidecar(3, 90 * 24 * HOUR)).await;
        assert!(claimed.control("failed").is_some());
        assert_eq!(claimed.reports().len(), 1);

        // Who asked to hear of it hears that it arrived, not that it went to
        // a server that sends no reports.
        let headers = format!("{from}X-RMail-DSN-Notify: SUCCESS\r\n{}", to("ann"));
        let claimed = Claimed::run(&headers, &old_sidecar(3, HOUR + 1)).await;
        let reports = claimed.reports();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("Action: delivered\r\n"), "{reports:?}");
        assert!(!reports[0].contains("relayed"), "{reports:?}");

        // A full mailbox may have room again before the message's time is
        // over. Then its sender hears of it.
        let headers = format!("{from}{}", to("full"));
        let claimed = Claimed::run(&headers, &old_sidecar(3, HOUR + 1)).await;
        let control = claimed.control("maildrop/queue").expect("it waits");
        assert_eq!(control.last_enhanced_status.as_deref(), Some("4.2.2"));
        assert!(claimed.reports().is_empty());
        let claimed = Claimed::run(&headers, &old_sidecar(3, 90 * 24 * HOUR)).await;
        assert!(claimed.control("failed").is_some());
        let reports = claimed.reports();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("the mailbox is full"), "{reports:?}");

        // An administrator stopped the domain's mail.
        {
            let _turn = ROUTE_WRITES.lock().await;
            rmail_common::transport::set_route(
                route_database(),
                "astray.test",
                rmail_common::transport::RouteAction::Reject {
                    reply: "550 5.1.2 closed".into(),
                },
            )
            .unwrap();
        }
        for headers in [
            format!("{OWN}{}", to("ann")),
            format!("{from}{}", to("ann")),
        ] {
            let claimed = Claimed::run(&headers, &old_sidecar(3, HOUR + 1)).await;
            assert!(claimed.control("failed").is_some());
            assert_eq!(claimed.inbox(&user("ann")), 0);
        }
    }

    /// Another server at the address this one's mail leads to refuses what
    /// it does not know. Only for a report nobody would hear of that.
    #[tokio::test]
    async fn a_refusal_is_the_senders_to_hear() {
        accounts("refused.test", &["ann"], &[]).await;
        let to = "X-RMail-Envelope-To: ann@refused.test\r\n";
        let refusal = "550 5.1.1 Unknown";
        let run = async |name: &str, headers: String| {
            route_to_loopback("refused.test", refusing_server(name, refusal).await).await;
            let claimed = Claimed::run(&headers, &old_sidecar(0, 0)).await;
            let filed = claimed.inbox("ann@refused.test") == 1;
            assert_eq!(claimed.control("sent").is_some(), filed);
            assert_eq!(claimed.control("failed").is_some(), !filed);
            filed
        };
        assert!(run("mx.else.test", format!("{OWN}{to}")).await);
        // Without a sender, but not known to be a report of ours.
        assert!(!run("mx.else.test", to.to_string()).await);
        let from = "X-RMail-Envelope-From: sender@example.test\r\n";
        assert!(!run("mx.else.test", format!("{from}{to}")).await);
        // Our own server refuses for the recipient.
        assert!(!run(helo_name(), format!("{OWN}{to}")).await);
    }

    /// One of several mailboxes behind an address cannot be written.
    #[tokio::test]
    async fn the_rest_of_an_alias_is_not_forgotten() {
        accounts("part.test", &["ann", "bob"], &["ann", "bob"]).await;
        route_to_loopback("part.test", closed_port().await).await;
        let headers =
            "X-RMail-Envelope-From: sender@example.test\r\nX-RMail-Envelope-To: all@part.test\r\n";
        let blocked = |base: &Path| {
            std::fs::create_dir_all(base.join("part.test")).unwrap();
            std::fs::write(base.join("part.test/bob"), b"").unwrap();
        };
        let claimed = Claimed::run_in(headers, &old_sidecar(3, 2 * 3600), blocked).await;
        assert_eq!(claimed.inbox("ann@part.test"), 1);
        let control = claimed.control("maildrop/queue").expect("still queued");
        assert_eq!(control.filed_for, ["ann@part.test"]);
        // Not a word about files here.
        let said = control.last_error.as_deref().unwrap();
        assert!(!said.contains("part.test"), "{said}");
        // Its server can be reached again, and would give it to both.
        let port = refusing_server(helo_name(), "250 2.1.5 OK").await;
        route_to_loopback("part.test", port).await;
        let control = serde_json::to_string(&control).unwrap();
        let claimed = Claimed::run(headers, &control).await;
        assert!(claimed.control("sent").is_some());
        assert_eq!(claimed.inbox("ann@part.test"), 0);
        assert_eq!(claimed.inbox("bob@part.test"), 1);

        // The address stands for somebody else now.
        accounts("part.test", &[], &["x@far.test"]).await;
        let claimed = Claimed::run(headers, &control).await;
        let control = claimed.control("failed").expect("some have it");
        assert_eq!(control.last_error.as_deref(), Some(local::NOT_TO_ALL));
        assert_eq!(claimed.reports().len(), 1);
    }

    /// Whether the recipient is here could not be found out, or the mailbox
    /// not be written: the message stays, however old, unless there is
    /// somebody to tell.
    #[tokio::test]
    async fn mail_is_not_given_up_while_its_mailbox_cannot_be_used() {
        accounts("stuck.test", &["ann"], &[]).await;
        route_to_loopback("stuck.test", closed_port().await).await;
        let to = "X-RMail-Envelope-To: ann@stuck.test\r\n";
        let blocked = |base: &Path| {
            // The account's directory cannot be made.
            std::fs::write(base.join("stuck.test"), b"").unwrap();
        };
        let claimed = Claimed::run_in(to, &old_sidecar(9, 90 * 24 * 3600), blocked).await;
        let control = claimed.control("maildrop/queue").expect("still queued");
        assert!(control.next_try.unwrap() > Utc::now().timestamp() + LOCAL_BUSY_SECONDS);

        let headers = format!("X-RMail-Envelope-From: sender@example.test\r\n{to}");
        let claimed = Claimed::run_in(&headers, &old_sidecar(9, 2 * 3600), blocked).await;
        assert!(claimed.control("maildrop/queue").is_some());
        assert!(claimed.reports().is_empty());
        let claimed = Claimed::run_in(&headers, &old_sidecar(9, 90 * 24 * 3600), blocked).await;
        assert!(claimed.control("failed").is_some());
        let reports = claimed.reports();
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0].contains("the mailbox cannot be written at the moment"),
            "{reports:?}"
        );
    }

    /// Somebody else is writing to the mailbox. That is over in a moment.
    #[tokio::test]
    async fn a_mailbox_in_use_is_tried_again_soon() {
        accounts("inuse.test", &["ann"], &[]).await;
        route_to_loopback("inuse.test", closed_port().await).await;
        let mut writer = None;
        let to = "X-RMail-Envelope-To: ann@inuse.test\r\n";
        let claimed = Claimed::run_in(to, &old_sidecar(9, 2 * 3600), |base| {
            rmail_common::imap_state::init_account(base, "inuse.test", "ann").unwrap();
            let path = rmail_common::imap_state::state_db_path(base, "inuse.test", "ann");
            let conn = rusqlite::Connection::open(path).unwrap();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            writer = Some(conn);
        })
        .await;
        drop(writer);
        let control = claimed.control("maildrop/queue").expect("still queued");
        let wait = control.next_try.unwrap() - Utc::now().timestamp();
        assert!(wait <= LOCAL_BUSY_SECONDS, "{wait}");
        let control = serde_json::to_string(&control).unwrap();
        let claimed = Claimed::run(to, &control).await;
        assert!(claimed.control("sent").is_some());
        assert_eq!(claimed.inbox("ann@inuse.test"), 1);
    }

    /// A stranger's message for somebody with filter rules, which nothing but
    /// smtpd can run: its sender hears that it failed.
    #[tokio::test]
    async fn mail_that_rules_would_have_to_see_fails_as_before() {
        accounts("rules.test", &["ann"], &[]).await;
        rmail_common::db::save_active_sieve_script(
            route_database(),
            "ann@rules.test",
            "all",
            "discard;",
            false,
        )
        .unwrap();
        route_to_loopback("rules.test", closed_port().await).await;
        let to = "X-RMail-Envelope-To: ann@rules.test\r\n";
        let from = "X-RMail-Envelope-From: sender@example.test\r\n";
        let old = old_sidecar(9, 90 * 24 * 3600);
        let claimed = Claimed::run(&format!("{from}{to}"), &old).await;
        assert!(claimed.control("failed").is_some());
        assert_eq!(claimed.inbox("ann@rules.test"), 0);
        assert_eq!(claimed.reports().len(), 1);
        let claimed = Claimed::run(&format!("{OWN}{to}"), &old).await;
        assert!(claimed.control("sent").is_some());
        assert_eq!(claimed.inbox("ann@rules.test"), 1);
    }

    #[test]
    fn a_servers_answer_stands() {
        const PATIENCE: i64 = local::PATIENCE;
        let refused = |code| rejected("RCPT", code, format!("{code} 5.1.1 no"));
        let lost = || anyhow::anyhow!("connection refused");
        assert!(!went_astray(&refused(550), false, i64::MAX, true));
        assert!(!went_astray(&refused(451), false, i64::MAX, true));
        // Unless it is not our own and nobody would hear of it.
        assert!(went_astray(&refused(550), true, 0, false));
        assert!(!went_astray(&refused(451), true, PATIENCE, false));
        assert!(went_astray(&refused(451), true, PATIENCE, true));
        for code in [550, 451] {
            let mut ours = refused(code);
            ours.downcast_mut::<SmtpReplyError>().unwrap().from_us = true;
            assert!(!went_astray(&ours, true, i64::MAX, true));
        }
        let mut ours = rejected("DATA", 550, "550 5.7.1 no".into());
        ours.downcast_mut::<SmtpReplyError>().unwrap().from_us = true;
        let ours = blame_tls(ours, "bad certificate", "TLS");
        assert!(!is_definitive(&ours));
        assert!(!went_astray(&ours, true, i64::MAX, true));

        assert!(!went_astray(&lost(), false, PATIENCE - 1, false));
        assert!(went_astray(&lost(), false, PATIENCE, false));
        let nowhere = permanent_delivery_error("no such domain", None);
        assert!(went_astray(&nowhere, false, 0, false));
        // It may have been delivered.
        let unknown = anyhow::Error::from(OutcomeUnknown(lost()));
        assert!(!went_astray(&unknown, false, PATIENCE, false));
    }

    #[tokio::test]
    async fn delay_notices_go_to_verified_senders_or_on_request() {
        route_to_loopback("delay.test", closed_port().await).await;
        let sender = "X-RMail-Envelope-From: sender@example.test\r\n";
        let to = "X-RMail-Envelope-To: user@delay.test\r\n";
        for (extra, reports) in [
            ("", 1),
            ("X-RMail-Unverified-Sender: yes\r\n", 0),
            ("X-RMail-DSN-Notify: FAILURE\r\n", 0),
            ("X-RMail-DSN-Notify: DELAY\r\n", 1),
            ("X-RMail-DSN-Notify: NEVER\r\n", 0),
        ] {
            let claimed =
                Claimed::run(&format!("{sender}{extra}{to}"), &old_sidecar(9, 5 * 3600)).await;
            assert_eq!(claimed.reports().len(), reports, "{extra}");
        }
    }

    #[tokio::test]
    async fn times_in_the_future_do_not_put_off_expiry() {
        route_to_loopback("future.test", closed_port().await).await;
        let headers =
            "X-RMail-Envelope-From: a@example.test\r\nX-RMail-Envelope-To: user@future.test\r\n";
        const YEAR: i64 = 365 * 86_400;
        let mut requeued: serde_json::Value =
            serde_json::from_str(&old_sidecar(3, 86_400)).unwrap();
        requeued["requeued_at"] = (Utc::now().timestamp() + YEAR).into();
        for sidecar in [old_sidecar(3, -YEAR), requeued.to_string()] {
            let claimed = Claimed::run(headers, &sidecar).await;
            let control = claimed.control("maildrop/queue").expect("still queued");
            // Kept, so that the time to live runs from now on.
            let now = Utc::now().timestamp();
            assert!((now - 60..=now).contains(&control.queued_since()));
        }
    }

    #[tokio::test]
    async fn a_lost_control_record_does_not_expire_the_message() {
        route_to_loopback("lost.test", closed_port().await).await;
        let headers =
            "X-RMail-Envelope-From: a@example.test\r\nX-RMail-Envelope-To: user@lost.test\r\n";
        let claimed = Claimed::run(headers, "not json").await;
        let control = claimed.control("maildrop/queue").expect("still queued");
        assert!(Utc::now().timestamp() - control.created_at < 60);
    }

    const DNS_A: u16 = 1;
    const DNS_MX: u16 = 15;
    const DNS_AAAA: u16 = 28;

    fn mx_rdata(preference: u16, host: &str) -> Vec<u8> {
        let mut rdata = preference.to_be_bytes().to_vec();
        for label in host.split('.').filter(|label| !label.is_empty()) {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        rdata
    }

    /// A resolver that asks a DNS server on loopback, which answers each
    /// question with `answer(name, record type)`: a response code and the
    /// data of the records found, or nothing at all.
    async fn loopback_dns(
        answer: impl Fn(&str, u16) -> Option<(u8, Vec<Vec<u8>>)> + Send + 'static,
    ) -> TokioAsyncResolver {
        let mut options = trust_dns_resolver::config::ResolverOpts::default();
        options.timeout = Duration::from_millis(200);
        options.attempts = 1;
        loopback_dns_with(options, answer).await
    }

    async fn loopback_dns_with(
        options: trust_dns_resolver::config::ResolverOpts,
        answer: impl Fn(&str, u16) -> Option<(u8, Vec<Vec<u8>>)> + Send + 'static,
    ) -> TokioAsyncResolver {
        use trust_dns_resolver::config::{NameServerConfigGroup, ResolverConfig};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut packet = [0u8; 1500];
            while let Ok((len, peer)) = socket.recv_from(&mut packet).await {
                let mut end = 12;
                let mut name = String::new();
                while packet[end] != 0 {
                    let label = usize::from(packet[end]);
                    name.push_str(std::str::from_utf8(&packet[end + 1..end + 1 + label]).unwrap());
                    name.push('.');
                    end += 1 + label;
                }
                let record_type = u16::from_be_bytes([packet[end + 1], packet[end + 2]]);
                let question = 12..end + 5;
                assert!(question.end <= len);
                let Some((code, records)) = answer(&name.to_ascii_lowercase(), record_type) else {
                    continue;
                };
                // Response, recursion desired and available.
                let mut reply = vec![packet[0], packet[1], 0x81, 0x80 | code, 0, 1];
                reply.extend_from_slice(&(records.len() as u16).to_be_bytes());
                reply.extend_from_slice(&[0; 4]);
                reply.extend_from_slice(&packet[question]);
                for rdata in records {
                    reply.extend_from_slice(&[0xc0, 12]);
                    reply.extend_from_slice(&record_type.to_be_bytes());
                    reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                    reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    reply.extend_from_slice(&rdata);
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        let servers =
            NameServerConfigGroup::from_ips_clear(&["127.0.0.1".parse().unwrap()], port, true);
        // A search domain in which every name exists, as with a wildcard.
        let search = vec!["search.test.".parse().unwrap()];
        let mut options = configure_resolver_options(options, false);
        options.use_hosts_file = false;
        TokioAsyncResolver::tokio(ResolverConfig::from_parts(None, search, servers), options)
            .unwrap()
    }

    #[tokio::test]
    async fn only_a_nonexistent_recipient_domain_fails_for_good() {
        const SERVFAIL: u8 = 2;
        const NXDOMAIN: u8 = 3;
        const REFUSED: u8 = 5;
        let resolver = loopback_dns(|name, record_type| {
            assert_eq!(record_type, DNS_MX);
            match name {
                "mx.test." => Some((
                    0,
                    vec![mx_rdata(20, "second.test"), mx_rdata(10, "first.test")],
                )),
                "implicit.test." => Some((0, Vec::new())),
                "null.test." => Some((0, vec![mx_rdata(0, "")])),
                "gone.test." => Some((NXDOMAIN, Vec::new())),
                "broken.test." => Some((SERVFAIL, Vec::new())),
                "refused.test." => Some((REFUSED, Vec::new())),
                "silent.test." => None,
                other => panic!("unexpected query for {other}"),
            }
        })
        .await;
        let hosts = |targets: Vec<Target>| {
            targets
                .into_iter()
                .map(|target| target.host)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            hosts(mx_targets(&resolver, "mx.test").await.unwrap()),
            ["first.test", "second.test"]
        );
        assert_eq!(
            hosts(mx_targets(&resolver, "implicit.test").await.unwrap()),
            ["implicit.test"]
        );
        for (domain, status) in [("gone.test", "5.1.2"), ("null.test", "5.1.10")] {
            let error = mx_targets(&resolver, domain).await.err().unwrap();
            let permanent = error
                .downcast_ref::<PermanentDeliveryError>()
                .unwrap_or_else(|| panic!("{domain}: {error:#}"));
            assert_eq!(permanent.enhanced_status.as_deref(), Some(status));
        }
        // A resolver failure says nothing about the domain: no bounce, and no
        // delivery to its A record either.
        for domain in ["broken.test", "refused.test", "silent.test"] {
            let error = mx_targets(&resolver, domain).await.err().expect(domain);
            assert!(
                error.downcast_ref::<PermanentDeliveryError>().is_none(),
                "{domain}: {error:#}"
            );
        }
    }

    #[test]
    fn addresses_alternate_between_families_starting_with_ipv4() {
        let addresses = |list: &[&str]| -> Vec<std::net::IpAddr> {
            list.iter().map(|ip| ip.parse().unwrap()).collect()
        };
        assert_eq!(
            address_order(addresses(&[
                "2001:db8::1",
                "2001:db8::2",
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.3"
            ])),
            addresses(&[
                "192.0.2.1",
                "2001:db8::1",
                "192.0.2.2",
                "2001:db8::2",
                "192.0.2.3"
            ])
        );
        assert_eq!(
            address_order(addresses(&["2001:db8::1"])),
            addresses(&["2001:db8::1"])
        );
    }

    #[tokio::test]
    async fn a_host_whose_ipv4_address_is_dead_is_reached_over_ipv6() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            eprintln!("no IPv6 loopback here; skipping");
            return;
        };
        let port = listener.local_addr().unwrap().port();
        // Nothing listens on the IPv4 loopback address at this port.
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        let resolver = loopback_dns(|_, record_type| match record_type {
            DNS_A => Some((0, vec![vec![127, 0, 0, 1]])),
            DNS_AAAA => Some((0, vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()])),
            _ => Some((0, Vec::new())),
        })
        .await;
        let stream = connect_host_with_fallback(&resolver, "mx.dual.test", port)
            .await
            .unwrap();
        assert!(stream.peer_addr().unwrap().is_ipv6());
    }

    #[tokio::test]
    async fn an_address_family_that_gets_no_answer_does_not_hold_up_the_other() {
        // With the timeouts of the live resolver, which add up to more than
        // a lookup may take.
        let resolver = loopback_dns_with(Default::default(), |name, record_type| {
            let ipv4 = vec![vec![192, 0, 2, 1]];
            let ipv6 = vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()];
            match (name, record_type) {
                ("noaaaa.test.", DNS_A) => Some((0, ipv4)),
                ("noaaaa.test.", _) => None,
                ("noa.test.", DNS_AAAA) => Some((0, ipv6)),
                ("noa.test.", _) => None,
                ("servfail.test.", DNS_A) => Some((0, ipv4)),
                ("servfail.test.", _) => Some((2, Vec::new())),
                // Only a search domain has an AAAA record for this name.
                ("single.test.", DNS_A) => Some((0, ipv4)),
                ("single.test.search.test.", DNS_AAAA) => Some((0, ipv6)),
                // A relay's short name is found in the search domain.
                ("relay.search.test.", DNS_A) => Some((0, ipv4)),
                _ => Some((3, Vec::new())),
            }
        })
        .await;
        for (host, expected) in [
            ("noaaaa.test", "192.0.2.1"),
            ("noa.test", "::1"),
            ("servfail.test", "192.0.2.1"),
            ("single.test", "192.0.2.1"),
            ("relay", "192.0.2.1"),
            ("192.0.2.7", "192.0.2.7"),
        ] {
            let started = Instant::now();
            let addresses = host_addresses(&resolver, host).await.unwrap();
            assert_eq!(
                addresses,
                [expected.parse::<std::net::IpAddr>().unwrap()],
                "{host}"
            );
            assert!(started.elapsed() < ADDRESS_LOOKUP_LIMIT / 2, "{host}");
        }
    }

    #[tokio::test]
    async fn a_host_that_cannot_be_looked_up_is_not_one_without_addresses() {
        let resolver = loopback_dns(|name, record_type| match (name, record_type) {
            ("broken.test.", DNS_A) => Some((2, Vec::new())),
            ("silent.test.", _) => None,
            _ => Some((0, Vec::new())),
        })
        .await;
        for host in ["broken.test", "silent.test"] {
            let error = host_addresses(&resolver, host).await.unwrap_err();
            let error = error.to_string();
            assert!(error.starts_with(&format!("resolving {host}: ")), "{error}");
        }
        assert!(
            host_addresses(&resolver, "empty.test")
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A queued message whose body is `body`, for the streaming functions.
    fn message_file(body: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        std::fs::write(&path, body).unwrap();
        (dir, path)
    }

    fn client(stream: tokio::io::DuplexStream) -> BufReader<Box<dyn AsyncStream>> {
        BufReader::new(Box::new(stream))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_server_gets_the_time_the_standard_allows() {
        // Accepting a message may take nearly ten minutes.
        let (ours, theirs) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut server = BufReader::new(theirs);
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            assert_eq!(line, "DATA\r\n");
            tokio::time::sleep(Duration::from_secs(110)).await;
            server.get_mut().write_all(b"354 go\r\n").await.unwrap();
            while line != ".\r\n" {
                line.clear();
                server.read_line(&mut line).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(590)).await;
            server.get_mut().write_all(b"250 done\r\n").await.unwrap();
        });
        let body = b"Subject: x\r\n\r\n.dot\r\n";
        let (_dir, path) = message_file(body);
        stream_data_file(&mut client(ours), &path, 0, body.len() as u64, None)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_that_trickles_in_does_not_extend_its_time() {
        let (ours, mut theirs) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            // A new line every 59 seconds, without ever finishing the reply.
            while theirs.write_all(b"250-more\r\n").await.is_ok() {
                tokio::time::sleep(Duration::from_secs(59)).await;
            }
        });
        let started = tokio::time::Instant::now();
        let error = read_response(&mut client(ours), phase::RCPT)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        assert_eq!(started.elapsed().as_secs(), 300);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_stops_reading_releases_the_delivery() {
        let (ours, theirs) = tokio::io::duplex(1024);
        let started = tokio::time::Instant::now();
        let body = vec![b'x'; 100_000];
        let (_dir, path) = message_file(&body);
        let error = tokio::time::timeout(
            Duration::from_secs(3600),
            stream_bdat_file(&mut client(ours), &path, 0, body.len() as u64, None),
        )
        .await
        .expect("the write gave up by itself")
        .unwrap_err();
        assert!(error.to_string().contains("timed out sending"), "{error:#}");
        assert!(started.elapsed() <= phase::DATA_BLOCK + Duration::from_secs(1));
        drop(theirs);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_takes_each_block_just_in_time_is_cut_off() {
        let (ours, theirs) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            // Read a chunk, then answer it as late as is allowed.
            let mut server = BufReader::new(theirs);
            let mut chunk = vec![0; BDAT_CHUNK_BYTES];
            let mut chunks = 0;
            loop {
                let mut command = String::new();
                if server.read_line(&mut command).await.unwrap_or(0) == 0
                    || server.read_exact(&mut chunk).await.is_err()
                {
                    return chunks;
                }
                chunks += 1;
                tokio::time::sleep(Duration::from_secs(170)).await;
                if server.get_mut().write_all(b"250 ok\r\n").await.is_err() {
                    return chunks;
                }
            }
        });
        let body = vec![b'x'; 40 * BDAT_CHUNK_BYTES];
        let (_dir, path) = message_file(&body);
        let started = tokio::time::Instant::now();
        let error = stream_bdat_file(&mut client(ours), &path, 0, body.len() as u64, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        // Ten minutes and 2.5 MiB at 4 KiB/s, not 40 times 170 seconds.
        assert_eq!(started.elapsed().as_secs(), 600 + 640);
        assert!(server.await.unwrap() < 10);
    }

    #[test]
    fn relayed_notification_names_both_mtas_and_the_arrival_time() {
        let mut control = rmail_common::outbound::QueueControl::new(0);
        control.created_at = 1_700_000_000;
        let notification = build_failure_notification(
            "sender@example.test",
            "user@remote.test",
            &control,
            &rmail_common::outbound::DsnOptions::default(),
            None,
            DeliveryNotificationKind::Relayed {
                remote_mta: "mx.remote.test",
                deliver_by: false,
            },
            false,
            b"Subject: original\r\n\r\n",
        );
        let notification = String::from_utf8(notification).unwrap();
        assert!(notification.contains("Action: relayed\r\nStatus: 2.0.0\r\n"));
        assert!(notification.contains("Remote-MTA: dns; mx.remote.test\r\n"));
        assert!(notification.contains(&format!("Reporting-MTA: dns; {}\r\n", helo_name())));
        assert!(!notification.contains("@localhost"));
        assert!(notification.contains("Arrival-Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"));
    }

    #[test]
    fn failure_notification_is_a_loop_safe_delivery_status_report() {
        let mut control = rmail_common::outbound::QueueControl::new(0);
        control.last_smtp_code = Some(550);
        control.last_enhanced_status = Some("5.1.1".to_string());
        control.last_error = Some("RCPT TO rejected: 550 5.1.1 no such user".to_string());
        let notification = build_failure_notification(
            "sender@example.test",
            "missing@example.test",
            &control,
            &rmail_common::outbound::DsnOptions::default(),
            None,
            DeliveryNotificationKind::Failure,
            false,
            b"Subject: original\r\nMessage-ID: <original@example.test>\r\n\r\n",
        );
        let notification = String::from_utf8(notification).unwrap();
        assert!(notification.contains("Auto-Submitted: auto-replied\r\n"));
        assert!(
            notification.contains("Content-Type: multipart/report; report-type=delivery-status")
        );
        assert!(notification.contains("Final-Recipient: rfc822; missing@example.test\r\n"));
        assert!(notification.contains("Action: failed\r\nStatus: 5.1.1\r\n"));
        assert!(notification.contains("Content-Type: text/rfc822-headers\r\n"));
        let message_id = notification
            .lines()
            .find_map(|line| line.strip_prefix("Message-ID: "))
            .expect("the report has its own Message-ID");
        assert!(message_id.ends_with(&format!("@{}>", helo_name())));
        assert!(notification.contains("Subject: original\r\n"));
    }

    #[test]
    fn ehlo_capabilities_are_parsed_by_keyword_not_response_substrings() {
        let capabilities = parse_ehlo_capabilities(
            "250-mail.example\r\n250-8bitmime\r\n250-SMTPUTF8\r\n250-CHUNKING\r\n250-BINARYMIME\r\n250-DSN\r\n250 STARTTLS\r\n",
        );
        assert!(capabilities.eight_bit_mime);
        assert!(capabilities.smtp_utf8);
        assert!(capabilities.starttls);
        assert!(capabilities.chunking);
        assert!(capabilities.binary_mime);
        assert!(capabilities.dsn);
        assert_eq!(
            parse_ehlo_capabilities("250 mail without STARTTLS support"),
            SmtpCapabilities::default()
        );
    }

    #[test]
    fn limits_mailmax_is_read_and_bad_values_are_ignored() {
        let parsed = |limits: &str| {
            parse_ehlo_capabilities(&format!("250-mx.example.test\r\n250 LIMITS {limits}")).mail_max
        };
        assert_eq!(parsed("RCPTMAX=20 MAILMAX=5"), Some(5));
        assert_eq!(parsed("mailmax=7"), Some(7));
        assert_eq!(parsed("MAILMAX=0"), None);
        assert_eq!(parsed("MAILMAX=1234567"), None);
        assert_eq!(parsed("MAILMAX=x RCPTMAX=3"), None);
    }

    #[test]
    fn mail_command_handles_null_sender_and_required_content_extensions() {
        let all = SmtpCapabilities {
            is_us: false,
            eight_bit_mime: true,
            smtp_utf8: true,
            starttls: false,
            chunking: true,
            binary_mime: true,
            require_tls: true,
            dsn: false,
            auth_plain: false,
            pipelining: false,
            mail_max: None,
            mt_priority: false,
            deliver_by: None,
        };
        assert_eq!(
            build_mail_from_command(None, "user@example.test", b"Subject: x\r\n\r\nbody", &all)
                .unwrap(),
            "MAIL FROM:<>\r\n"
        );
        assert_eq!(
            build_mail_from_command(
                Some("séndér@example.test"),
                "user@example.test",
                "Subject: héj\r\n\r\nbody: ø".as_bytes(),
                &all,
            )
            .unwrap(),
            "MAIL FROM:<séndér@example.test> BODY=8BITMIME SMTPUTF8\r\n"
        );
        assert!(
            build_mail_from_command(
                None,
                "user@example.test",
                b"Subject: x\r\n\r\nbody:\xff",
                &SmtpCapabilities::default(),
            )
            .is_err()
        );
        assert_eq!(
            build_mail_from_command(
                None,
                "user@example.test",
                b"Subject: x\r\n\r\nbinary\0body\r\n",
                &all,
            )
            .unwrap(),
            "MAIL FROM:<> BODY=BINARYMIME\r\n"
        );
        assert!(
            build_mail_from_command(
                None,
                "user@example.test",
                b"Subject: x\r\n\r\nbinary\0body\r\n",
                &SmtpCapabilities::default(),
            )
            .is_err()
        );
        let requiretls = build_mail_from_command_for_requirements(
            Some("sender@example.test"),
            &MessageRequirements::default(),
            true,
            None,
            &all,
            &RelayParameters::default(),
        )
        .unwrap();
        assert_eq!(requiretls, "MAIL FROM:<sender@example.test> REQUIRETLS\r\n");
        let unsupported = build_mail_from_command_for_requirements(
            Some("sender@example.test"),
            &MessageRequirements::default(),
            true,
            None,
            &SmtpCapabilities::default(),
            &RelayParameters::default(),
        )
        .unwrap_err();
        assert!(
            unsupported
                .downcast_ref::<PermanentDeliveryError>()
                .is_some()
        );

        let dsn = rmail_common::outbound::DsnOptions {
            envelope_id: Some("job + 7".into()),
            return_content: Some(rmail_common::outbound::DsnReturn::Headers),
            notify: Some(rmail_common::outbound::DsnNotify {
                success: true,
                failure: true,
                delay: false,
                never: false,
            }),
            original_recipient: Some(("rfc822".into(), "alias@example.test".into())),
        };
        let dsn_capabilities = SmtpCapabilities { dsn: true, ..all };
        assert_eq!(
            build_mail_from_command_for_requirements(
                Some("sender@example.test"),
                &MessageRequirements::default(),
                false,
                Some(&dsn),
                &dsn_capabilities,
                &RelayParameters::default(),
            )
            .unwrap(),
            "MAIL FROM:<sender@example.test> ENVID=job+20+2B+207 RET=HDRS\r\n"
        );
        assert_eq!(
            build_rcpt_command("target@example.test", Some(&dsn), &dsn_capabilities).unwrap(),
            "RCPT TO:<target@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;alias@example.test\r\n"
        );
    }

    #[test]
    fn mta_sts_policy_parser_and_mx_matching_are_strict() {
        let policy = parse_mta_sts_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: mx.example.test\r\nmx: *.mail.example.test\r\nmax_age: 86400\r\n",
        )
        .unwrap();
        assert_eq!(policy.mode, MtaStsMode::Enforce);
        assert!(mta_sts_matches_mx(&policy, "mx.example.test."));
        assert!(mta_sts_matches_mx(&policy, "a.mail.example.test"));
        assert!(!mta_sts_matches_mx(&policy, "mail.example.test"));
        assert!(!mta_sts_matches_mx(&policy, "evilmail.example.test"));
        assert!(parse_mta_sts_policy("version: STSv1\nmode: enforce\nmax_age: 1\n").is_err());
        assert!(parse_mta_sts_policy("version: STSv2\nmode: none\nmax_age: 1\n").is_err());
    }

    fn enforced_policy(mx: &str) -> MtaStsPolicy {
        parse_mta_sts_policy(&format!(
            "version: STSv1\nmode: enforce\nmx: {mx}\nmax_age: 86400\n"
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn a_cached_mta_sts_policy_is_replaced_only_when_the_dns_id_changes() {
        let domain = "sts-cache.test";
        let new = enforced_policy("new.test");
        cache_mta_sts_policy(domain, "1".into(), &enforced_policy("old.test")).await;
        let cached = || async { cached_mta_sts_policy(domain).await.unwrap().policy.mx };

        let unexpected = async { panic!("fetched without need") };
        assert!(
            updated_mta_sts_policy(domain, Some("1".into()), unexpected)
                .await
                .is_none()
        );
        // No usable record, or no policy behind it: the cached policy stays.
        let unexpected = async { panic!("fetched without an id") };
        assert!(
            updated_mta_sts_policy(domain, None, unexpected)
                .await
                .is_none()
        );
        assert!(
            updated_mta_sts_policy(domain, Some("2".into()), async { None })
                .await
                .is_none()
        );
        assert_eq!(cached().await, ["old.test"]);

        let updated = updated_mta_sts_policy(domain, Some("2".into()), async { Some(new) }).await;
        assert_eq!(updated.unwrap().mx, ["new.test"]);
        assert_eq!(cached().await, ["new.test"]);
    }

    #[tokio::test]
    async fn a_delivery_stopped_by_an_outdated_policy_is_tried_under_the_new_one() {
        // The domain's MX is now new.test.
        let attempt = |policy: Option<MtaStsPolicy>| async move {
            if policy.is_some_and(|policy| mta_sts_matches_mx(&policy, "new.test")) {
                Ok("delivered")
            } else {
                anyhow::bail!("no recipient MX matches")
            }
        };
        let old = || Some(enforced_policy("old.test"));
        assert_eq!(
            attempt_with_current_policy(old(), attempt, async {
                Some(enforced_policy("new.test"))
            })
            .await
            .unwrap(),
            "delivered"
        );
        assert!(
            attempt_with_current_policy(old(), attempt, async { None })
                .await
                .is_err()
        );
        // A recipient's refusal has nothing to do with the policy.
        let refused =
            |_| async { Err::<(), _>(rejected("RCPT TO", 550, "550 5.1.1 unknown\r\n".into())) };
        let unexpected = async { panic!("policy checked without need") };
        assert!(
            attempt_with_current_policy(old(), refused, unexpected)
                .await
                .is_err()
        );
    }

    #[test]
    fn mta_sts_dns_record_requires_one_valid_policy_id() {
        assert_eq!(
            parse_mta_sts_dns_id(&["v=STSv1; id=20260713".to_string()]),
            Some("20260713".to_string())
        );
        assert_eq!(
            parse_mta_sts_dns_id(&["v=STSv1; id=one".to_string(), "v=STSv1; id=two".to_string()]),
            None
        );
        assert_eq!(parse_mta_sts_dns_id(&["v=other; id=x".to_string()]), None);
    }

    #[tokio::test]
    async fn reply_parser_enforces_crlf_bounds_and_multiline_code_consistency() {
        let mut valid = BufReader::new(&b"250-mail.example\r\n250-8BITMIME\r\n250 OK\r\n"[..]);
        let (code, response) = read_reply(&mut valid).await.unwrap();
        assert_eq!(code, 250);
        assert!(response.contains("8BITMIME"));

        let mut inconsistent = BufReader::new(&b"250-first\r\n251 second\r\n"[..]);
        assert!(read_reply(&mut inconsistent).await.is_err());
        let mut bare_lf = BufReader::new(&b"250 OK\n"[..]);
        assert!(read_reply(&mut bare_lf).await.is_err());
        let overlong = format!("250 {}\r\n", "x".repeat(509));
        let mut overlong = BufReader::new(overlong.as_bytes());
        assert!(read_reply(&mut overlong).await.is_err());
    }

    #[tokio::test]
    async fn queued_message_parser_strips_legacy_lf_metadata() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("message.eml");
        let body = b"Subject: streamed\r\n\r\nbody\r\n";
        let metadata = b"X-RMail-Envelope-From: sender@example.test\nX-RMail-Envelope-To: user@example.test\n\n";
        let mut queued = metadata.to_vec();
        queued.extend_from_slice(body);
        std::fs::write(&path, &queued).unwrap();

        let message = inspect_queued_message(&path).await.unwrap();
        assert_eq!(
            message.envelope_from.as_deref(),
            Some("sender@example.test")
        );
        assert_eq!(message.envelope_to, "user@example.test");
        assert_eq!(message.body_offset as usize, metadata.len());
        assert_eq!(message.body_len as usize, body.len());
        assert_eq!(message.requirements, MessageRequirements::default());

        let mut body_file = open_message_body(&path, message.body_offset).await.unwrap();
        let mut streamed = Vec::new();
        body_file.read_to_end(&mut streamed).await.unwrap();
        assert_eq!(streamed, body);
    }

    #[tokio::test]
    async fn queued_message_streams_bdat_in_bounded_chunks() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("message.eml");
        let metadata = b"X-RMail-Envelope-To: user@example.test\r\n\r\n";
        let mut body = b"Subject: stream\r\n\r\n".to_vec();
        body.extend((0..(BDAT_CHUNK_BYTES + 17)).map(|index| (index % 251) as u8));
        *body.last_mut().unwrap() = 0;
        let mut queued = metadata.to_vec();
        queued.extend_from_slice(&body);
        std::fs::write(&path, &queued).unwrap();
        let message = inspect_queued_message(&path).await.unwrap();
        assert!(message.requirements.binary_mime);

        let expected = body.clone();
        let (client, server) = tokio::io::duplex(BDAT_CHUNK_BYTES * 2);
        let server_task = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            for expected_command in [
                "MAIL FROM:<> BODY=BINARYMIME\r\n",
                "RCPT TO:<user@example.test>\r\n",
            ] {
                let mut line = String::new();
                server.read_line(&mut line).await.unwrap();
                assert_eq!(line, expected_command);
                server
                    .get_mut()
                    .write_all(b"250 2.0.0 OK\r\n")
                    .await
                    .unwrap();
                server.get_mut().flush().await.unwrap();
            }

            let mut offset = 0;
            while offset < expected.len() {
                let remaining = expected.len() - offset;
                let chunk_len = remaining.min(BDAT_CHUNK_BYTES);
                let mut command = String::new();
                server.read_line(&mut command).await.unwrap();
                let expected_command = if chunk_len == remaining {
                    format!("BDAT {chunk_len} LAST\r\n")
                } else {
                    format!("BDAT {chunk_len}\r\n")
                };
                assert_eq!(command, expected_command);
                let mut received = vec![0; chunk_len];
                server.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected[offset..offset + chunk_len]);
                server
                    .get_mut()
                    .write_all(b"250 2.0.0 accepted\r\n")
                    .await
                    .unwrap();
                server.get_mut().flush().await.unwrap();
                offset += chunk_len;
            }
        });

        let stream: Box<dyn AsyncStream> = Box::new(client);
        let mut reader = BufReader::new(stream);
        smtp_send_file_with_reader(
            &mut reader,
            &path,
            &message,
            None,
            "user@example.test",
            &SmtpCapabilities {
                is_us: false,
                eight_bit_mime: true,
                smtp_utf8: true,
                starttls: false,
                chunking: true,
                binary_mime: true,
                require_tls: false,
                dsn: false,
                auth_plain: false,
                pipelining: false,
                mail_max: None,
                mt_priority: false,
                deliver_by: None,
            },
            None,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn idle_connection_pool_is_destination_keyed_and_bounded() {
        let pool = ConnectionPool::new(1, 1);
        let key = DestinationKey {
            host: "mx.example.test".to_string(),
            port: 25,
            user: None,
        };
        let (first_client, _first_server) = tokio::io::duplex(64);
        pool.recycle(
            key.clone(),
            SmtpConnection {
                reader: BufReader::new(Box::new(first_client)),
                capabilities: SmtpCapabilities::default(),
                tls: dane::TlsAuth::Plaintext,
                connection_id: "first".into(),
                peer_addr: None,
                local_addr: None,
                transactions: 0,
                tls_failure: None,
            },
        )
        .await;
        let (second_client, _second_server) = tokio::io::duplex(64);
        pool.recycle(
            key.clone(),
            SmtpConnection {
                reader: BufReader::new(Box::new(second_client)),
                capabilities: SmtpCapabilities::default(),
                tls: dane::TlsAuth::Plaintext,
                connection_id: "second".into(),
                peer_addr: None,
                local_addr: None,
                transactions: 0,
                tls_failure: None,
            },
        )
        .await;

        assert!(
            pool.take(&DestinationKey {
                host: "other-mx.example.test".to_string(),
                port: 25,
                user: None,
            })
            .await
            .is_none()
        );
        assert!(pool.take(&key).await.is_some());
        assert!(pool.take(&key).await.is_none());
    }

    #[test]
    fn delivery_trace_persists_protocol_steps_and_cumulative_bytes() {
        let temporary = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(temporary.path(), "outbound").unwrap();
        let mut trace = DeliveryTrace {
            hub: &hub,
            connection_id: "smtp-out-test",
            message_id: "message-test",
            peer_addr: Some("192.0.2.25:25".into()),
            local_addr: Some("192.0.2.10:40000".into()),
            bytes_in: 0,
            bytes_out: 0,
        };
        trace.command("mail", "MAIL FROM:<sender@example.test>\r\n", 33);
        trace.reply("mail", 250, "250 2.1.0 accepted\r\n");
        drop(trace);
        drop(hub);

        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let events = loop {
            let events =
                rmail_common::tracking::recent_events(temporary.path(), 10, Some("message-test"))
                    .unwrap();
            if events.len() == 2 || std::time::Instant::now() >= deadline {
                break events;
            }
            std::thread::yield_now();
        };
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, "command");
        assert_eq!(events[0].bytes_out, 33);
        assert_eq!(events[1].smtp_code, Some(250));
        assert_eq!(events[1].bytes_in, 20);
        assert_eq!(events[1].bytes_out, 33);
    }

    #[tokio::test]
    async fn chunking_relay_sends_exact_binary_bdat_payload() {
        let (client, server) = tokio::io::duplex(4096);
        let body = b"Subject: binary\r\n\r\nzero:\0byte\r\n".to_vec();
        let expected = body.clone();
        let server_task = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            for expected_command in [
                "MAIL FROM:<> BODY=BINARYMIME\r\n",
                "RCPT TO:<user@example.test>\r\n",
            ] {
                let mut line = String::new();
                server.read_line(&mut line).await.unwrap();
                assert_eq!(line, expected_command);
                server
                    .get_mut()
                    .write_all(b"250 2.0.0 OK\r\n")
                    .await
                    .unwrap();
                server.get_mut().flush().await.unwrap();
            }
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("BDAT {} LAST\r\n", expected.len()));
            let mut received = vec![0; expected.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            server
                .get_mut()
                .write_all(b"250 2.0.0 accepted\r\n")
                .await
                .unwrap();
            server.get_mut().flush().await.unwrap();
            line.clear();
            server.read_line(&mut line).await.unwrap();
            assert_eq!(line, "QUIT\r\n");
            server
                .get_mut()
                .write_all(b"221 2.0.0 bye\r\n")
                .await
                .unwrap();
        });
        let stream: Box<dyn AsyncStream> = Box::new(client);
        let mut reader = BufReader::new(stream);
        smtp_send_with_reader(
            &mut reader,
            None,
            "user@example.test",
            &body,
            &SmtpCapabilities {
                is_us: false,
                eight_bit_mime: true,
                smtp_utf8: true,
                starttls: false,
                chunking: true,
                binary_mime: true,
                require_tls: false,
                dsn: false,
                auth_plain: false,
                pipelining: false,
                mail_max: None,
                mt_priority: false,
                deliver_by: None,
            },
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_reports_go_to_addresses_in_other_domains() {
        const DNS_TXT: u16 = 16;
        let resolver = loopback_dns(|name, record_type| {
            assert_eq!((name, record_type), ("_smtp._tls.reported.test.", DNS_TXT));
            let text = b"v=TLSRPTv1; rua=mailto:tls@reports.example,mailto:tls@reported.test,https://reports.example/v1";
            let mut rdata = vec![text.len() as u8];
            rdata.extend_from_slice(text);
            Some((0, vec![rdata]))
        })
        .await;
        assert_eq!(
            tls_report_recipients(&resolver, "reported.test").await,
            TlsReportTargets {
                mail: vec!["tls@reports.example".into(), "tls@reported.test".into()],
                https: vec!["https://reports.example/v1".into()],
            }
        );
    }

    #[test]
    fn applied_policies_are_described_for_tls_reports() {
        assert_eq!(
            enforced_policy("*.mail.test").describe(),
            "version: STSv1\nmode: enforce\nmx: *.mail.test\nmax_age: 86400"
        );
        let record = |data: &[u8]| dane::TlsaRecord {
            usage: 3,
            selector: 1,
            mtype: 1,
            data: data.to_vec(),
        };
        assert_eq!(
            dane::describe_records(&[record(&[0xab, 1]), record(&[2])]),
            "3 1 1 ab01\n3 1 1 02"
        );
    }

    #[test]
    fn tls_report_days_settle_once_queued_or_stale() {
        // Queued copies settle the day even if other recipients failed.
        assert!(tls_report_settled(1, false));
        assert!(tls_report_settled(3, false));
        // Nothing queued: keep retrying while recent, give up when stale.
        assert!(!tls_report_settled(0, false));
        assert!(tls_report_settled(0, true));
    }

    /// A fake relay: STARTTLS (when `tls`) with a self-signed certificate,
    /// then AUTH PLAIN. Returns the AUTH line it received, if any.
    fn relay_certificate() -> (
        openssl::pkey::PKey<openssl::pkey::Private>,
        openssl::x509::X509,
    ) {
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "relay.test").unwrap();
        let name = name.build();
        let mut cert = openssl::x509::X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        (key, cert.build())
    }

    const LOGIN_ACCEPTED: &str = "235 2.7.0 Accepted\r\n";

    /// A relay that offers STARTTLS with `tls` (or no TLS at all) and
    /// returns the first command it receives after EHLO, if any.
    async fn fake_relay(
        listener: tokio::net::TcpListener,
        tls: Option<(
            openssl::pkey::PKey<openssl::pkey::Private>,
            openssl::x509::X509,
        )>,
        login_reply: &str,
    ) -> Option<String> {
        use openssl::ssl::{Ssl, SslAcceptor, SslMethod};
        use tokio::io::AsyncBufReadExt;
        let (stream, _) = listener.accept().await.unwrap();
        let mut plain = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        plain
            .get_mut()
            .write_all(b"220 relay ready\r\n")
            .await
            .unwrap();
        plain.read_line(&mut line).await.unwrap();
        let Some((key, cert)) = tls else {
            plain
                .get_mut()
                .write_all(b"250-relay\r\n250 AUTH PLAIN\r\n")
                .await
                .unwrap();
            line.clear();
            let _ = plain.read_line(&mut line).await;
            return (!line.is_empty()).then_some(line);
        };
        plain
            .get_mut()
            .write_all(b"250-relay\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")
            .await
            .unwrap();
        line.clear();
        plain.read_line(&mut line).await.unwrap();
        assert_eq!(line, "STARTTLS\r\n");
        plain
            .get_mut()
            .write_all(b"220 go ahead\r\n")
            .await
            .unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        let acceptor = acceptor.build();
        let mut tls_stream = tokio_openssl::SslStream::new(
            Ssl::new(acceptor.context()).unwrap(),
            plain.into_inner(),
        )
        .unwrap();
        std::pin::Pin::new(&mut tls_stream).accept().await.unwrap();
        let mut secure = tokio::io::BufReader::new(tls_stream);
        line.clear();
        secure.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("EHLO "), "{line}");
        secure
            .get_mut()
            .write_all(b"250-relay\r\n250 AUTH PLAIN LOGIN\r\n")
            .await
            .unwrap();
        line.clear();
        // The client hangs up instead when it refuses to authenticate.
        if secure.read_line(&mut line).await.is_err() || line.is_empty() {
            return None;
        }
        secure
            .get_mut()
            .write_all(login_reply.as_bytes())
            .await
            .unwrap();
        Some(line)
    }

    /// How a [`tls_troubled_server`] fails its clients.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum TlsTrouble {
        /// Answers STARTTLS with this reply.
        Refuses(&'static str),
        /// Hangs up in the middle of the handshake.
        BreaksHandshake,
    }

    /// The commands a server received.
    type Commands = Arc<std::sync::Mutex<Vec<String>>>;

    /// A server that offers STARTTLS but cannot deliver it, and otherwise
    /// accepts mail. Returns its port and the commands it receives.
    async fn tls_troubled_server(trouble: TlsTrouble) -> (u16, Commands) {
        smtp_server(trouble, |_| None).await
    }

    /// The same, with `special` replies to some commands and to the final
    /// dot. The server hangs up instead of sending an empty one.
    async fn smtp_server(
        trouble: TlsTrouble,
        special: impl Fn(&str) -> Option<&'static str> + Send + 'static,
    ) -> (u16, Commands) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = commands.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = BufReader::new(stream);
                let _ = stream.get_mut().write_all(b"220 ready\r\n").await;
                let mut in_data = false;
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let line = line.trim_end().to_string();
                    let reply = if in_data {
                        in_data = line != ".";
                        if in_data {
                            continue;
                        }
                        special(&line).unwrap_or("250 accepted\r\n")
                    } else {
                        seen.lock().unwrap().push(line.clone());
                        if let Some(size) = line
                            .strip_prefix("BDAT ")
                            .and_then(|rest| rest.split(' ').next()?.parse::<usize>().ok())
                        {
                            let _ = stream.read_exact(&mut vec![0; size]).await;
                        }
                        match line.split(' ').next().unwrap() {
                            _ if special(&line).is_some() => special(&line).unwrap(),
                            "EHLO" => "250-server\r\n250-REQUIRETLS\r\n250 STARTTLS\r\n",
                            "DATA" => {
                                in_data = true;
                                "354 go\r\n"
                            }
                            "STARTTLS" => match trouble {
                                TlsTrouble::Refuses(reply) => reply,
                                TlsTrouble::BreaksHandshake => {
                                    let _ = stream.get_mut().write_all(b"220 go\r\n").await;
                                    let mut hello = [0; 16];
                                    let _ = stream.read(&mut hello).await;
                                    break;
                                }
                            },
                            _ => "250 ok\r\n",
                        }
                    };
                    if reply.is_empty()
                        || stream.get_mut().write_all(reply.as_bytes()).await.is_err()
                    {
                        break;
                    }
                }
            }
        });
        (port, commands)
    }

    const TLS_TROUBLES: [TlsTrouble; 4] = [
        TlsTrouble::Refuses("421 4.3.0 closing\r\n"),
        TlsTrouble::Refuses("454 4.7.0 not now\r\n"),
        TlsTrouble::Refuses("554 5.7.3 no certificate\r\n"),
        TlsTrouble::BreaksHandshake,
    ];

    #[tokio::test]
    async fn broken_tls_does_not_stop_mail_that_nothing_demands_tls_for() {
        for (index, trouble) in TLS_TROUBLES.into_iter().enumerate() {
            let (port, commands) = tls_troubled_server(trouble).await;
            let domain = format!("tls{index}.test");
            route_to_loopback(&domain, port).await;
            let claimed = Claimed::run(
                &format!(
                    "X-RMail-Envelope-From: a@example.test\r\nX-RMail-Envelope-To: user@{domain}\r\n"
                ),
                &old_sidecar(0, 0),
            )
            .await;
            assert!(claimed.control("sent").is_some(), "{trouble:?}");
            let commands = commands.lock().unwrap();
            assert!(commands.contains(&"STARTTLS".to_string()), "{trouble:?}");
            assert!(commands.contains(&"DATA".to_string()), "{trouble:?}");
        }
    }

    #[tokio::test]
    async fn a_server_that_insists_on_tls_does_not_refuse_mail_for_good_when_tls_fails() {
        let mut index = 0;
        for trouble in TLS_TROUBLES {
            for (command, reply, spool) in [
                (
                    "MAIL",
                    "530 5.7.0 Must issue a STARTTLS command first\r\n",
                    "maildrop/queue",
                ),
                ("MAIL", "550 5.7.1 TLS required\r\n", "maildrop/queue"),
                ("HELO", "554 encryption needed\r\n", "maildrop/queue"),
                ("RCPT", "503 5.5.1 STARTTLS first\r\n", "maildrop/queue"),
                // This is about the recipient, with or without TLS.
                ("RCPT", "550 5.1.1 no such user\r\n", "failed"),
            ] {
                // Refusing the greeting only makes sense on a new connection.
                let starttls_offered = std::sync::atomic::AtomicBool::new(command != "HELO");
                let (port, _) = smtp_server(trouble, move |line| {
                    if !line.starts_with(command)
                        && (command, line.get(..4)) != ("HELO", Some("EHLO"))
                    {
                        return None;
                    }
                    starttls_offered
                        .swap(true, Ordering::Relaxed)
                        .then_some(reply)
                })
                .await;
                if command == "HELO"
                    && matches!(trouble, TlsTrouble::Refuses(reply) if !reply.starts_with("421"))
                {
                    continue;
                }
                index += 1;
                let domain = format!("insists{index}.test");
                route_to_loopback(&domain, port).await;
                let claimed = Claimed::run(
                    &format!(
                        "X-RMail-Envelope-From: a@example.test\r\nX-RMail-Envelope-To: user@{domain}\r\n"
                    ),
                    &old_sidecar(0, 0),
                )
                .await;
                let control = claimed
                    .control(spool)
                    .unwrap_or_else(|| panic!("{trouble:?} {reply}"));
                let error = control.last_error.as_deref().unwrap();
                let explained = rmail_queue_manager::spool::explain(&control).unwrap();
                if spool == "failed" {
                    assert!(explained.contains("does not exist"), "{explained}");
                } else {
                    assert!(error.contains("STARTTLS: "), "{error}");
                    assert!(explained.contains("secure connection"), "{explained}");
                    assert!(claimed.reports().is_empty());
                }
            }
        }
    }

    /// One attempt to deliver a message to `ports` on loopback in turn.
    async fn attempt(
        ports: &[u16],
        policy: Option<MtaStsPolicy>,
        connections: &ConnectionPool,
    ) -> anyhow::Result<Handoff> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        std::fs::write(
            &path,
            "X-RMail-Envelope-To: user@example.test\r\n\r\nSubject: hi\r\n\r\nbody\r\n",
        )
        .unwrap();
        let hub = TrackingHub::start(dir.path(), "outbound-test").unwrap();
        let targets = ports
            .iter()
            .map(|port| Target {
                port: *port,
                ..Target::mx("127.0.0.1")
            })
            .collect::<Vec<_>>();
        Box::pin(attempt_delivery(
            &Delivery {
                resolver: outbound_resolver().await.unwrap(),
                message_path: &path,
                message: &inspect_queued_message(&path).await.unwrap(),
                envelope_from: None,
                recipient: "user@example.test",
                domain: "example.test",
                targets: &targets,
                from_dns: false,
                relay_route: None,
                connections,
                tracking: &hub,
                tracking_id: "t",
            },
            policy,
        ))
        .await
    }

    #[tokio::test]
    async fn an_enforced_policy_rules_out_plaintext_on_new_and_pooled_sessions() {
        for trouble in TLS_TROUBLES {
            let (port, commands) = tls_troubled_server(trouble).await;
            let pool = ConnectionPool::new(1, 1);
            // Left by a message to a domain without a policy.
            let (client, server) = tokio::io::duplex(1024);
            let key = DestinationKey {
                host: "127.0.0.1".into(),
                port,
                user: None,
            };
            pool.recycle(
                key,
                SmtpConnection {
                    reader: BufReader::new(Box::new(client)),
                    capabilities: SmtpCapabilities::default(),
                    tls: dane::TlsAuth::Plaintext,
                    connection_id: "pooled".into(),
                    peer_addr: None,
                    local_addr: None,
                    transactions: 1,
                    tls_failure: None,
                },
            )
            .await;
            let pooled = tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut line = String::new();
                while server.read_line(&mut line).await.unwrap_or(0) != 0 {
                    let _ = server.get_mut().write_all(b"250 ok\r\n").await;
                }
                line
            });
            let error = attempt(&[port], Some(enforced_policy("127.0.0.1")), &pool)
                .await
                .err()
                .unwrap_or_else(|| panic!("delivered in plaintext, {trouble:?}"));
            assert!(!is_definitive(&error), "{error:#}");
            assert_eq!(pooled.await.unwrap(), "");
            let commands = commands.lock().unwrap();
            assert!(!commands.iter().any(|line| line.starts_with("MAIL")));
        }
    }

    #[tokio::test]
    async fn a_message_sent_whole_is_not_sent_again_at_once() {
        let working = |special| smtp_server(TlsTrouble::BreaksHandshake, special);
        fn hangs_up_after_data(line: &str) -> Option<&'static str> {
            match line.split(' ').next().unwrap() {
                "EHLO" => Some("250 server\r\n"),
                "." => Some(""),
                _ => None,
            }
        }
        fn hangs_up_after_bdat(line: &str) -> Option<&'static str> {
            match line.split(' ').next().unwrap() {
                "EHLO" => Some("250-server\r\n250 CHUNKING\r\n"),
                "BDAT" => Some(""),
                _ => None,
            }
        }
        fn defers_after_data(line: &str) -> Option<&'static str> {
            match line.split(' ').next().unwrap() {
                "EHLO" => Some("250 server\r\n"),
                "." => Some("451 4.3.0 try later\r\n"),
                _ => None,
            }
        }
        fn hangs_up_before_data(line: &str) -> Option<&'static str> {
            match line.split(' ').next().unwrap() {
                "EHLO" => Some("250 server\r\n"),
                "DATA" => Some(""),
                _ => None,
            }
        }
        for (first, uncertain) in [
            (hangs_up_after_data as fn(&str) -> _, true),
            (hangs_up_after_bdat, true),
            // Here the first server certainly did not take the message.
            (defers_after_data, false),
            (hangs_up_before_data, false),
        ] {
            let (first, _) = working(first).await;
            let (second, commands) =
                working(|line| line.starts_with("EHLO").then_some("250 server\r\n")).await;
            let result = attempt(&[first, second], None, &ConnectionPool::new(1, 1)).await;
            assert_eq!(result.is_err(), uncertain);
            assert_eq!(commands.lock().unwrap().is_empty(), uncertain);
            if let Err(error) = result {
                // Queued for a later retry, and not tried under another policy.
                assert!(!is_definitive(&error), "{error:#}");
                let error = Mutex::new(Some(error));
                let again = attempt_with_current_policy(
                    Some(enforced_policy("127.0.0.1")),
                    |_| async { Err::<(), _>(error.lock().await.take().unwrap()) },
                    async { panic!("policy checked without need") },
                );
                assert!(again.await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn tls_is_tried_again_for_the_message_after_a_failure() {
        let (port, commands) =
            tls_troubled_server(TlsTrouble::Refuses("454 4.7.0 not now\r\n")).await;
        let pool = ConnectionPool::new(1, 1);
        for _ in 0..2 {
            attempt(&[port], None, &pool).await.unwrap();
        }
        let commands = commands.lock().unwrap();
        let starttls = commands.iter().filter(|line| *line == "STARTTLS").count();
        assert_eq!(starttls, 2, "{commands:?}");
    }

    #[tokio::test]
    async fn broken_tls_is_never_bypassed_when_something_demands_tls() {
        let dir = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(dir.path(), "outbound-test").unwrap();
        let resolver = outbound_resolver().await.unwrap();
        let credentials = ("relay-user".to_string(), "s3cret".to_string());
        let pinned = [dane::TlsaRecord {
            usage: 3,
            selector: 0,
            mtype: 0,
            data: vec![1],
        }];
        use dane::TlsRequirement::{Dane, Mandatory, Opportunistic, Pkix};
        for trouble in TLS_TROUBLES {
            for (name, auth, requirement, requiretls) in [
                ("DANE", None, Dane(&pinned), false),
                ("unusable DANE records", None, Mandatory, false),
                ("MTA-STS enforce", None, Pkix, false),
                ("REQUIRETLS", None, Pkix, true),
                // Refused by the flags alone, should the requirement ever
                // be computed wrongly.
                ("REQUIRETLS flag", None, Opportunistic, true),
                (
                    "relay credentials",
                    Some(&credentials),
                    Opportunistic,
                    false,
                ),
            ] {
                let (port, commands) = tls_troubled_server(trouble).await;
                let error = establish_smtp_connection(
                    resolver,
                    "127.0.0.1",
                    port,
                    false,
                    auth,
                    requirement,
                    requiretls,
                    &hub,
                    "t",
                )
                .await
                .err()
                .unwrap_or_else(|| panic!("{name} fell back to plaintext after {trouble:?}"));
                // One session, given up at STARTTLS, and tried again later.
                // When the handshake breaks, that may be about the hybrid.
                let sessions = if trouble == TlsTrouble::BreaksHandshake
                    && hybrid::is_offered(KeyExchange::Default)
                {
                    2
                } else {
                    1
                };
                let commands = commands.lock().unwrap();
                assert_eq!(commands.len(), 2 * sessions, "{name} {trouble:?}");
                assert!(!is_definitive(&error), "{name} {trouble:?}: {error:#}");
            }
        }
    }

    /// What a [`picky_server`] does with the large first message of a
    /// handshake that offers the hybrid key exchange.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum LargeHello {
        Taken,
        Reset,
        Ignored,
        Refused,
    }

    /// The key exchange group of each connection a server had: `None` when
    /// the handshake was not finished, "plaintext" when there was none.
    type Groups = Arc<std::sync::Mutex<Vec<Option<String>>>>;

    /// A server with the certificate of [`localhost_cert`], on any port of
    /// 127.0.0.1, that takes mail with and without TLS.
    ///
    /// [`localhost_cert`]: rmail_common::test_support::localhost_cert
    async fn picky_server(large: LargeHello) -> (u16, Groups) {
        let (cert, key) = rmail_common::test_support::localhost_cert();
        let policy = rmail_common::config::TlsPolicy::default();
        let tls = rmail_common::tls::load_server_tls_context(cert, key, &policy).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        // The port may be remembered as one to avoid the hybrid with, so no
        // other test may get it.
        std::mem::forget(listener.try_clone().unwrap());
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let port = listener.local_addr().unwrap().port();
        let groups = Groups::default();
        let seen = groups.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (tls, seen) = (tls.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    stream.get_mut().write_all(b"220 ready\r\n").await.unwrap();
                    if !take_mail(&mut stream, "250 STARTTLS\r\n").await {
                        seen.lock().unwrap().push(Some("plaintext".into()));
                        return;
                    }
                    let mut stream = stream.into_inner();
                    let mut header = [0; 5];
                    while stream.peek(&mut header).await.unwrap() < header.len() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    let place = {
                        let mut seen = seen.lock().unwrap();
                        seen.push(None);
                        seen.len() - 1
                    };
                    if large != LargeHello::Taken
                        && u16::from_be_bytes([header[3], header[4]]) > 1000
                    {
                        match large {
                            LargeHello::Ignored => std::future::pending().await,
                            LargeHello::Refused => {
                                // A fatal decode_error.
                                let alert = [21, 3, 1, 0, 2, 2, 50];
                                stream.write_all(&alert).await.unwrap();
                                let _ = stream.read(&mut [0; 4096]).await;
                            }
                            // What was not read makes this a reset.
                            _ => drop(stream),
                        }
                        return;
                    }
                    let Ok(stream) = tls.acceptor.accept(stream).await else {
                        return;
                    };
                    let group = stream.get_ref().1.negotiated_key_exchange_group();
                    let group = group.map(|group| format!("{:?}", group.name()));
                    seen.lock().unwrap()[place] = group;
                    take_mail(&mut BufReader::new(stream), "250 ok\r\n").await;
                });
            }
        });
        (port, groups)
    }

    /// Accept everything, until the client leaves or, which this returns,
    /// wants to go on with TLS.
    async fn take_mail<S>(stream: &mut BufReader<S>, ehlo: &str) -> bool
    where
        S: AsyncStream,
    {
        let mut in_data = false;
        let mut line = String::new();
        while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
            let command = line.trim_end().to_string();
            line.clear();
            let reply = match command.split(' ').next().unwrap() {
                "." => {
                    in_data = false;
                    "250 accepted\r\n"
                }
                _ if in_data => continue,
                "EHLO" => ehlo,
                "STARTTLS" => {
                    stream.get_mut().write_all(b"220 go\r\n").await.unwrap();
                    return true;
                }
                "DATA" => {
                    in_data = true;
                    "354 go\r\n"
                }
                _ => "250 ok\r\n",
            };
            if stream.get_mut().write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
        false
    }

    /// What `groups` has to be after a connection, by whether the loaded
    /// OpenSSL has the hybrid.
    async fn expect_groups(groups: &Groups, with: &[Option<&str>], without: &[Option<&str>]) {
        let expected = if hybrid::is_offered(KeyExchange::Default) {
            with
        } else {
            without
        };
        let is_expected = || {
            let groups = groups.lock().unwrap();
            groups
                .iter()
                .map(Option::as_deref)
                .eq(expected.iter().copied())
        };
        // The client may be done with a connection before the server is.
        for _ in 0..500 {
            if is_expected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(is_expected(), "{groups:?} instead of {expected:?}");
        groups.lock().unwrap().clear();
    }

    #[tokio::test]
    async fn a_server_that_cannot_take_the_hybrid_gets_mail_encrypted_without_it() {
        const HYBRID: Option<&str> = Some("X25519MLKEM768");
        const CLASSICAL: Option<&str> = Some("X25519");
        let (port, groups) = picky_server(LargeHello::Taken).await;
        for _ in 0..2 {
            attempt(&[port], None, &ConnectionPool::new(0, 0))
                .await
                .unwrap();
            expect_groups(&groups, &[HYBRID], &[CLASSICAL]).await;
        }
        for large in [LargeHello::Reset, LargeHello::Ignored, LargeHello::Refused] {
            let (port, groups) = picky_server(large).await;
            let deliver = || async move {
                attempt(&[port], None, &ConnectionPool::new(0, 0))
                    .await
                    .unwrap_or_else(|error| panic!("{large:?}: {error:#}"))
            };
            deliver().await;
            expect_groups(&groups, &[None, CLASSICAL], &[CLASSICAL]).await;
            // It is remembered.
            deliver().await;
            expect_groups(&groups, &[CLASSICAL], &[CLASSICAL]).await;
        }
    }

    #[tokio::test]
    async fn the_second_try_is_as_strict_as_the_first() {
        use dane::TlsRequirement::{Dane, Mandatory, Pkix};
        const HYBRID: Option<&str> = Some("X25519MLKEM768");
        const CLASSICAL: Option<&str> = Some("X25519");
        let dir = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(dir.path(), "outbound-test").unwrap();
        let resolver = outbound_resolver().await.unwrap();
        let pin = |data: Vec<u8>| {
            [dane::TlsaRecord {
                usage: 3,
                selector: 0,
                mtype: 0,
                data,
            }]
        };
        let right = pin(rmail_common::test_support::localhost_cert_der().to_vec());
        let wrong = pin(vec![1]);
        for (requirement, complaint) in [
            (Dane(&right), None),
            (Mandatory, None),
            (Dane(&wrong), Some("does not match its DANE")),
            // Signed by nobody that anyone knows, as under MTA-STS.
            (Pkix, Some("certificate verification failed")),
        ] {
            for large in [LargeHello::Taken, LargeHello::Reset] {
                let (port, groups) = picky_server(large).await;
                let session = establish_smtp_connection(
                    resolver,
                    "127.0.0.1",
                    port,
                    false,
                    None,
                    requirement,
                    false,
                    &hub,
                    "t",
                )
                .await;
                match (session, complaint) {
                    (Ok(session), None) => assert!(requirement.satisfied_by(session.tls)),
                    (Err(error), Some(complaint)) => {
                        assert!(format!("{error:#}").contains(complaint), "{error:#}");
                        assert!(!is_definitive(&error), "{error:#}");
                    }
                    (session, _) => panic!("{requirement:?} {large:?}: {:?}", session.err()),
                }
                // A certificate that is not accepted is no reason to try
                // again, and nothing is ever sent without encryption.
                if large == LargeHello::Taken {
                    expect_groups(&groups, &[HYBRID], &[CLASSICAL]).await;
                } else {
                    expect_groups(&groups, &[None, CLASSICAL], &[CLASSICAL]).await;
                }
            }
        }
    }

    /// Any of the groups that servers have had so far will do.
    #[tokio::test]
    async fn servers_without_the_hybrid_are_reached_at_once() {
        use openssl::ssl::{Ssl, SslAcceptor, SslMethod, SslVersion};
        let (key, cert) = relay_certificate();
        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
            // The client sends key shares for the first at most, and has to
            // be asked for the others.
            for group in ["X25519", "P-256", "P-384"] {
                let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
                acceptor.set_private_key(&key).unwrap();
                acceptor.set_certificate(&cert).unwrap();
                acceptor.set_min_proto_version(Some(version)).unwrap();
                acceptor.set_max_proto_version(Some(version)).unwrap();
                acceptor.set_groups_list(group).unwrap();
                let ssl = Ssl::new(acceptor.build().context()).unwrap();
                let (near, far) = tokio::io::duplex(64 * 1024);
                let mut server = tokio_openssl::SslStream::new(ssl, far).unwrap();
                let (accepted, connected) = tokio::join!(
                    std::pin::Pin::new(&mut server).accept(),
                    dane::connect(
                        near,
                        "relay.test",
                        dane::TlsRequirement::Mandatory,
                        KeyExchange::Default,
                    )
                );
                accepted.unwrap_or_else(|error| panic!("{group}: {error}"));
                let (stream, _) = connected.unwrap_or_else(|error| panic!("{group}: {error:#}"));
                assert_eq!(stream.ssl().version2(), Some(version));
            }
        }
    }

    #[tokio::test]
    async fn requiretls_mail_stays_queued_when_a_server_refuses_starttls() {
        let (port, commands) =
            tls_troubled_server(TlsTrouble::Refuses("554 5.7.3 no certificate\r\n")).await;
        route_to_loopback("requiretls.test", port).await;
        let claimed = Claimed::run(
            "X-RMail-Envelope-From: a@example.test\r\nX-RMail-Require-TLS: yes\r\nX-RMail-Envelope-To: user@requiretls.test\r\n",
            &old_sidecar(0, 0),
        )
        .await;
        assert!(claimed.control("maildrop/queue").is_some());
        assert_eq!(commands.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_refused_relay_login_defers_mail_and_is_shown_to_the_admin() {
        let dir = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(dir.path(), "outbound-test").unwrap();
        let resolver = outbound_resolver().await.unwrap();
        let db = route_database();
        let turn = ROUTE_WRITES.lock().await;
        rmail_common::transport::set_route(
            db,
            "login.test",
            rmail_common::transport::RouteAction::Relay {
                host: "127.0.0.1".into(),
                port: 587,
                implicit_tls: false,
                username: Some("relay-user".into()),
                password: Some("stale".into()),
            },
        )
        .unwrap();
        drop(turn);
        let route = || {
            rmail_common::transport::lookup(db, "login.test")
                .unwrap()
                .unwrap()
        };
        for (reply, shown, noted) in [
            ("454 4.7.0 try later\r\n", "could not check", false),
            ("535 5.7.8 bad credentials\r\n", "Correct them", true),
            // A temporary failure does not mean the password works again.
            ("454 4.7.0 try later\r\n", "could not check", true),
            (LOGIN_ACCEPTED, "", false),
        ] {
            let (key, cert) = relay_certificate();
            let pinned = [dane::TlsaRecord {
                usage: 3,
                selector: 0,
                mtype: 0,
                data: cert.to_der().unwrap(),
            }];
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(fake_relay(listener, Some((key, cert)), reply));
            let session = establish_smtp_connection(
                resolver,
                "127.0.0.1",
                port,
                false,
                Some(&("relay-user".to_string(), "stale".to_string())),
                dane::TlsRequirement::Dane(&pinned),
                false,
                &hub,
                "t",
            )
            .await;
            assert_eq!(session.is_ok(), shown.is_empty(), "{reply}");
            if let Err(error) = &session {
                assert!(!is_definitive(error), "{error:#}");
                let mut control = rmail_common::outbound::QueueControl::new(0);
                control.last_error = Some(error.to_string());
                control.last_smtp_code = error
                    .downcast_ref::<SmtpReplyError>()
                    .map(|reply| reply.code);
                let text = rmail_queue_manager::spool::explain(&control).unwrap();
                assert!(text.contains(shown), "{reply}: {text}");
            }
            let turn = ROUTE_WRITES.lock().await;
            note_relay_login(&route(), session.as_ref().err()).await;
            drop(turn);
            assert_eq!(route().auth_failure.is_some(), noted, "{reply}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn relay_credentials_are_sent_only_to_a_verified_relay() {
        let dir = tempfile::tempdir().unwrap();
        let hub = TrackingHub::start(dir.path(), "outbound-test").unwrap();
        let resolver = outbound_resolver().await.unwrap();
        let credentials = ("relay-user".to_string(), "s3cret".to_string());

        // A certificate the relay's TLSA records pin is verified.
        let (key, cert) = relay_certificate();
        let pinned = [dane::TlsaRecord {
            usage: 3,
            selector: 0,
            mtype: 0,
            data: cert.to_der().unwrap(),
        }];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(fake_relay(listener, Some((key, cert)), LOGIN_ACCEPTED));
        let connection = establish_smtp_connection(
            resolver,
            "127.0.0.1",
            port,
            false,
            Some(&credentials),
            dane::TlsRequirement::Dane(&pinned),
            false,
            &hub,
            "t1",
        )
        .await
        .expect("authenticated relay session");
        assert_eq!(connection.tls, dane::TlsAuth::Dane);
        assert_eq!(
            server.await.unwrap().as_deref(),
            // base64 of "\0relay-user\0s3cret"
            Some("AUTH PLAIN AHJlbGF5LXVzZXIAczNjcmV0\r\n")
        );

        // Encryption alone is not enough: anyone on the path can present a
        // self-signed certificate.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(fake_relay(
            listener,
            Some(relay_certificate()),
            LOGIN_ACCEPTED,
        ));
        let error = establish_smtp_connection(
            resolver,
            "127.0.0.1",
            port,
            false,
            Some(&credentials),
            dane::TlsRequirement::Opportunistic,
            false,
            &hub,
            "t2",
        )
        .await
        .err()
        .expect("unverified relay refused");
        assert!(
            format!("{error:#}").contains("did not present a verified certificate"),
            "{error:#}"
        );
        assert_eq!(server.await.unwrap(), None);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(fake_relay(listener, None, LOGIN_ACCEPTED));
        let error = establish_smtp_connection(
            resolver,
            "127.0.0.1",
            port,
            false,
            Some(&credentials),
            dane::TlsRequirement::Opportunistic,
            false,
            &hub,
            "t3",
        )
        .await
        .err()
        .expect("plaintext relay refused");
        assert!(
            format!("{error:#}").contains("does not offer TLS"),
            "{error:#}"
        );
        // The credentials never went out.
        assert_eq!(server.await.unwrap(), None);
    }

    #[tokio::test]
    async fn tls_reports_post_gzip_and_treat_errors_as_failures() {
        use tokio::io::AsyncReadExt;
        async fn serve(listener: tokio::net::TcpListener, status: &'static str) -> String {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let read = stream.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request);
                if let Some((head, body)) = text.split_once("\r\n\r\n")
                    && head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_string)
                        })
                        .and_then(|length| length.trim().parse::<usize>().ok())
                        .is_some_and(|length| body.len() >= length)
                {
                    break;
                }
            }
            stream
                .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await
                .unwrap();
            String::from_utf8_lossy(&request).into_owned()
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/tlsrpt", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, "201 Created"));
        post_tls_report(&url, b"gzdata").await.unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /tlsrpt "), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/tlsrpt+gzip")
        );
        assert!(request.ends_with("gzdata"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/tlsrpt", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, "500 Internal Server Error"));
        assert!(post_tls_report(&url, b"gzdata").await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mail_and_rcpt_are_pipelined_when_offered() {
        use tokio::io::AsyncBufReadExt;
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut server = tokio::io::BufReader::new(server);
            let (mut mail, mut rcpt) = (String::new(), String::new());
            server.read_line(&mut mail).await.unwrap();
            // Both commands are already sent before any reply goes out.
            server.read_line(&mut rcpt).await.unwrap();
            server
                .get_mut()
                .write_all(b"250 2.1.0 OK\r\n550 5.1.1 No such user\r\n")
                .await
                .unwrap();
            (mail, rcpt)
        });
        let mut reader: BufReader<Box<dyn AsyncStream>> = BufReader::new(Box::new(client));
        let capabilities = SmtpCapabilities {
            pipelining: true,
            ..SmtpCapabilities::default()
        };
        let error = smtp_begin_transaction(
            &mut reader,
            Some("sender@example.test"),
            "missing@example.net",
            &MessageRequirements::default(),
            false,
            None,
            &capabilities,
            &RelayParameters::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("RCPT TO"), "{error:#}");
        let (mail, rcpt) = server.await.unwrap();
        assert_eq!(mail, "MAIL FROM:<sender@example.test>\r\n");
        assert_eq!(rcpt, "RCPT TO:<missing@example.net>\r\n");
    }

    fn deliver_by(
        deadline: i64,
        mode: rmail_common::outbound::DeliverByMode,
        trace: bool,
    ) -> rmail_common::outbound::DeliverBy {
        rmail_common::outbound::DeliverBy {
            deadline,
            mode,
            trace,
        }
    }

    #[test]
    fn mt_priority_and_deliverby_capabilities_are_parsed() {
        let capabilities = parse_ehlo_capabilities(
            "250-mx.example.test\r\n250-MT-PRIORITY STANAG4406\r\n250 DELIVERBY 120",
        );
        assert!(capabilities.mt_priority);
        assert_eq!(capabilities.deliver_by, Some(120));
        assert_eq!(
            parse_ehlo_capabilities("250-mx.example.test\r\n250 DELIVERBY").deliver_by,
            Some(0)
        );
        let none = parse_ehlo_capabilities("250 mx.example.test");
        assert!(!none.mt_priority);
        assert_eq!(none.deliver_by, None);
    }

    #[test]
    fn mt_priority_is_relayed_only_to_next_hops_that_advertise_it() {
        let relay = RelayParameters {
            mt_priority: Some(4),
            deliver_by: None,
        };
        let build = |capabilities: &SmtpCapabilities| {
            build_mail_from_command_for_requirements(
                Some("sender@example.test"),
                &MessageRequirements::default(),
                false,
                None,
                capabilities,
                &relay,
            )
            .unwrap()
        };
        assert_eq!(
            build(&SmtpCapabilities {
                mt_priority: true,
                ..SmtpCapabilities::default()
            }),
            "MAIL FROM:<sender@example.test> MT-PRIORITY=4\r\n"
        );
        assert_eq!(
            build(&SmtpCapabilities::default()),
            "MAIL FROM:<sender@example.test>\r\n"
        );
    }

    #[test]
    fn deliverby_relays_the_remaining_time_or_refuses_unsafe_hops() {
        use rmail_common::outbound::DeliverByMode::{Notify, Return};
        let supporting = SmtpCapabilities {
            deliver_by: Some(60),
            ..SmtpCapabilities::default()
        };
        let plain = SmtpCapabilities::default();
        // RFC 2852 section 6: BY=120;R relayed after 22 seconds is BY=98;R.
        assert_eq!(
            deliver_by_parameter(deliver_by(1_000_120, Return, false), &supporting, 1_000_022)
                .unwrap()
                .as_deref(),
            Some("BY=98;R")
        );
        assert_eq!(
            deliver_by_parameter(deliver_by(1_000_000, Notify, true), &supporting, 1_000_005)
                .unwrap()
                .as_deref(),
            Some("BY=-5;NT")
        );
        // N may go to a next hop without DELIVERBY (a relayed DSN follows).
        assert_eq!(
            deliver_by_parameter(deliver_by(1_000_000, Notify, false), &plain, 0).unwrap(),
            None
        );
        // R may not, nor to one whose minimum exceeds the time left.
        for (by, capabilities) in [
            (deliver_by(1_000_120, Return, false), plain),
            (deliver_by(1_000_030, Return, false), supporting),
        ] {
            let error = deliver_by_parameter(by, &capabilities, 1_000_000).unwrap_err();
            let permanent = error.downcast_ref::<PermanentDeliveryError>().unwrap();
            assert_eq!(permanent.enhanced_status.as_deref(), Some("5.4.7"));
        }
    }

    #[tokio::test]
    async fn only_failure_reports_return_the_body_and_never_of_requiretls_mail() {
        const HOUR: i64 = 3600;
        route_to_loopback("returned.test", closed_port().await).await;
        for (headers, age, body, require_tls) in [
            ("", 120 * HOUR, true, false),
            ("X-RMail-DSN-Return: FULL\r\n", 24 * HOUR, false, false),
            ("X-RMail-Require-TLS: yes\r\n", 24 * HOUR, false, true),
            (
                "X-RMail-Require-TLS: yes\r\nX-RMail-DSN-Return: FULL\r\n",
                120 * HOUR,
                false,
                true,
            ),
        ] {
            let claimed = Claimed::run(
                &format!(
                    "X-RMail-Envelope-From: a@example.test\r\n{headers}X-RMail-Envelope-To: user@returned.test\r\n"
                ),
                &old_sidecar(9, age),
            )
            .await;
            let reports = claimed.reports();
            let [report] = reports.as_slice() else {
                panic!("{headers}: {reports:?}");
            };
            assert!(report.contains("Subject: hi\r\n"), "{report}");
            assert_eq!(report.contains("\r\n\r\nbody\r\n"), body, "{report}");
            assert_eq!(
                report.contains("X-RMail-Require-TLS: yes\r\n"),
                require_tls,
                "{report}"
            );
        }
    }

    #[tokio::test]
    async fn reports_about_unverified_senders_return_headers_only() {
        let found = parse_queue_metadata(
            b"X-RMail-Envelope-From: forged@example.net\r\nX-RMail-Unverified-Sender: yes\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n",
        )
        .unwrap();
        assert!(found.unverified_sender && !found.own_report);
        // Messages queued before the marker existed carry none.
        let found =
            parse_queue_metadata(b"X-RMail-Envelope-To: user@example.test\r\n\r\n").unwrap();
        assert!(!found.unverified_sender && !found.own_report);
        for invalid in [
            b"X-RMail-Unverified-Sender: no\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n".as_slice(),
            b"X-RMail-Unverified-Sender: yes\r\nX-RMail-Unverified-Sender: yes\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n",
            b"X-RMail-Own-Report: no\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n",
        ] {
            assert!(parse_queue_metadata(invalid).is_err());
        }

        // RET=FULL from a client that did not authenticate is not honored.
        for (headers, full) in [
            ("", true),
            ("X-RMail-DSN-Return: FULL\r\n", true),
            ("X-RMail-DSN-Return: HDRS\r\n", false),
            ("X-RMail-Unverified-Sender: yes\r\n", false),
            (
                "X-RMail-Unverified-Sender: yes\r\nX-RMail-DSN-Return: FULL\r\n",
                false,
            ),
        ] {
            let (_dir, path) = message_file(b"");
            std::fs::write(
                &path,
                format!(
                    "{headers}X-RMail-Envelope-To: user@example.test\r\n\r\nSubject: x\r\n\r\n"
                ),
            )
            .unwrap();
            let message = inspect_queued_message(&path).await.unwrap();
            assert_eq!(
                returns_full_content(&message, DeliveryNotificationKind::Failure),
                full,
                "{headers}"
            );
        }
    }

    #[test]
    fn queue_metadata_carries_priority_and_deadline() {
        let QueueMetadata { relay, .. } = parse_queue_metadata(
            b"X-RMail-MT-Priority: -4\r\nX-RMail-Deliver-By: 1700000000;RT\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n",
        )
        .unwrap();
        assert_eq!(relay.mt_priority, Some(-4));
        assert_eq!(
            relay.deliver_by,
            Some(deliver_by(
                1_700_000_000,
                rmail_common::outbound::DeliverByMode::Return,
                true
            ))
        );
        for invalid in [
            &b"X-RMail-MT-Priority: 12\r\nX-RMail-Envelope-To: u@example.test\r\n\r\n"[..],
            b"X-RMail-MT-Priority: 1\r\nX-RMail-MT-Priority: 1\r\nX-RMail-Envelope-To: u@example.test\r\n\r\n",
            b"X-RMail-Deliver-By: soon;R\r\nX-RMail-Envelope-To: u@example.test\r\n\r\n",
        ] {
            assert!(parse_queue_metadata(invalid).is_err());
        }
    }

    #[test]
    fn passed_notify_deadline_produces_a_delayed_dsn_with_deliver_by_date() {
        let control = rmail_common::outbound::QueueControl::new(0);
        let notification = String::from_utf8(build_failure_notification(
            "sender@example.test",
            "user@remote.test",
            &control,
            &rmail_common::outbound::DsnOptions::default(),
            Some(deliver_by(
                1_700_000_000,
                rmail_common::outbound::DeliverByMode::Notify,
                false,
            )),
            DeliveryNotificationKind::DeadlinePassed,
            false,
            b"Subject: original\r\n\r\n",
        ))
        .unwrap();
        assert!(notification.contains("Action: delayed\r\nStatus: 4.4.7\r\n"));
        assert!(notification.contains("Deliver-By-Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"));
        assert!(notification.contains("Subject: Delivery Status Notification (Delay)"));
    }

    #[tokio::test]
    async fn expired_return_deadline_fails_without_an_attempt_and_returns_a_5_4_7_dsn() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().to_path_buf();
        let maildrop = base.join("outbound").join("maildrop");
        let (queue, inflight) = (maildrop.join("queue"), maildrop.join("inflight"));
        let (sent, failed) = (base.join("outbound/sent"), base.join("outbound/failed"));
        for dir in [&queue, &inflight, &sent, &failed] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let eml = inflight.join("expired.eml");
        std::fs::write(
            &eml,
            "X-RMail-Envelope-From: sender@example.test\r\nX-RMail-MT-Priority: 4\r\n\
             X-RMail-Deliver-By: 1;R\r\nX-RMail-Envelope-To: user@remote.invalid\r\n\r\n\
             Subject: late\r\n\r\nbody\r\n",
        )
        .unwrap();
        let json = rmail_common::outbound::control_path_for_eml(&eml);
        std::fs::write(
            &json,
            serde_json::to_string(&rmail_common::outbound::QueueControl::new(4)).unwrap(),
        )
        .unwrap();
        let hub = Arc::new(TrackingHub::start(temporary.path(), "outbound-test").unwrap());
        process_claim(
            eml,
            json,
            base.clone(),
            queue.clone(),
            sent,
            failed.clone(),
            ConnectionPool::new(1, 1),
            hub,
            OutboundConfig::default(),
        )
        .await;

        assert!(failed.join("expired.eml").exists());
        let control: rmail_common::outbound::QueueControl = serde_json::from_str(
            &std::fs::read_to_string(failed.join("expired.eml.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(control.last_enhanced_status.as_deref(), Some("5.4.7"));
        // The failure DSN is queued at the message's priority.
        let dsn = std::fs::read_dir(&queue)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| path.extension().is_some_and(|extension| extension == "eml"))
            .expect("failure DSN queued");
        let text = std::fs::read_to_string(&dsn).unwrap();
        assert!(text.contains("X-RMail-MT-Priority: 4\r\n"), "{text}");
        assert!(
            text.contains("Action: failed\r\nStatus: 5.4.7\r\n"),
            "{text}"
        );
        assert!(text.contains("Deliver-By-Date: "), "{text}");
    }
}
