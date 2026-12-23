//! rmail_smtpd: inbound SMTP (MX), message submission, SMTPS and LMTP.
//!
//! - `listener` accepts connections and applies connection limits.
//! - `session` runs one SMTP conversation: command dispatch, recipient
//!   resolution, message intake and delivery.
//! - `data`, `dsn`, `limits` and `trace` hold the supporting pieces.

#![allow(clippy::too_many_arguments)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rmail_common::config::Config;
use rmail_common::net::{TcpListenerConfig, bind_tcp_listener_with_config};
use rmail_common::runtime::GracefulShutdown;
use rmail_common::tracking::TrackingHub;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

macro_rules! smtp_log {
    ($level:expr, $event:expr, $fields:tt) => {
        rmail_common::structured_log!($level, "smtpd", $event, $fields)
    };
}

mod authenticate;
mod data;
mod dsn;
mod limits;
mod listener;
mod memory;
mod protocol;
mod session;
#[cfg(test)]
mod tests;
mod tls;
mod trace;

use listener::{ListenerContext, run_listener};
use trace::TRACKING_HUB;

// Re-exported for the authentication handlers and the tests.
pub(crate) use limits::{record_auth_failure, reset_auth_failures};
#[cfg(test)]
use {
    data::received_header,
    limits::{accept_connection_from, record_submission_message, submission_quota_available},
    session::{is_forwarded_recipient, parse_mail_from_arg, process_stream},
    trace::{ConnectionTrace, ReplyTraceState, ReplyTrackingStream, TRACKING_TEST_EVENTS},
};

/// Combined read/write stream that can be boxed (plain TCP or TLS).
pub(crate) trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized> AsyncStream for T {}

/// RFC 5321 section 4.5.3.1.6, CRLF included. Held to in submitted mail.
pub(crate) const MAX_DATA_LINE_BYTES: usize = 1000;
pub(crate) const COMMAND_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub(crate) const AUTH_CONTINUATION_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const DATA_READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub(crate) const STARTTLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// This server's SMTP identity (`global.hostname` or the system hostname).
static SERVER_HOSTNAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Domain announced in greetings, EHLO/HELO replies and Received headers.
/// The HMAC key for SRS addresses (see `rmail_common::srs`).
static SRS_KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// Whether scheduled messages can be released: the outbound worker hands
/// them back to a submission listener on loopback (`rmail_common::hold`),
/// so FUTURERELEASE is offered only when there is one.
static FUTURE_RELEASE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn future_release() -> bool {
    FUTURE_RELEASE.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn enable_future_release() {
    FUTURE_RELEASE.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn srs_key() -> &'static [u8] {
    SRS_KEY.get().map_or(&[], Vec::as_slice)
}

pub(crate) fn server_hostname() -> &'static str {
    SERVER_HOSTNAME.get_or_init(rmail_common::config::system_hostname)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SmtpService {
    Mta,
    Submission,
    Lmtp,
}

impl SmtpService {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mta => "smtp",
            Self::Submission => "submission",
            Self::Lmtp => "lmtp",
        }
    }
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
    let cfg = Config::load(&cfg_path).context(format!("loading {}", cfg_path))?;
    rmail_common::runtime::set_log_level(cfg.global.log_level.as_deref());
    rmail_common::proxy::set_trusted_networks(&cfg.security.proxy_protocol_trusted_networks)
        .context("security.proxy_protocol_trusted_networks")?;
    memory::set_limit(cfg.security.max_message_bytes);
    let _ = SERVER_HOSTNAME.set(cfg.global.server_hostname());
    // Host names BURL accepts in IMAP URLs: this server's own (RFC 4468).
    rmail_common::urlauth::set_server_names(rmail_common::urlauth::server_names_from_config(&cfg));
    FUTURE_RELEASE.store(
        rmail_common::local_submit::local_submission_address(&cfg.global.submission_listeners())
            .is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    rmail_common::dkim::use_database(&cfg.global.db_path);
    if let Err(error) = rmail_common::settings::record_service_start(&cfg, "smtpd") {
        smtp_log!("warn", "service_state_failed", { "error": format!("{error:#}") });
    }

    let mail_root = cfg.global.mail_root.clone();
    rmail_common::logfile::open(std::path::Path::new(&mail_root), "smtpd")?;
    let tracking = Arc::new(TrackingHub::start_with_config(
        std::path::Path::new(&mail_root),
        "smtpd",
        cfg.global.tracking,
    ));
    TRACKING_HUB
        .set(tracking)
        .map_err(|_| anyhow::anyhow!("SMTP tracking hub was already initialized"))?;
    let _metrics_task = rmail_common::metrics::spawn_prometheus_snapshot_task(
        std::path::Path::new(&mail_root),
        "smtpd",
    )?;
    // SQLite DB is the authoritative source for mailboxes and catchalls
    let db_path = cfg.global.db_path.clone();
    let srs_key = rmail_common::settings::open(&db_path)
        .and_then(|mut conn| rmail_common::settings::internal_secret(&mut conn, "srs_key"))
        .context("loading the SRS key")?;
    let _ = SRS_KEY.set(srs_key.into_bytes());
    if let Err(e) = rmail_common::db::init_db(&db_path) {
        smtp_log!("error", "database_initialization_failed", { "path": db_path, "error": e.to_string() });
        std::process::exit(1);
    }

    // Earlier versions set quarantined mail aside where no client could see
    // it; file what is still there in the recipients' Junk folders.
    let quarantine_root = std::path::PathBuf::from(&mail_root);
    tokio::task::spawn_blocking(move || {
        match rmail_common::imap_state::recover_quarantined(&quarantine_root) {
            Ok((0, 0)) => {}
            Ok((moved, left)) => {
                smtp_log!("info", "quarantine_recovered", { "moved_to_junk": moved, "left": left });
            }
            Err(error) => {
                smtp_log!("warn", "quarantine_recovery_failed", { "error": format!("{error:#}") });
            }
        }
    });

    // TLS context (acceptor and channel-binding data), reloaded on SIGHUP.
    // The watch starts before the pair is loaded, so that it sees any change since.
    #[cfg(unix)]
    let tls_reload = match (cfg.global.tls_cert.clone(), cfg.global.tls_key.clone()) {
        (Some(cert), Some(key)) => {
            let trigger = rmail_common::tls::ReloadTrigger::new(&cert, &key, &cfg.global.tls)
                .context("installing SMTP TLS reload handler")?;
            Some((trigger, cert, key))
        }
        _ => None,
    };
    let effect = "mail still arrives on port 25, without STARTTLS; submission takes no sign-in and SMTPS no connection";
    let tls_context =
        rmail_common::tls::load_configured(&cfg.global, "smtpd", effect, |cert, key| {
            tls::load_tls_context_with_policy(cert, key, &cfg.global.tls)
        });
    let tls_configured = tls_context.is_configured();
    let (tls_sender, tls_receiver) = tokio::sync::watch::channel(tls_context.loaded());
    #[cfg(unix)]
    let _tls_reload_task = tls_reload.map(|(trigger, cert, key)| {
        let policy = cfg.global.tls.clone();
        listener::spawn_tls_reloader(tls_sender, trigger, cert, key, policy)
    });

    let security = Arc::new(cfg.security.clone());
    let greylist_task = if security.greylist_enabled {
        Some(rmail_common::greylist::spawn_persistence(
            std::path::PathBuf::from(&db_path),
            Duration::from_secs(security.greylist_persist_interval_secs.max(1)),
        )?)
    } else {
        None
    };
    protocol::validate_sasl_mechanisms(&security.smtp_sasl_mechanisms, security.oauth.is_some())
        .context("validating security.smtp_sasl_mechanisms")?;
    let shutdown = GracefulShutdown::new();
    let template = ListenerContext {
        mail_root,
        tls: tls_receiver,
        db_path: Some(db_path.clone()),
        enforce_dmarc: cfg.global.enforce_dmarc.unwrap_or(false),
        security: security.clone(),
        session_limit: Arc::new(Semaphore::new(security.smtp_max_concurrent_sessions.max(1))),
        service: SmtpService::Mta,
        implicit_tls: false,
        shutdown: shutdown.clone(),
    };
    let tcp = cfg.global.tcp_listener.clone();
    let mut listeners = JoinSet::new();
    // Port 25: MTA policy.
    spawn_listeners(
        &mut listeners,
        cfg.global.smtp_listeners(),
        "smtp",
        &tcp,
        template.serving(SmtpService::Mta, false),
    )?;
    // RFC 2033 LMTP: local delivery only; never authenticates or relays.
    spawn_listeners(
        &mut listeners,
        cfg.global.lmtp_listeners(),
        "lmtp",
        &tcp,
        template.serving(SmtpService::Lmtp, false),
    )?;
    // RFC 8314 implicit-TLS submission.
    let smtps = cfg.global.smtps_listeners();
    // Without a usable certificate they refuse connections until it is repaired.
    if tls_configured {
        spawn_listeners(
            &mut listeners,
            smtps,
            "smtps",
            &tcp,
            template.serving(SmtpService::Submission, true),
        )?;
    } else if !smtps.is_empty() {
        smtp_log!("warn", "implicit_tls_listener_disabled", { "reason": "no TLS certificate is configured" });
    }
    // RFC 6409 submission: STARTTLS and authentication are required before MAIL.
    spawn_listeners(
        &mut listeners,
        cfg.global.submission_listeners(),
        "submission",
        &tcp,
        template.serving(SmtpService::Submission, false),
    )?;

    rmail_common::heartbeat::spawn(std::path::Path::new(&cfg.global.mail_root), "smtpd");
    rmail_common::runtime::wait_for_shutdown_signal().await?;
    smtp_log!("info", "shutdown_requested", { "active_sessions": shutdown.active_sessions() });
    shutdown.request();
    while let Some(result) = listeners.join_next().await {
        if let Err(error) = result {
            smtp_log!("error", "shutdown_listener_join_failed", { "error": error.to_string() });
        }
    }
    if !shutdown.wait_for_sessions(Duration::from_secs(30)).await {
        smtp_log!("warn", "shutdown_drain_timed_out", { "active_sessions": shutdown.active_sessions() });
    }
    if let Some(task) = greylist_task {
        task.abort();
        if let Err(error) = rmail_common::greylist::flush(std::path::Path::new(&db_path)) {
            smtp_log!("error", "greylist_flush_failed", { "error": error.to_string() });
        }
    }
    if let Some(tracking) = TRACKING_HUB.get() {
        tracking.finish(Duration::from_secs(5));
    }
    Ok(())
}

fn spawn_listeners(
    listeners: &mut JoinSet<()>,
    addrs: Vec<String>,
    label: &'static str,
    tcp: &TcpListenerConfig,
    ctx: ListenerContext,
) -> Result<()> {
    for addr in addrs {
        let listener = bind_tcp_listener_with_config(&addr, tcp)
            .with_context(|| format!("starting {label} listener on {addr}"))?;
        let ctx = ctx.clone();
        listeners.spawn(async move {
            if let Err(error) = run_listener(addr.clone(), listener, ctx).await {
                smtp_log!("error", "listener_failed", { "address": addr, "service": label, "error": error.to_string() });
            }
        });
    }
    Ok(())
}
