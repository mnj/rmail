//! rmail_imapd: IMAP4rev1/IMAP4rev2 server over Maildir storage.
//!
//! - `listener` accepts connections (IMAP with STARTTLS, and IMAPS).
//! - `session` runs one connection: reads commands and dispatches them.
//! - `commands` implements individual IMAP commands; `parser`, `response`,
//!   `mailbox`, `sort`, `thread` and `transport` support them.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rmail_common::config::Config;
use rmail_common::net::{TcpListenerConfig, bind_tcp_listener_with_config};
use rmail_common::runtime::GracefulShutdown;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

macro_rules! imap_log {
    ($level:expr, $event:expr, $fields:tt) => {
        rmail_common::structured_log!($level, "imapd", $event, $fields)
    };
}

mod auth;
mod commands;
mod input;
mod listener;
mod mailbox;
mod managesieve;
mod parser;
mod pop3;
mod response;
mod session;
mod shared;
mod sort;
mod state;
#[cfg(test)]
mod tests;
mod thread;
mod tls;
mod transport;

use listener::{ListenerContext, run_listener};

// Shared with the command modules.
pub(crate) use input::{BoundedLine, ImapReader, read_bounded_line};
pub(crate) use session::{sync_selected_mailbox, unless_busy};
pub(crate) use transport::{AsyncStream, RawStream};

// Internals exercised directly by the tests.
#[cfg(test)]
use {
    base64::engine::general_purpose::STANDARD as BASE64_ENGINE,
    listener::{CONNECTION_ATTEMPTS, accept_connection_from},
    mailbox::selected_mailbox_for_log,
    session::{logged_command, process_stream, process_stream_inner, process_stream_with_policy},
};
#[cfg(test)]
fn parse_scram_attr<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    auth::parse_scram_attr(message, key)
}

/// Also before the client has signed in: AUTHENTICATE may come with a token.
pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SASL_RESPONSE_BYTES: usize = 64 * 1024;
/// All literals of a command together: as much as fits in a line. Before the
/// client has signed in, no more is read past either.
pub(crate) const MAX_LITERAL_BYTES: usize = 64 * 1024;
/// The same for SETMETADATA, whose values may have 64 KiB each.
pub(crate) const MAX_ANNOTATION_LITERAL_BYTES: usize = 1024 * 1024;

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
    rmail_common::message_size::set_max_message_bytes(cfg.security.max_message_bytes);
    if let Err(error) = rmail_common::settings::record_service_start(&cfg, "imapd") {
        rmail_common::structured_log!("warn", "imapd", "service_state_failed", { "error": format!("{error:#}") });
    }
    let auth_policy = Arc::new(
        auth::AuthPolicy::from_security(&cfg.security)
            .context("validating security.imap_sasl_mechanisms")?
            .requiring_tls(cfg.global.tls_cert.is_some() || cfg.global.tls_key.is_some()),
    );
    // Host names GENURLAUTH and URLFETCH accept in IMAP URLs (RFC 4467).
    rmail_common::urlauth::set_server_names(rmail_common::urlauth::server_names_from_config(&cfg));
    let mail_root = cfg.global.mail_root.clone();
    rmail_common::logfile::open(std::path::Path::new(&mail_root), "imapd")?;
    let _metrics_task = rmail_common::metrics::spawn_prometheus_snapshot_task(
        std::path::Path::new(&mail_root),
        "imapd",
    )?;

    // SQLite DB is the authoritative source for mailboxes/catchalls
    let db_path = cfg.global.db_path.clone();
    let shutdown = GracefulShutdown::new();
    let session_limit = Arc::new(Semaphore::new(
        cfg.security.imap_max_concurrent_sessions.max(1),
    ));
    let connection_rate_limit = cfg.security.imap_max_connections_per_minute.max(1);
    let mut listeners = JoinSet::new();

    // TLS context if certs present
    // The watch starts before the pair is loaded, so that it sees any change since.
    #[cfg(unix)]
    let tls_reload = match (cfg.global.tls_cert.clone(), cfg.global.tls_key.clone()) {
        (Some(cert), Some(key)) => {
            let trigger = rmail_common::tls::ReloadTrigger::new(&cert, &key, &cfg.global.tls)
                .context("installing IMAP TLS reload handler")?;
            Some((trigger, cert, key))
        }
        _ => None,
    };
    let effect = "nobody can sign in from the network: IMAP, POP3 and ManageSieve have no STARTTLS, IMAPS and POP3S take no connection";
    let tls_context =
        rmail_common::tls::load_configured(&cfg.global, "imapd", effect, |cert, key| {
            tls::load_tls_context_with_policy(cert, key, &cfg.global.tls)
        });
    let tls_configured = tls_context.is_configured();
    let (tls_sender, tls_receiver) = tokio::sync::watch::channel(tls_context.loaded());
    #[cfg(unix)]
    let _tls_reload_task = tls_reload.map(|(trigger, cert, key)| {
        let policy = cfg.global.tls.clone();
        listener::spawn_tls_reloader(tls_sender, trigger, cert, key, policy)
    });

    let pop3_context = pop3::Pop3Context {
        mail_root: mail_root.clone(),
        db_path: db_path.clone(),
        tls: tls_receiver.clone(),
        session_limit: session_limit.clone(),
        connection_rate_limit,
        implicit_tls: false,
        shutdown: shutdown.clone(),
    };
    let managesieve_context = managesieve::ManageSieveContext {
        db_path: db_path.clone(),
        tls: tls_receiver.clone(),
        session_limit: session_limit.clone(),
        connection_rate_limit,
        shutdown: shutdown.clone(),
    };
    let template = ListenerContext {
        mail_root,
        tls: tls_receiver,
        db_path: Some(db_path),
        auth_policy,
        session_limit,
        connection_rate_limit,
        implicit_tls: false,
        shutdown: shutdown.clone(),
    };
    let tcp = cfg.global.tcp_listener.clone();
    // Plain IMAP (STARTTLS when a certificate is configured).
    let mut listener_count = spawn_listeners(
        &mut listeners,
        cfg.global.imap_listeners(),
        &tcp,
        template.clone(),
    )?;
    // IMAPS (implicit TLS).
    let imaps = cfg.global.imaps_listeners();
    // Without a usable certificate it refuses connections until it is repaired.
    if tls_configured {
        listener_count += spawn_listeners(
            &mut listeners,
            imaps,
            &tcp,
            ListenerContext {
                implicit_tls: true,
                ..template
            },
        )?;
    } else if !imaps.is_empty() {
        imap_log!("warn", "implicit_tls_listener_disabled", { "reason": "no TLS certificate is configured" });
    }

    // POP3 (STLS) and POP3S (implicit TLS).
    for (addrs, implicit_tls) in [
        (cfg.global.pop3_listeners(), false),
        (cfg.global.pop3s_listeners(), true),
    ] {
        if implicit_tls && !tls_configured && !addrs.is_empty() {
            imap_log!("warn", "implicit_tls_listener_disabled", { "reason": "no TLS certificate is configured" });
            continue;
        }
        for addr in addrs {
            let listener = bind_tcp_listener_with_config(&addr, &tcp)
                .with_context(|| format!("starting POP3 listener on {addr}"))?;
            let context = pop3::Pop3Context {
                implicit_tls,
                ..pop3_context.clone()
            };
            listeners.spawn(async move {
                if let Err(error) = pop3::run_listener(addr, listener, context).await {
                    imap_log!("error", "pop3_listener_failed", { "error": error.to_string() });
                }
            });
            listener_count += 1;
        }
    }

    // ManageSieve (STARTTLS); plain-text login is only offered once TLS is active.
    for addr in cfg.global.managesieve_listeners() {
        let listener = bind_tcp_listener_with_config(&addr, &tcp)
            .with_context(|| format!("starting ManageSieve listener on {addr}"))?;
        let context = managesieve_context.clone();
        listeners.spawn(async move {
            if let Err(error) = managesieve::run_listener(addr, listener, context).await {
                imap_log!("error", "managesieve_listener_failed", { "error": error.to_string() });
            }
        });
        listener_count += 1;
    }

    if listener_count == 0 {
        return Err(anyhow!("no IMAP listeners were started"));
    }

    rmail_common::heartbeat::spawn(std::path::Path::new(&cfg.global.mail_root), "imapd");
    rmail_common::runtime::wait_for_shutdown_signal().await?;
    imap_log!("info", "shutdown_requested", { "active_sessions": shutdown.active_sessions() });
    shutdown.request();
    while let Some(result) = listeners.join_next().await {
        if let Err(error) = result {
            imap_log!("error", "shutdown_listener_join_failed", { "error": error.to_string() });
        }
    }
    if !shutdown.wait_for_sessions(Duration::from_secs(30)).await {
        imap_log!("warn", "shutdown_drain_timed_out", { "active_sessions": shutdown.active_sessions() });
    }
    Ok(())
}

fn spawn_listeners(
    listeners: &mut JoinSet<()>,
    addrs: Vec<String>,
    tcp: &TcpListenerConfig,
    ctx: ListenerContext,
) -> Result<usize> {
    let label = if ctx.implicit_tls { "IMAPS" } else { "IMAP" };
    let count = addrs.len();
    for addr in addrs {
        let listener = bind_tcp_listener_with_config(&addr, tcp)
            .with_context(|| format!("starting {label} listener on {addr}"))?;
        let ctx = ctx.clone();
        listeners.spawn(async move {
            let tls = ctx.implicit_tls;
            if let Err(error) = run_listener(addr, listener, ctx).await {
                imap_log!("error", "listener_failed", { "tls": tls, "error": error.to_string() });
            }
        });
    }
    Ok(count)
}
