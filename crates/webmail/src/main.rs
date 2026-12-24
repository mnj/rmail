//! rmail_webmail: browser webmail for rMail accounts.
//!
//! - `api` is the HTTP API (axum) with signed-cookie sessions.
//! - `assets` serves the single-page app.

use std::{env, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use rmail_common::{
    config::Config, http::HttpServer, net::bind_tcp_listener_with_config,
    runtime::GracefulShutdown, throttle::AuthThrottle, websession,
};
use tokio::task::JoinSet;

macro_rules! webmail_log {
    ($level:expr, $event:expr, $fields:tt) => {
        rmail_common::structured_log!($level, "webmail", $event, $fields)
    };
}

mod api;
mod assets;
mod busy;
#[cfg(test)]
mod busy_tests;
#[cfg(test)]
mod connection_tests;
mod dav;
#[cfg(test)]
mod draft_tests;
mod eas;
mod jmap;
mod message_body;
mod notes;
mod outgoing;
mod series;
mod webdav;
use rmail_common::local_submit as submit;

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    rmail_common::runtime::survive_hangup()?;
    rmail_common::logfile::record_exit(run().await)
}

async fn run() -> Result<()> {
    let cfg_path = env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
    let cfg = Config::load(&cfg_path).with_context(|| format!("loading {cfg_path}"))?;
    rmail_common::runtime::set_log_level(cfg.global.log_level.as_deref());
    let mail_root = PathBuf::from(&cfg.global.mail_root);
    rmail_common::logfile::open(&mail_root, "webmail")?;
    let db_path = PathBuf::from(&cfg.global.db_path);
    rmail_common::message_size::set_max_message_bytes(cfg.security.max_message_bytes);
    if let Err(error) = rmail_common::settings::record_service_start(&cfg, "webmail") {
        webmail_log!("warn", "service_state_failed", { "error": format!("{error:#}") });
    }
    let session_secret = match &cfg.global.webmail_session_secret {
        Some(secret) => secret.clone(),
        // Persist a generated key so sessions survive restarts.
        None => {
            let mut conn = rmail_common::settings::open(&db_path)?;
            rmail_common::settings::internal_secret(&mut conn, "webmail_session_key")?
        }
    }
    .into_bytes();
    let static_dir = env::var("RMAIL_WEBMAIL_STATIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/share/rmail/webmail"));
    let bind_addrs = cfg.global.webmail_listeners();
    let tls = rmail_common::tls::web_tls_channel(&cfg.global, "webmail")?;
    let secure_cookies = tls.1.borrow().is_some() || cfg.global.tls.web_http_only;
    let shutdown = GracefulShutdown::new();
    let state = Arc::new(api::AppState {
        mail_root,
        db_path,
        static_dir,
        session_secret,
        secure_cookies,
        throttle: AuthThrottle::default(),
        revoked: websession::RevocationList::default(),
        submission: submit::local_submission_address(&cfg.global.submission_listeners()),
        oauth: match &cfg.security.oauth {
            Some(oauth) => Some(
                rmail_common::oauth::OAuthValidator::new(oauth.clone())
                    .context("configuring OAuth token validation")?,
            ),
            None => None,
        },
        jmap_logins: Default::default(),
        shutdown: Some(shutdown.subscribe()),
        assist_limiter: Default::default(),
    });
    rmail_common::tls::spawn_web_tls_reloader(
        tls.0.clone(),
        cfg.global.tls_cert.clone(),
        cfg.global.tls_key.clone(),
        cfg.global.tls.clone(),
        "webmail",
    );
    api::spawn_background(state.clone());
    let app = api::router(state);
    let listener_config = cfg.global.tcp_listener.clone();
    let server = HttpServer::new("webmail", &cfg.security, shutdown.clone())?;
    let mut listeners = JoinSet::new();
    for addr in bind_addrs {
        let listener = bind_tcp_listener_with_config(&addr, &listener_config)?;
        webmail_log!("info", "listener_started", { "address": addr, "tls_configured": tls.1.borrow().is_some() });
        listeners.spawn(
            server
                .clone()
                .listen(addr, listener, app.clone(), tls.1.clone()),
        );
    }
    rmail_common::heartbeat::spawn(std::path::Path::new(&cfg.global.mail_root), "webmail");
    rmail_common::runtime::wait_for_shutdown_signal().await?;
    webmail_log!("info", "shutdown_requested", { "active_requests": shutdown.active_sessions() });
    shutdown.request();
    while let Some(result) = listeners.join_next().await {
        if let Err(error) = result {
            webmail_log!("error", "shutdown_listener_join_failed", { "error": error.to_string() });
        }
    }
    if !shutdown.wait_for_sessions(Duration::from_secs(30)).await {
        webmail_log!("warn", "shutdown_drain_timed_out", { "active_requests": shutdown.active_sessions() });
    }
    // Scheduled mail that was cancelled last belongs in the message history.
    if !rmail_common::tracking::finish_notes(Duration::from_secs(10)) {
        webmail_log!("warn", "history_not_written", {});
    }
    Ok(())
}
