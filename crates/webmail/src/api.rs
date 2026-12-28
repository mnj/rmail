//! Webmail HTTP API: an axum router over the account's Maildir state.
//! Sessions are signed cookies bound to the mailbox password hash.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::{busy, message_body};
use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rmail_common::acl::{self, Rights};
use rmail_common::http::Peer;
use rmail_common::sqlite_pool::is_busy;
use rmail_common::throttle::{Attempt, AuthThrottle};
use rmail_common::{
    auth, db, folder_view,
    imap_state::{self, Listed},
    websession,
};
use serde::{Deserialize, Serialize};

use rmail_common::mime::{
    Attachment, display_html, has_remote_content, parse_message, sanitize_email_html, snippet,
};

use rmail_common::signed::{Beside, unseal};

mod after_sending;
pub(crate) mod assist;
mod bookings;
mod calendars;
mod compose;
pub(crate) mod contacts;
mod conversations;
mod crypto;
mod draft_choices;
pub(crate) mod events;
mod files;
pub(crate) mod invitations;
pub(crate) mod mail_rules;
mod notes;
mod oidc;
mod organize;
mod security;
mod subscriptions;
pub(crate) mod tasks;

pub(crate) const SESSION_COOKIE: &str = "rmail_webmail";
pub(crate) const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
/// For everything but whole messages, which `message_body` reads.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// State-changing requests must carry this header; browsers cannot add it to
/// cross-site form posts.
pub(crate) const CSRF_HEADER: &str = "x-rmail-webmail";
/// Policy for the web app itself. Message HTML is rendered in a sandboxed
/// srcdoc iframe that inherits this policy and adds its own, stricter one.
pub(crate) const APP_CSP: &str = "default-src 'self'; img-src * data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; frame-src 'self' about:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

pub(crate) struct AppState {
    pub mail_root: PathBuf,
    pub db_path: PathBuf,
    pub static_dir: PathBuf,
    pub session_secret: Vec<u8>,
    pub secure_cookies: bool,
    pub throttle: AuthThrottle,
    pub revoked: websession::RevocationList,
    /// Loopback address of this server's submission service; `None` when
    /// no usable submission listener is configured (sending is off).
    pub submission: Option<std::net::SocketAddr>,
    /// Bearer token validation for JMAP, when OAuth is configured.
    pub oauth: Option<rmail_common::oauth::OAuthValidator>,
    /// JMAP clients authenticate every request; recent checks are cached.
    pub jmap_logins: crate::jmap::LoginCache,
    /// Becomes true when the server shuts down; long-lived responses (JMAP
    /// push) end then instead of holding up the shutdown.
    pub shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    /// Per-user limit on AI writing suggestions.
    pub assist_limiter: assist::Limiter,
}

type Shared = Arc<AppState>;

/// Start the background refresh of calendar subscriptions.
pub(crate) fn spawn_background(state: Shared) {
    subscriptions::spawn_refresher(state.clone());
    // Expired download links and abandoned uploads, hourly.
    let swept = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let state = swept.clone();
            if let Err(error) = blocking(move || files::sweep(&state)).await {
                webmail_log!("warn", "file_sweep_failed", { "error": format!("{error:#}") });
            }
        }
    });
    // Retention policies: a few minutes after start, then hourly.
    let retained = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        loop {
            let (db_path, mail_root) = (retained.db_path.clone(), retained.mail_root.clone());
            let now = chrono::Utc::now().timestamp();
            match blocking(move || rmail_common::retention::sweep(&db_path, &mail_root, now)).await
            {
                Ok(report) => {
                    if report.deleted > 0 {
                        webmail_log!("info", "retention_swept", { "deleted": report.deleted, "held": report.held });
                    }
                    for error in report.errors {
                        webmail_log!("warn", "retention_failed", { "error": error });
                    }
                }
                Err(error) => {
                    webmail_log!("warn", "retention_failed", { "error": format!("{error:#}") });
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
    // The global address list: soon after start, then every 30 minutes.
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        loop {
            let (db_path, mail_root) = (state.db_path.clone(), state.mail_root.clone());
            match blocking(move || rmail_common::directory::sync_all(&db_path, &mail_root)).await {
                Ok(failed) => {
                    for account in failed {
                        webmail_log!("warn", "directory_sync_failed", { "error": account });
                    }
                }
                Err(error) => {
                    webmail_log!("warn", "directory_sync_failed", { "error": format!("{error:#}") });
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(30 * 60)).await;
        }
    });
}

pub(crate) fn router(state: Shared) -> Router {
    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/session", get(session_info))
        .route("/api/folders", get(folders).post(create_folder))
        .route(
            "/api/folders/{folder}",
            axum::routing::patch(rename_folder).delete(delete_folder),
        )
        .route(
            "/api/folders/{folder}/sharing",
            get(folder_sharing).put(change_folder_sharing),
        )
        .route("/api/folders/{folder}/messages", get(message_list))
        .route(
            "/api/folders/{folder}/messages/{uid}",
            get(message_detail).patch(patch_message),
        )
        .route(
            "/api/folders/{folder}/messages/{uid}/attachments/{index}",
            get(attachment),
        )
        .route("/api/folders/{folder}/messages/{uid}/raw", get(raw_message))
        .route(
            "/api/folders/{folder}/messages/{uid}/related",
            get(related_messages),
        )
        .route(
            "/api/folders/{folder}/messages/{uid}/invitation",
            post(answer_invitation),
        )
        .route(
            "/api/folders/{folder}/messages/{uid}/ai",
            post(organize::ai_action),
        )
        .route("/api/folders/{folder}/messages/bulk", post(bulk))
        .merge(organize::routes())
        .merge(compose::routes())
        .merge(assist::routes())
        .merge(calendars::routes())
        .merge(contacts::routes())
        .merge(conversations::routes())
        .merge(files::routes())
        .merge(crypto::routes())
        .merge(security::routes())
        .merge(events::routes())
        .merge(subscriptions::routes())
        .merge(tasks::routes())
        .merge(notes::routes())
        .merge(bookings::routes())
        .merge(oidc::routes())
        .merge(mail_rules::routes())
        .merge(crate::jmap::routes())
        .merge(crate::dav::routes())
        .fallback(fallback);
    let messages = Router::new()
        .merge(compose::message_routes())
        .merge(crate::jmap::upload_routes());
    let guard = |router: Router<Shared>| {
        router
            .layer(middleware::from_fn_with_state(
                state.clone(),
                require_two_factor_setup,
            ))
            .layer(middleware::from_fn(reject_cross_site))
            // axum's own 2 MB default would cut uploads (attachments, file
            // chunks) well short of the limit `harden` sets.
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
            .layer(middleware::from_fn(security_headers))
            .layer(middleware::from_fn(log_request))
            .with_state(state.clone())
    };
    let app = rmail_common::http::harden(guard(app), MAX_BODY_BYTES);
    let messages = rmail_common::http::harden_with(
        guard(messages),
        message_body::max_body_bytes(),
        message_body::TIMEOUT,
    );
    // WebDAV file storage streams large uploads: its own limits, not these.
    let webdav = crate::webdav::routes(state.clone()).layer(middleware::from_fn(security_headers));
    // ActiveSync holds requests open for push (Ping): its own deadline.
    let activesync = crate::eas::routes(state.clone()).layer(middleware::from_fn(security_headers));
    app.merge(messages)
        .merge(webdav)
        .merge(activesync)
        .layer(middleware::from_fn(busy::retry_after))
}

// ---------------------------------------------------------------------------
// Middleware

/// A request's path as it is logged. A file link (`/f/<token>`) needs nothing
/// else to open the file; no other path is a secret, and queries are not
/// logged at all.
fn logged_path(path: &str) -> String {
    match path.trim_start_matches('/').split_once('/') {
        Some(("f", token)) if !token.is_empty() => "/f/[REDACTED]".to_string(),
        _ => path.to_string(),
    }
}

async fn log_request(request: Request, next: Next) -> Response {
    let request_id = rmail_common::tracking::new_tracking_id("webmail-http");
    let method = request.method().clone();
    let path = logged_path(request.uri().path());
    let peer = request.extensions().get::<Peer>().and_then(Peer::label);
    let response = next.run(request).await;
    webmail_log!("info", "request_completed", { "request_id": request_id, "peer": peer, "method": method.as_str(), "path": path, "status": response.status().as_u16() });
    response
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_SECURITY_POLICY, APP_CSP),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

/// In a domain that requires two-factor sign-in, a user without it may only
/// set it up (and sign out) until they do; webmail shows the setup instead
/// of the mailbox. Mail apps are not affected (JMAP and DAV are not `/api/`).
///
/// This covers `/api/`; WebDAV, the other place that takes the session
/// cookie, asks [`needs_two_factor_setup`] itself.
async fn require_two_factor_setup(
    State(state): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let exempt = !path.starts_with("/api/")
        || matches!(path, "/api/login" | "/api/logout" | "/api/session")
        || path.starts_with("/api/security");
    if !exempt {
        match Session::signed_in(&state, request.headers()).await {
            Ok(session) => {
                if let Some(refusal) = needs_two_factor_setup(&state, &session.address).await {
                    return refusal;
                }
            }
            // The handler would only wait for the same once more.
            Err(StatusCode::SERVICE_UNAVAILABLE) => return busy::response(),
            // Handlers refuse those who are not signed in.
            Err(_) => {}
        }
    }
    next.run(request).await
}

/// The refusal for a session whose user must set up two-factor sign-in
/// first. If that cannot be told, the answer is no.
pub(crate) async fn needs_two_factor_setup(state: &AppState, address: &str) -> Option<Response> {
    let (db_path, address) = (state.db_path.clone(), address.to_string());
    let required = blocking(move || rmail_common::two_factor::setup_required(&db_path, &address));
    let required = match required.await {
        Ok(required) => required,
        Err(error) if is_busy(&error) => return Some(busy::response()),
        Err(_) => true,
    };
    required.then(|| {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Set up two-factor sign-in to continue.",
                "two_factor_setup": true,
            })),
        )
            .into_response()
    })
}

async fn reject_cross_site(request: Request, next: Next) -> Response {
    if request.uri().path().starts_with("/api/")
        && !matches!(*request.method(), Method::GET | Method::HEAD)
        && !request.headers().contains_key(CSRF_HEADER)
    {
        return (StatusCode::FORBIDDEN, "missing CSRF header").into_response();
    }
    next.run(request).await
}

async fn fallback(app: State<Shared>, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    let state = app.0;
    if uri.path().starts_with("/api/") {
        StatusCode::NOT_FOUND.into_response()
    } else if method == Method::GET {
        crate::assets::spa(&state.static_dir, uri.path(), &headers)
    } else {
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    }
}

async fn blocking<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| anyhow::anyhow!("background task failed: {error}"))?
}

fn internal_error(error: anyhow::Error) -> Response {
    // A legal hold refuses a deletion; it is not a server fault.
    if error
        .downcast_ref::<rmail_common::imap_state::LegalHold>()
        .is_some()
    {
        return (
            StatusCode::FORBIDDEN,
            "This mailbox is on legal hold: messages can't be permanently deleted.",
        )
            .into_response();
    }
    if error
        .downcast_ref::<rmail_common::imap_state::FolderReplaced>()
        .is_some()
    {
        return (
            StatusCode::CONFLICT,
            "This folder was replaced by another one. Refresh and try again.",
        )
            .into_response();
    }
    busy::or(error, |error| {
        (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    })
}

// ---------------------------------------------------------------------------
// Sessions

/// The signed-in mailbox. Extracting it rejects the request with 401 unless
/// the cookie is valid, not logged out, and bound to the current password.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub address: String,
    pub domain: String,
    pub localpart: String,
}

impl Session {
    pub(crate) fn user(&self) -> crate::jmap::User {
        crate::jmap::User {
            address: self.address.clone(),
            domain: self.domain.clone(),
            localpart: self.localpart.clone(),
        }
    }

    /// The signed-in mailbox for a request, or 401 (503 when that cannot be
    /// told right now: a 401 signs the user out of webmail). Handlers call this
    /// rather than taking `Session` as a parameter: the account then comes
    /// from the mailbox database, not from request data, which keeps
    /// CodeQL's taint analysis from treating every storage path as tainted.
    pub(crate) async fn signed_in(
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<Self, StatusCode> {
        let token = session_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
        if state.revoked.is_revoked(token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let session =
            websession::verify(&state.session_secret, token).ok_or(StatusCode::UNAUTHORIZED)?;
        split_address(&session.subject).ok_or(StatusCode::UNAUTHORIZED)?;
        let db_path = state.db_path.clone();
        let address = session.subject.clone();
        let mailbox = blocking(move || db::get_mailbox(&db_path, &address))
            .await
            .map_err(|error| match is_busy(&error) {
                true => StatusCode::SERVICE_UNAVAILABLE,
                false => StatusCode::UNAUTHORIZED,
            })?;
        let mailbox = mailbox.ok_or(StatusCode::UNAUTHORIZED)?;
        let bound = mailbox.session_credential().is_some_and(|credential| {
            websession::credential_binding(&state.session_secret, &credential) == session.binding
        });
        if !bound {
            return Err(StatusCode::UNAUTHORIZED);
        }
        // Use the stored account, not the cookie's text, for everything after.
        let (localpart, domain) =
            split_address(&mailbox.address).ok_or(StatusCode::UNAUTHORIZED)?;
        Ok(Session {
            address: format!("{localpart}@{domain}"),
            domain,
            localpart,
        })
    }
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookie| websession::cookie_value(cookie, SESSION_COOKIE))
}

fn split_address(address: &str) -> Option<(String, String)> {
    let (local, domain) = address.split_once('@')?;
    if local.is_empty() || domain.is_empty() || local.contains('/') || domain.contains('/') {
        return None;
    }
    Some((local.to_string(), domain.to_string()))
}

/// The `Set-Cookie` value for a session token.
pub(crate) fn session_cookie(state: &AppState, token: &str) -> String {
    websession::set_cookie(
        SESSION_COOKIE,
        token,
        SESSION_TTL_SECS,
        state.secure_cookies,
        "Strict",
    )
}

fn with_cookie(response: impl IntoResponse, cookie: String) -> Response {
    let mut response = response.into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[cfg(test)]
pub(crate) fn sign_session(state: &AppState, address: &str) -> String {
    let credential = db::get_mailbox(&state.db_path, address)
        .unwrap()
        .and_then(|mailbox| mailbox.session_credential())
        .unwrap();
    let binding = websession::credential_binding(&state.session_secret, &credential);
    websession::sign(&state.session_secret, address, &binding, SESSION_TTL_SECS)
}

#[derive(Deserialize)]
struct LoginRequest {
    address: String,
    password: String,
    /// The code from an authenticator app (or a recovery code), for an
    /// account with two-factor sign-in on.
    #[serde(default)]
    code: Option<String>,
}

#[derive(Serialize)]
struct SessionResponse {
    address: String,
    /// Whether this server can send mail from webmail.
    can_send: bool,
    /// The user's domain requires two-factor sign-in and it is not on yet.
    two_factor_setup: bool,
    /// Whether file storage (the Files view and WebDAV) is on.
    files: bool,
    /// Whether the user wants lists of conversations.
    conversations: bool,
}

/// Whether the administrator turned file storage on.
fn files_enabled(db_path: &std::path::Path) -> Result<bool> {
    let files =
        rmail_common::settings::open(db_path).and_then(|conn| rmail_common::settings::files(&conn));
    Ok(busy::optional(files)?.is_some_and(|files| files.enabled))
}

/// What webmail is told about a signed-in account.
async fn session_response(state: &AppState, address: String) -> Result<SessionResponse> {
    busy::hooks::step("session");
    let (db_path, account) = (state.db_path.clone(), address.clone());
    let mail_root = state.mail_root.clone();
    let (two_factor_setup, files, conversations) = blocking(move || {
        let setup = rmail_common::two_factor::setup_required(&db_path, &account);
        Ok((
            busy::optional(setup)?.unwrap_or(false),
            files_enabled(&db_path)?,
            conversations::shown(&mail_root, &account)?,
        ))
    })
    .await?;
    Ok(SessionResponse {
        address,
        can_send: state.submission.is_some(),
        two_factor_setup,
        files,
        conversations,
    })
}

/// Marks a browser as one the account signed in from, so that guesses made
/// elsewhere cannot keep its owner out (see `rmail_common::throttle`). It
/// signs nothing in by itself: the binding is never a session's.
const DEVICE_COOKIE: &str = "rmail_device";
const DEVICE_BINDING: &str = "known-device";
const DEVICE_TTL_SECS: u64 = 365 * 24 * 60 * 60;

fn device_token(headers: &HeaderMap) -> Option<&str> {
    websession::cookie_value(headers.get(header::COOKIE)?.to_str().ok()?, DEVICE_COOKIE)
}

pub(crate) fn too_many_attempts(remaining: Duration) -> Response {
    let seconds = remaining.as_secs().max(1);
    let wait = if seconds < 60 {
        format!("{seconds} seconds")
    } else {
        format!("{} minutes", seconds.div_ceil(60))
    };
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        format!("too many failed sign-in attempts; try again in {wait}"),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

async fn login(
    app: State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let state = app.0;
    let Ok(input) = serde_json::from_slice::<LoginRequest>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    // A name SASLprep rejects is empty here and fails the split below.
    let address = auth::saslprep(input.address.trim()).unwrap_or_default();
    let known_device = device_token(&headers).is_some_and(|token| {
        websession::verify(&state.session_secret, token).is_some_and(|device| {
            device.binding == DEVICE_BINDING && device.subject.eq_ignore_ascii_case(&address)
        })
    });
    let attempt = match state.throttle.begin(peer.ip(), &address).await {
        Ok(mut attempt) => attempt.admit_to_account(known_device).map(|()| attempt),
        Err(remaining) => Err(remaining),
    };
    let attempt = match attempt {
        Ok(attempt) => attempt,
        Err(remaining) => return too_many_attempts(remaining),
    };
    let reject = |attempt: Attempt<'_>| {
        attempt.fail();
        rmail_common::metrics::inc_auth_failures();
        (StatusCode::UNAUTHORIZED, "invalid login").into_response()
    };
    if split_address(&address).is_none() {
        auth::burn_password_verification(input.password).await;
        return reject(attempt);
    };
    let db_path = state.db_path.clone();
    let lookup = address.clone();
    let mailbox = match blocking(move || db::get_mailbox(&db_path, &lookup)).await {
        Ok(mailbox) => mailbox,
        // Not a wrong password, and not counted as one.
        Err(error) if is_busy(&error) => return busy::response(),
        Err(_) => None,
    };
    let Some((hash, mailbox)) = mailbox.and_then(|m| Some((m.password_hash.clone()?, m))) else {
        // Same cost as a real check so unknown accounts are not revealed.
        auth::burn_password_verification(input.password).await;
        return reject(attempt);
    };
    if !matches!(
        auth::verify_password_async(input.password, hash.clone()).await,
        Ok(true)
    ) {
        return reject(attempt);
    }
    // The stored address, whatever was typed: it names the directory.
    let address = mailbox.address.clone();
    let mut session = None;
    // With two-factor sign-in on, the password alone is not enough.
    if mailbox.two_factor.is_some() {
        let Some(code) = input.code.filter(|code| !code.trim().is_empty()) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "two_factor": true })),
            )
                .into_response();
        };
        // What can fail comes before the code, which passes only once.
        session = match session_response(&state, address.clone()).await {
            Ok(session) => Some(session),
            Err(error) => return internal_error(error),
        };
        let (db_path, account) = (state.db_path.clone(), address.clone());
        let passed = blocking(move || rmail_common::two_factor::verify(&db_path, &account, &code));
        match passed.await {
            Ok(true) => {}
            Err(error) if is_busy(&error) => return busy::response(),
            _ => return reject(attempt),
        }
    }
    attempt.succeed();
    if let Some((localpart, domain)) = split_address(&address) {
        let mail_root = state.mail_root.clone();
        let _ = blocking(move || imap_state::init_account(&mail_root, &domain, &localpart)).await;
    }
    let session = match session {
        Some(session) => session,
        None => match session_response(&state, address.clone()).await {
            Ok(session) => session,
            Err(error) => return internal_error(error),
        },
    };
    let credential = mailbox.session_credential().unwrap_or(hash);
    let binding = websession::credential_binding(&state.session_secret, &credential);
    let token = websession::sign(&state.session_secret, &address, &binding, SESSION_TTL_SECS);
    let device = websession::sign(
        &state.session_secret,
        &address,
        DEVICE_BINDING,
        DEVICE_TTL_SECS,
    );
    let device = websession::set_cookie(
        DEVICE_COOKIE,
        &device,
        DEVICE_TTL_SECS,
        state.secure_cookies,
        "Strict",
    );
    let response = with_cookie(
        Json(session),
        websession::set_cookie(
            SESSION_COOKIE,
            &token,
            SESSION_TTL_SECS,
            state.secure_cookies,
            "Strict",
        ),
    );
    with_cookie(response, device)
}

async fn logout(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    if let Some(token) = session_token(&headers)
        && let Some(session) = websession::verify(&state.session_secret, token)
    {
        state.revoked.revoke(token, session.expires_at);
    }
    with_cookie(
        StatusCode::NO_CONTENT,
        websession::set_cookie(SESSION_COOKIE, "", 0, state.secure_cookies, "Strict"),
    )
}

async fn session_info(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match session_response(&state, session.address).await {
        Ok(session) => Json(session).into_response(),
        Err(error) => internal_error(error),
    }
}

// ---------------------------------------------------------------------------
// Mailbox API

#[derive(Serialize, Deserialize)]
pub(crate) struct FolderResponse {
    pub name: String,
    pub special_use: Option<String>,
    pub messages: usize,
    pub unread: usize,
    /// The account that shared this folder with the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The user's RFC 4314 rights in a shared folder, e.g. `lrs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rights: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct MessageListItem {
    pub uid: u64,
    pub flags: Vec<String>,
    pub size: u64,
    pub internal_date: i64,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub snippet: String,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<organize::SuggestionView>,
    /// The user's labels whose keyword the message carries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<rmail_common::classifier_store::Label>,
    /// The conversation this is the newest message of, when the list is one of
    /// conversations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<conversations::Row>,
}

/// A page of a folder's messages, newest first.
#[derive(Serialize, Deserialize)]
pub(crate) struct MessagePage {
    /// The folder's UIDVALIDITY: UIDs only mean anything together with it.
    #[serde(default)]
    pub uidvalidity: u64,
    /// Messages in the folder, or matching the search; or conversations.
    pub total: usize,
    pub messages: Vec<MessageListItem>,
    /// Older messages are still being put into conversations.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sorting: bool,
}

#[derive(Serialize)]
struct MessageDetail {
    uidvalidity: u64,
    uid: u64,
    flags: Vec<String>,
    size: u64,
    internal_date: i64,
    from: String,
    to: String,
    cc: String,
    bcc: String,
    reply_to: String,
    message_id: String,
    in_reply_to: String,
    references: String,
    subject: String,
    date: String,
    attachments: Vec<Attachment>,
    labels: Vec<rmail_common::classifier_store::Label>,
    text_body: String,
    html_body: Option<String>,
    /// The HTML references remote images or styles, which are blocked unless
    /// the reader asks for them (`?remote_content=1`) to prevent tracking.
    has_remote_content: bool,
    /// The calendar invitation, cancellation or reply the message carries.
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation: Option<invitations::Invitation>,
    /// A booking request for a resource the user approves bookings of.
    #[serde(skip_serializing_if = "Option::is_none")]
    booking: Option<bookings::Booking>,
    /// How the message is signed or encrypted (`rmail_common::mime::
    /// protection`); the browser verifies or decrypts it.
    #[serde(skip_serializing_if = "Option::is_none")]
    protection: Option<&'static str>,
    /// Of a signed message all of the above is what the signature covers,
    /// and this the SHA-256 of that: only when the browser has checked the
    /// same bytes does the signature say anything about what is shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_digest: Option<String>,
    /// The signed lines with their signature, when both are in the text.
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_block: Option<String>,
    /// What the message holds that no signature covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    beside: Option<Beside>,
    /// How a draft is to be protected when it is sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    draft_protection: Option<draft_choices::DraftProtection>,
    /// A draft that is, or may be, to be encrypted: the AI actions refuse it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    kept_from_ai: bool,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    q: String,
    /// `1`: rank the folder's messages by closeness in meaning to `q`
    /// (the user's search index) instead of matching words.
    #[serde(default)]
    semantic: Option<String>,
    /// `1`: list conversations. A search finds messages all the same.
    #[serde(default)]
    conversations: Option<String>,
}

/// Most messages a search by meaning lists.
const MAX_SEMANTIC_RESULTS: usize = 50;

/// The folder's messages closest in meaning to `query`, best first, as
/// (uidvalidity, uid, score): from the classifier daemon and the user's
/// search index. Only the user's own folders have one.
/// Related messages shown under an open message, at most...
const MAX_RELATED: usize = 5;
/// ...and at least this close in meaning (cosine; vectors are normalized).
const MIN_RELATED_SCORE: f32 = 0.5;

/// A message close in meaning to an open one.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct RelatedMessage {
    pub folder: String,
    pub uid: u64,
    pub from: String,
    pub subject: String,
    pub internal_date: i64,
}

/// The messages in any of the user's own folders closest in meaning to
/// one, from the vectors search by meaning already keeps (nothing is sent
/// to a model). Empty when search by meaning is off or the message is not
/// indexed yet.
async fn related_messages(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, u64)>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || -> Result<Vec<RelatedMessage>> {
        let location = locate(&state, &session, &folder)?;
        if location.is_shared() {
            return Ok(Vec::new());
        }
        let Some(conn) = rmail_common::classifier_store::open_existing(
            &state.mail_root,
            &session.domain,
            &session.localpart,
        )?
        else {
            return Ok(Vec::new());
        };
        if !rmail_common::classifier_store::prefs(&conn)?.search_enabled {
            return Ok(Vec::new());
        }
        let info = folder_view::folder(
            &state.mail_root,
            &session.domain,
            &session.localpart,
            &location.folder,
        )?;
        let Some((model, wanted)) = rmail_common::classifier_store::search_vector(
            &conn,
            &location.folder,
            info.uidvalidity,
            uid,
        )?
        else {
            return Ok(Vec::new());
        };
        // A few spare candidates, for messages deleted since indexing.
        let scored = rmail_common::classifier_store::best_search_matches(
            &conn,
            &model,
            MAX_RELATED * 4,
            |f, _, u, vector| {
                if f == location.folder && u == uid {
                    return None;
                }
                let score = vector.iter().zip(&wanted).map(|(a, b)| a * b).sum::<f32>();
                (score >= MIN_RELATED_SCORE).then_some(score)
            },
        )?;
        // Only messages still there (the index may lag behind deletions).
        let mut found = Vec::new();
        for (_, name, validity, u) in scored {
            if found.len() == MAX_RELATED {
                break;
            }
            let found_now = folder_view::message_by_uid(
                &state.mail_root,
                &session.domain,
                &session.localpart,
                &name,
                u,
            );
            let Some((current, Some(message))) = busy::optional(found_now)? else {
                continue;
            };
            if current.uidvalidity != validity {
                continue;
            }
            let Ok(raw) = rmail_common::maildir::read_message_file(&message.path) else {
                continue;
            };
            let parsed = parse_message(&raw);
            found.push(RelatedMessage {
                folder: name,
                uid: u,
                from: parsed.from,
                subject: parsed.subject,
                internal_date: message.internaldate,
            });
        }
        Ok(found)
    })
    .await;
    match result {
        Ok(found) => Json(serde_json::json!({ "messages": found })).into_response(),
        Err(error) => busy::or(error, |_| StatusCode::NOT_FOUND),
    }
}

async fn semantic_ranking(
    state: &Shared,
    session: &Session,
    folder: &str,
    query: &str,
) -> Result<Vec<(u64, u64, f64)>, (StatusCode, String)> {
    let checked = {
        let (state, session, folder) = (state.clone(), session.clone(), folder.to_string());
        blocking(move || {
            let location = locate(&state, &session, &folder)?;
            let conn = rmail_common::classifier_store::open_existing(
                &state.mail_root,
                &session.domain,
                &session.localpart,
            )?;
            let prefs = match &conn {
                Some(conn) => rmail_common::classifier_store::prefs(conn)?,
                None => Default::default(),
            };
            let (running, models) = organize::server_settings(&state.db_path)?;
            Ok((location, prefs, models, running))
        })
        .await
    };
    let (location, prefs, models, running) = checked.map_err(|error| match is_busy(&error) {
        true => (StatusCode::SERVICE_UNAVAILABLE, busy::MESSAGE.to_string()),
        false => (StatusCode::NOT_FOUND, format!("{error:#}")),
    })?;
    if location.is_shared() {
        return Err((
            StatusCode::CONFLICT,
            "search by meaning works in your own folders".into(),
        ));
    }
    if !running || !prefs.search_enabled || !models.embed_configured {
        return Err((
            StatusCode::CONFLICT,
            "search by meaning is not turned on".into(),
        ));
    }
    if let Some(provider) = models.embed_cloud
        && !prefs.allows_cloud(&[provider])
    {
        return Err((StatusCode::FORBIDDEN, format!("consent:{provider}")));
    }
    let socket = rmail_common::classifier_control::socket_path(&state.mail_root);
    let request = rmail_common::classifier_control::Request::Search {
        domain: session.domain.clone(),
        localpart: session.localpart.clone(),
        folder: location.folder.clone(),
        query: query.chars().take(500).collect(),
        limit: MAX_SEMANTIC_RESULTS,
    };
    let reply = rmail_common::classifier_control::call(
        &socket,
        &request,
        std::time::Duration::from_secs(30),
    )
    .await
    .map_err(|error| (StatusCode::BAD_GATEWAY, format!("{error:#}")))?;
    let results = reply["results"].as_array().cloned().unwrap_or_default();
    Ok(results
        .iter()
        .filter_map(|r| {
            Some((
                r["uidvalidity"].as_u64()?,
                r["uid"].as_u64()?,
                r["score"].as_f64().unwrap_or(0.0),
            ))
        })
        .collect())
}

fn default_limit() -> usize {
    50
}

#[derive(Deserialize)]
struct DetailQuery {
    #[serde(default)]
    remote_content: Option<String>,
    #[serde(default)]
    inline: Option<String>,
}

#[derive(Deserialize)]
struct PatchMessage {
    /// As in [`BulkRequest`].
    #[serde(default)]
    uidvalidity: Option<u64>,
    seen: Option<bool>,
    /// Keywords (labels) to add (`true`) or remove (`false`). System flags
    /// and `$` keywords are not accepted.
    #[serde(default)]
    keywords: std::collections::BTreeMap<String, bool>,
}

/// A user keyword: a non-empty IMAP atom that is not a system flag or a
/// reserved `$` keyword.
pub(crate) fn is_user_keyword(keyword: &str) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 100
        && !keyword.starts_with(['\\', '$'])
        && keyword
            .chars()
            .all(|c| c.is_ascii_graphic() && !"(){%*\"\\]".contains(c))
}

#[derive(Deserialize)]
struct BulkRequest {
    action: String,
    uids: Vec<u64>,
    /// The UIDVALIDITY the UIDs were listed under. When the folder has been
    /// replaced since, they name other messages and the request is refused.
    #[serde(default)]
    uidvalidity: Option<u64>,
    /// Folder for `move`.
    #[serde(default)]
    target: Option<String>,
}

impl BulkRequest {
    /// The messages meant, in the stored `folder` the request names.
    fn listed<'a>(&'a self, folder: &'a str) -> Listed<'a> {
        Listed {
            mailbox: folder,
            uidvalidity: self.uidvalidity,
            uids: &self.uids,
        }
    }
}

/// What a bulk archive, delete, junk or move did.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
struct BulkMoved {
    /// The requested messages that were there and are gone from the folder.
    done: Vec<u64>,
    /// Where they are now, for undo. `None` when they cannot be brought back:
    /// deleted for good, or in the Trash of the account that shares the folder.
    moved_to: Option<MovedTo>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct MovedTo {
    folder: String,
    uidvalidity: u64,
    /// The messages' UIDs there, in the order of `done`.
    uids: Vec<u64>,
}

/// A bulk action's result, `None` for flag changes, or why it was not
/// carried out.
type BulkOutcome = std::result::Result<Option<BulkMoved>, &'static str>;

/// Most messages one bulk request may touch.
const MAX_BULK: usize = 1000;

async fn folders(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let mut folders = imap_state::list_folder_summaries(
            &state.mail_root,
            &session.domain,
            &session.localpart,
        )?
        .into_iter()
        .filter(|summary| {
            !summary
                .folder
                .name
                .starts_with(OTHER_USERS.trim_end_matches('/'))
                // Notes have their own view.
                && !crate::notes::is_notes_folder(&summary.folder.name)
        })
        .map(|summary| FolderResponse {
            name: summary.folder.name,
            special_use: summary.folder.special_use,
            messages: summary.messages,
            unread: summary.unseen,
            owner: None,
            rights: None,
        })
        .collect::<Vec<_>>();
        for shared in acl::shared_mailboxes(&state.mail_root, &state.db_path, &session.address)? {
            if !shared.rights.contains(Rights::READ) {
                continue;
            }
            let Some(summary) = imap_state::folder_summary(
                &state.mail_root,
                &shared.domain,
                &shared.localpart,
                &shared.folder.name,
            )?
            else {
                continue;
            };
            folders.push(FolderResponse {
                name: format!("{OTHER_USERS}{}/{}", shared.owner, shared.folder.name),
                special_use: None,
                messages: summary.messages,
                unread: summary.unseen,
                owner: Some(shared.owner),
                rights: Some(shared.rights.to_string()),
            });
        }
        Ok(folders)
    })
    .await;
    match result {
        Ok(folders) => Json(folders).into_response(),
        Err(error) => internal_error(error),
    }
}

/// Sharing presets offered by webmail, as RFC 4314 rights.
const SHARING_PRESETS: &[(&str, &str)] = &[("read", "lr"), ("edit", "lrswite")];

#[derive(Serialize)]
struct Grant {
    address: String,
    rights: String,
    /// The preset the rights match, if any.
    access: Option<&'static str>,
}

#[derive(Deserialize)]
struct SharingChange {
    address: String,
    /// `read`, `edit` or `none` (stop sharing).
    access: String,
}

/// Who the user's own folder is shared with.
async fn folder_sharing(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let Some(id) = own_folder_id(&state, &session, &folder)? else {
            return Ok(None);
        };
        let grants = acl::entries(&state.db_path, &session.address, &id)?
            .into_iter()
            .map(|(address, rights)| {
                let rights = rights.to_string();
                let access = SHARING_PRESETS
                    .iter()
                    .find(|(_, preset)| {
                        Rights::parse(preset).is_ok_and(|preset| preset.to_string() == rights)
                    })
                    .map(|(name, _)| *name);
                Grant {
                    address,
                    rights,
                    access,
                }
            })
            .collect::<Vec<_>>();
        Ok(Some(grants))
    })
    .await;
    match result {
        Ok(Some(grants)) => Json(grants).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => internal_error(error),
    }
}

/// Share the user's own folder with another account, change its access or
/// stop sharing it.
async fn change_folder_sharing(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<SharingChange>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    let rights = match input.access.as_str() {
        "none" => Rights::NONE,
        access => match SHARING_PRESETS.iter().find(|(name, _)| *name == access) {
            Some((_, rights)) => Rights::parse(rights).expect("presets are valid"),
            None => return (StatusCode::BAD_REQUEST, "unknown access").into_response(),
        },
    };
    let result = blocking(move || {
        let Some(id) = own_folder_id(&state, &session, &folder)? else {
            return Ok(Err(StatusCode::NOT_FOUND.into_response()));
        };
        Ok(
            match acl::set_rights(
                &state.db_path,
                &session.address,
                &id,
                input.address.trim(),
                rights,
            ) {
                Ok(()) => Ok(()),
                Err(error) => Err(busy::or(error, |error| {
                    (StatusCode::UNPROCESSABLE_ENTITY, format!("{error:#}"))
                })),
            },
        )
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(response)) => response,
        Err(error) => internal_error(error),
    }
}

/// The MAILBOXID of the user's own folder `name`.
fn own_folder_id(state: &AppState, session: &Session, name: &str) -> Result<Option<String>> {
    let name = stored_folder(&state.mail_root, &session.domain, &session.localpart, name);
    let Some(name) = busy::optional(name)? else {
        return Ok(None);
    };
    Ok(
        imap_state::find_folder(&state.mail_root, &session.domain, &session.localpart, &name)?
            .map(|folder| folder.mailbox_id),
    )
}

/// Whether `parsed` matches a webmail search (`needle` is lowercase): the
/// text the index stores for [`search_index::Field::Decoded`].
pub(crate) fn searchable(parsed: &rmail_common::mime::ParsedMessage, needle: &str) -> bool {
    format!(
        "{} {} {} {} {}",
        parsed.from, parsed.to, parsed.cc, parsed.subject, parsed.text_body
    )
    .to_lowercase()
    .contains(needle)
}

/// Messages indexed per search before the rest are scanned.
const INDEX_BUDGET: usize = 1000;

/// The messages among `uids` that are still in the folder: none when it was
/// deleted or renamed since `info` was read, even if there is another of its
/// name now.
fn still_there(
    mail_root: &std::path::Path,
    domain: &str,
    localpart: &str,
    info: &imap_state::Folder,
    uids: &[u64],
) -> Result<Vec<imap_state::Message>> {
    match folder_view::messages_by_uid(mail_root, domain, localpart, &info.name, uids) {
        Ok((now, found)) if now.uidvalidity == info.uidvalidity => Ok(found),
        Ok(_) => Ok(Vec::new()),
        Err(error) if error.is::<imap_state::FolderMissing>() => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// Full-text index answers for `needle` in this folder, or `None` to scan (the
/// needle is too short for the index, or the index failed: it is only a cache).
pub(crate) fn decoded_hits(
    mail_root: &std::path::Path,
    domain: &str,
    localpart: &str,
    info: &imap_state::Folder,
    uids: &[u64],
    needle: &str,
) -> Option<rmail_common::search_index::Hits> {
    use rmail_common::search_index::{Field, SearchIndex, usable_needle};
    if !usable_needle(Field::Decoded, needle) {
        return None;
    }
    let result = (|| -> anyhow::Result<_> {
        let index = SearchIndex::open(mail_root, domain, localpart)?;
        let paths = |missing: &[u64]| {
            let found = still_there(mail_root, domain, localpart, info, missing)?;
            Ok(found.into_iter().map(|m| (m.uid, m.path)).collect())
        };
        index.sync_uids(&info.name, info.uidvalidity, uids, INDEX_BUDGET, paths)?;
        index.query(&info.name, info.uidvalidity, Field::Decoded, needle)
    })();
    match result {
        Ok(hits) => hits,
        Err(error) => {
            webmail_log!("warn", "search_index_unavailable", { "error": format!("{error:#}") });
            None
        }
    }
}

/// The UIDs among `uids`, in their order, of the messages a webmail search for
/// `needle` finds. Indexed messages are matched without reading them.
fn search_words(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    info: &imap_state::Folder,
    mut uids: Vec<u64>,
    needle: &str,
) -> Result<Vec<u64>> {
    let hits = decoded_hits(root, domain, local, info, &uids, needle).unwrap_or_default();
    let scan: Vec<u64> = uids
        .iter()
        .filter(|uid| !hits.covered.contains(uid))
        .copied()
        .collect();
    let mut found = hits.hits;
    for some in scan.chunks(500) {
        for message in still_there(root, domain, local, info, some)? {
            if rmail_common::maildir::read_message_file(&message.path)
                .is_ok_and(|raw| searchable(&parse_message(&raw), needle))
            {
                found.insert(message.uid);
            }
        }
    }
    uids.retain(|uid| found.contains(uid));
    Ok(uids)
}

async fn message_list(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
    Query(query): Query<ListQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let needle = query.q.trim().to_lowercase();
    let limit = query.limit.clamp(1, 200);
    let ranking = if query.semantic.as_deref() == Some("1") && !needle.is_empty() {
        match semantic_ranking(&state, &session, &folder, query.q.trim()).await {
            Ok(ranking) => Some(ranking),
            Err((status, message)) => return (status, message).into_response(),
        }
    } else {
        None
    };
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        let folder = location.folder.clone();
        let (root, domain, local) = (&state.mail_root, &location.domain, &location.localpart);
        let read = |message: imap_state::Message| {
            rmail_common::maildir::read_message_file(&message.path)
                .ok()
                .map(|raw| (message, parse_message(&unseal(&raw).message)))
        };
        let mut groups = conversations::Groups::default();
        // Whatever is asked for, only the requested page is read from disk.
        let (info, total, page) = if let Some(ranking) = ranking {
            // Closest first, as the index ranked them.
            let uids = ranking.iter().map(|(_, uid, _)| *uid).collect::<Vec<_>>();
            let (info, found) = folder_view::messages_by_uid(root, domain, local, &folder, &uids)?;
            let mut by_uid: std::collections::HashMap<u64, imap_state::Message> =
                found.into_iter().map(|m| (m.uid, m)).collect();
            let current: Vec<_> = ranking
                .into_iter()
                .filter(|(validity, _, _)| *validity == info.uidvalidity)
                .filter_map(|(_, uid, score)| by_uid.remove(&uid).map(|m| (m, score)))
                .collect();
            // What is reasonably close to the best match still here (the
            // index may hold messages deleted since its last cycle).
            let best = current.first().map(|(_, score)| *score).unwrap_or(0.0);
            let ranked: Vec<_> = current
                .into_iter()
                .filter(|(_, score)| best <= 0.0 || *score >= best * 0.5)
                .map(|(message, _)| message)
                .collect();
            let total = ranked.len();
            let page = ranked.into_iter().skip(query.offset).take(limit).collect();
            (info, total, page)
        } else if needle.is_empty()
            && query.conversations.as_deref() == Some("1")
            && conversations::possible(&folder)
        {
            let (info, total, page);
            (info, total, page, groups) =
                conversations::page(&state.mail_root, &location, query.offset, limit)?;
            (info, total, page)
        } else if needle.is_empty() {
            let (info, page) =
                folder_view::newest_messages(root, domain, local, &folder, query.offset, limit)?;
            (info, page.total, page.messages)
        } else {
            let (info, uids) = folder_view::newest_uids(root, domain, local, &folder)?;
            let matching = search_words(root, domain, local, &info, uids, &needle)?;
            let start = query.offset.min(matching.len());
            let end = start.saturating_add(limit).min(matching.len());
            let page = still_there(root, domain, local, &info, &matching[start..end])?;
            (info, matching.len(), page)
        };
        let page: Vec<_> = page.into_iter().filter_map(read).collect();
        let inbox = (info.name == "INBOX" && !location.is_shared()).then_some(info.uidvalidity);
        let organize::Decoration {
            labels,
            mut suggestions,
        } = organize::decoration(&state.mail_root, &session.domain, &session.localpart, inbox);
        let messages = page
            .into_iter()
            .map(|(message, parsed)| {
                let group = groups.of.remove(&message.uid);
                let flags = group.as_ref().map_or(message.flags, conversations::flags);
                let attached = group.as_ref().is_some_and(|group| group.has_attachment);
                MessageListItem {
                    uid: message.uid,
                    labels: labels_for(&labels, &flags),
                    flags,
                    size: message.size,
                    internal_date: message.internaldate,
                    from: parsed.from,
                    to: parsed.to,
                    subject: parsed.subject,
                    snippet: snippet(&parsed.text_body),
                    has_attachments: attached || parsed.attachments.iter().any(|a| !a.inline),
                    suggestion: suggestions.remove(&message.uid),
                    conversation: group.map(conversations::Row::from),
                }
            })
            .collect();
        Ok(MessagePage {
            uidvalidity: info.uidvalidity,
            total,
            messages,
            sorting: groups.sorting,
        })
    })
    .await;
    match result {
        Ok(page) => Json(page).into_response(),
        Err(error) => busy::or(error, |_| StatusCode::NOT_FOUND),
    }
}

/// The account's stored name for the folder a request names, so storage is
/// only ever reached with names from the account's own folder list.
pub(crate) fn stored_folder(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    requested: &str,
) -> Result<String> {
    imap_state::list_folders(root, domain, local)?
        .into_iter()
        .find(|folder| {
            folder.name == requested
                || (folder.name == "INBOX" && requested.eq_ignore_ascii_case("INBOX"))
        })
        .map(|folder| folder.name)
        .ok_or_else(|| anyhow::anyhow!("no such folder"))
}

/// Where a folder named by a request is stored, and the user's rights there.
pub(crate) struct Location {
    pub domain: String,
    pub localpart: String,
    pub folder: String,
    pub rights: Rights,
    /// The folder belongs to another account. A grant may hold every right,
    /// so this cannot be told from `rights`.
    pub shared: bool,
}

impl Location {
    pub(crate) fn is_shared(&self) -> bool {
        self.shared
    }
}

/// The prefix of folders other accounts share with the user, as in IMAP.
pub(crate) const OTHER_USERS: &str = "Other Users/";

/// Locate a folder of the user's own, or one shared with them that they
/// may read, named `Other Users/<owner>/<folder>`. Shared folders come from
/// the owner's grants, never from the request alone.
pub(crate) fn locate(state: &AppState, session: &Session, requested: &str) -> Result<Location> {
    if let Some((owner, name)) = requested
        .strip_prefix(OTHER_USERS)
        .and_then(|rest| rest.split_once('/'))
    {
        let shared = acl::find_shared(
            &state.mail_root,
            &state.db_path,
            &session.address,
            owner,
            name,
        )?
        .filter(|shared| shared.rights.contains(Rights::READ))
        .ok_or_else(|| anyhow::anyhow!("no such folder"))?;
        return Ok(Location {
            domain: shared.domain,
            localpart: shared.localpart,
            folder: shared.folder.name,
            rights: shared.rights,
            shared: true,
        });
    }
    Ok(Location {
        domain: session.domain.clone(),
        localpart: session.localpart.clone(),
        folder: stored_folder(
            &state.mail_root,
            &session.domain,
            &session.localpart,
            requested,
        )?,
        rights: Rights::ALL,
        shared: false,
    })
}

/// Bulk actions in a shared folder: flags as the rights allow, and delete
/// (into the owner's Trash) with the delete and expunge rights. Messages
/// are not moved between accounts here, so a delete cannot be undone from
/// webmail: the user has no way into the owner's Trash.
fn bulk_shared(
    root: &std::path::Path,
    location: &Location,
    input: &BulkRequest,
) -> Result<BulkOutcome> {
    let needed = match input.action.as_str() {
        "mark_read" | "mark_unread" => Rights::SEEN,
        "flag" | "unflag" => Rights::WRITE,
        "delete" => Rights::DELETE_MESSAGES.union(Rights::EXPUNGE),
        _ => return Ok(Err("not possible in a shared folder")),
    };
    if !location.rights.contains(needed) {
        return Ok(Err("not allowed in this shared folder"));
    }
    let (domain, local, folder) = (&location.domain, &location.localpart, &location.folder);
    if input.action == "delete" {
        let moved = delete_or_trash(root, domain, local, input.listed(folder))?;
        return Ok(Ok(Some(BulkMoved {
            moved_to: None,
            ..moved
        })));
    }
    set_flags(root, domain, local, folder, input)?;
    Ok(Ok(None))
}

/// The flag change of a `mark_read`, `mark_unread`, `flag` or `unflag`.
fn set_flags(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    folder: &str,
    input: &BulkRequest,
) -> Result<()> {
    let (flag, present) = match input.action.as_str() {
        "mark_read" => ("\\Seen", true),
        "mark_unread" => ("\\Seen", false),
        "flag" => ("\\Flagged", true),
        "unflag" => ("\\Flagged", false),
        other => anyhow::bail!("not a flag change: {other}"),
    };
    let listed = input.listed(folder);
    imap_state::change_flags(root, domain, local, listed, &[(flag, present)])?;
    Ok(())
}

/// Delete for good in Trash, and move to Trash anywhere else.
fn delete_or_trash(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    listed: Listed<'_>,
) -> Result<BulkMoved> {
    if listed.mailbox.eq_ignore_ascii_case("Trash") {
        return Ok(BulkMoved {
            done: imap_state::delete_messages(root, domain, local, listed)?,
            moved_to: None,
        });
    }
    transfer(root, domain, local, listed, "Trash")
}

/// Move messages within an account, all or none; UIDs that are gone already
/// are left out of the result.
fn transfer(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    listed: Listed<'_>,
    target: &str,
) -> Result<BulkMoved> {
    // Moving a folder's messages onto itself changes nothing.
    let moved = if listed.mailbox == target {
        Vec::new()
    } else {
        imap_state::transfer_messages(root, domain, local, listed, target, true)?
    };
    let (done, new_uids) = moved.into_iter().unzip();
    let target = imap_state::find_folder(root, domain, local, target)?
        .ok_or_else(|| anyhow::anyhow!("no such folder"))?;
    Ok(BulkMoved {
        done,
        moved_to: Some(MovedTo {
            folder: target.name,
            uidvalidity: target.uidvalidity,
            uids: new_uids,
        }),
    })
}

/// The labels among `labels` whose keyword is in `flags`.
fn labels_for(
    labels: &[rmail_common::classifier_store::Label],
    flags: &[String],
) -> Vec<rmail_common::classifier_store::Label> {
    labels
        .iter()
        .filter(|label| {
            flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case(&label.keyword))
        })
        .cloned()
        .collect()
}

async fn message_detail(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, String)>,
    Query(query): Query<DetailQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(uid) = uid.parse::<u64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let allow_remote = query.remote_content.as_deref() == Some("1");
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        let folder = location.folder.clone();
        let (info, message) = folder_view::message_by_uid(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &folder,
            uid,
        )?;
        let message = message.ok_or_else(|| anyhow::anyhow!("no such message"))?;
        let bytes = rmail_common::maildir::read_message_file(&message.path)?;
        let protection = rmail_common::mime::protection(&bytes);
        let unsealed = unseal(&bytes);
        let content = &unsealed.message;
        let invitation = invitation_card(&state, &session, content, !location.shared);
        let booking = if location.shared {
            None
        } else {
            bookings::card(&state, &session, content)
        };
        let parsed = parse_message(content);
        let html = display_html(content, &parsed);
        let decoration =
            organize::decoration(&state.mail_root, &session.domain, &session.localpart, None);
        let labels = labels_for(&decoration.labels, &message.flags);
        let is_draft = info.special_use.as_deref() == Some("\\Drafts") && !location.shared;
        let draft_protection = if is_draft {
            let drafts = draft_choices::Drafts {
                root: &state.mail_root,
                domain: &session.domain,
                local: &session.localpart,
                folder: &folder,
            };
            let of_draft = draft_choices::of_draft(drafts, uid, &bytes)?;
            if of_draft.is_some() {
                // Reading does not wait for whoever is writing.
                let (state, session) = (state.clone(), session.clone());
                let (folder, bytes) = (folder.clone(), bytes.clone());
                tokio::task::spawn_blocking(move || {
                    let drafts = draft_choices::Drafts {
                        root: &state.mail_root,
                        domain: &session.domain,
                        local: &session.localpart,
                        folder: &folder,
                    };
                    draft_choices::settle(drafts, uid, &bytes)
                });
            }
            of_draft
        } else {
            draft_choices::said_in(&bytes)
        };
        let kept_from_ai = !location.shared && {
            let drafts = draft_choices::Drafts {
                root: &state.mail_root,
                domain: &session.domain,
                local: &session.localpart,
                folder: &folder,
            };
            draft_choices::is_kept_from_ai(drafts, &info, &message, &bytes)?
        };
        Ok(MessageDetail {
            uidvalidity: info.uidvalidity,
            uid: message.uid,
            flags: message.flags,
            size: message.size,
            internal_date: message.internaldate,
            from: parsed.from,
            to: parsed.to,
            cc: parsed.cc,
            bcc: parsed.bcc,
            reply_to: parsed.reply_to,
            message_id: parsed.message_id,
            in_reply_to: parsed.in_reply_to,
            references: parsed.references,
            subject: parsed.subject,
            date: parsed.date,
            attachments: parsed.attachments,
            labels,
            text_body: parsed.text_body,
            invitation,
            booking,
            protection,
            beside: unsealed.beside(),
            draft_protection,
            kept_from_ai,
            signed_digest: unsealed.digest,
            signed_block: unsealed.block,
            has_remote_content: parsed.html_body.as_deref().is_some_and(has_remote_content),
            html_body: html.map(|html| sanitize_email_html(&html, allow_remote)),
        })
    })
    .await;
    match result {
        Ok(detail) => Json(detail).into_response(),
        Err(error) => busy::or(error, |_| StatusCode::NOT_FOUND),
    }
}

/// The invitation card for a message, judged against the signed-in user's
/// calendars. Failures only lose the card.
fn invitation_card(
    state: &AppState,
    session: &Session,
    message: &[u8],
    can_act: bool,
) -> Option<invitations::Invitation> {
    const NEEDLE: &[u8] = b"text/calendar";
    if !message
        .windows(NEEDLE.len())
        .any(|window| window.eq_ignore_ascii_case(NEEDLE))
    {
        return None;
    }
    let conn =
        rmail_common::jmap::store::open(&state.mail_root, &session.domain, &session.localpart)
            .ok()?;
    let own = db::calendar_addresses(&state.db_path, &session.address).ok()?;
    invitations::invitation(message, &conn, &own, can_act)
}

#[derive(Deserialize)]
struct InvitationAction {
    /// `accepted`, `tentative`, `declined`, `counter`, `cancel`, `apply`,
    /// `accept_counter` or `decline_counter`.
    action: String,
    /// The times proposed with `counter`.
    #[serde(default)]
    proposal: Option<invitations::Proposal>,
}

/// Answer the invitation in a message, mark a cancellation or apply a
/// reply; the updated card comes back.
async fn answer_invitation(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(uid) = uid.parse::<u64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(input) = serde_json::from_slice::<InvitationAction>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        if location.shared {
            return Ok(Err((
                StatusCode::FORBIDDEN,
                invitations::Refused::NotAllowed,
            )));
        }
        let (_, message) = folder_view::message_by_uid(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &location.folder,
            uid,
        )?;
        let Some(message) = message else {
            return Ok(Err((
                StatusCode::NOT_FOUND,
                invitations::Refused::NotAnInvitation,
            )));
        };
        let bytes = rmail_common::maildir::read_message_file(&message.path)?;
        let user = crate::jmap::User {
            address: session.address.clone(),
            domain: session.domain.clone(),
            localpart: session.localpart.clone(),
        };
        let unsealed = unseal(&bytes);
        let state_for_card = state.clone();
        Ok(
            match invitations::act(
                state,
                user,
                &unsealed.message,
                &input.action,
                input.proposal,
            )? {
                Ok(()) => Ok(invitation_card(
                    &state_for_card,
                    &session,
                    &unsealed.message,
                    true,
                )),
                Err(refused) => Err((StatusCode::CONFLICT, refused)),
            },
        )
    })
    .await;
    match result {
        Ok(Ok(card)) => Json(serde_json::json!({ "invitation": card })).into_response(),
        Ok(Err((status, refused))) => (
            status,
            Json(serde_json::json!({ "error": refused.message() })),
        )
            .into_response(),
        Err(error) => internal_error(error),
    }
}

async fn patch_message(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(uid) = uid.parse::<u64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(input) = serde_json::from_slice::<PatchMessage>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    if input.keywords.len() > 50 || !input.keywords.keys().all(|k| is_user_keyword(k)) {
        return (StatusCode::BAD_REQUEST, "invalid keyword").into_response();
    }
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        if (input.seen.is_some() && !location.rights.contains(Rights::SEEN))
            || (!input.keywords.is_empty() && !location.rights.contains(Rights::WRITE))
        {
            return Ok(Some(StatusCode::FORBIDDEN));
        }
        let mut changes: Vec<(&str, bool)> = input
            .keywords
            .iter()
            .map(|(keyword, present)| (keyword.as_str(), *present))
            .collect();
        changes.extend(input.seen.map(|seen| ("\\Seen", seen)));
        let listed = Listed {
            mailbox: &location.folder,
            uidvalidity: input.uidvalidity,
            uids: &[uid],
        };
        let found = imap_state::change_flags(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            listed,
            &changes,
        )?;
        if found.is_empty() {
            return Ok(Some(StatusCode::NOT_FOUND));
        }
        Ok(None)
    })
    .await;
    match result {
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Ok(Some(status)) => status.into_response(),
        Err(error) => internal_error(error),
    }
}

async fn bulk(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<BulkRequest>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    if !matches!(
        input.action.as_str(),
        "mark_read" | "mark_unread" | "flag" | "unflag" | "archive" | "delete" | "junk" | "move"
    ) {
        return (StatusCode::BAD_REQUEST, "unknown action").into_response();
    }
    if input.uids.len() > MAX_BULK {
        return (StatusCode::BAD_REQUEST, "too many messages").into_response();
    }
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        let folder = location.folder.clone();
        if location.is_shared() {
            return bulk_shared(&state.mail_root, &location, &input);
        }
        let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
        // Destinations come from the account's folder list, never the request.
        let folders = imap_state::list_folders(root, domain, local)?;
        let special = |attribute: &str, fallback: &str| {
            folders
                .iter()
                .find(|f| f.special_use.as_deref() == Some(attribute))
                .or_else(|| {
                    folders
                        .iter()
                        .find(|f| f.name.eq_ignore_ascii_case(fallback))
                })
                .map(|f| f.name.clone())
        };
        let destination = match input.action.as_str() {
            "archive" => {
                Some(special("\\Archive", "Archive").unwrap_or_else(|| "Archive".to_string()))
            }
            "junk" => Some(special("\\Junk", "Junk").unwrap_or_else(|| "Junk".to_string())),
            "move" => {
                let Some(found) = input
                    .target
                    .as_deref()
                    .and_then(|target| folders.iter().find(|f| f.name == target))
                else {
                    return Ok(Err("no such folder"));
                };
                Some(found.name.clone())
            }
            _ => None,
        };
        let moved = if let Some(target) = &destination {
            if !folders.iter().any(|f| &f.name == target) {
                imap_state::create_folder(root, domain, local, target)?;
            }
            let listed = input.listed(&folder);
            Some(transfer(root, domain, local, listed, target)?)
        } else if input.action == "delete" {
            let listed = input.listed(&folder);
            Some(delete_or_trash(root, domain, local, listed)?)
        } else {
            None
        };
        if let Some(moved) = moved {
            if special("\\Drafts", "Drafts").as_deref() == Some(&folder[..]) {
                // Gone by the user's hand, not changed by another program.
                let drafts = draft_choices::Drafts {
                    root,
                    domain,
                    local,
                    folder: &folder,
                };
                let _ = draft_choices::forget_deleted(drafts, input.uidvalidity, &moved.done);
            }
            if let Some(there) = &moved.moved_to
                && special("\\Drafts", "Drafts").as_deref() == Some(&there.folder[..])
            {
                let drafts = draft_choices::Drafts {
                    root,
                    domain,
                    local,
                    folder: &there.folder,
                };
                let _ = draft_choices::remember_moved(drafts, &there.uids);
            }
            return Ok(Ok(Some(moved)));
        }
        set_flags(root, domain, local, &folder, &input)?;
        Ok(Ok(None))
    })
    .await;
    match result {
        Ok(Ok(Some(moved))) => Json(moved).into_response(),
        Ok(Ok(None)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(message)) => (StatusCode::UNPROCESSABLE_ENTITY, message).into_response(),
        Err(error) => internal_error(error),
    }
}

/// Serve attachment `index`. Only images that browsers render safely are
/// shown inline (`?inline=1`); everything else downloads, under a sandbox
/// policy, so an attachment can never run in this origin.
async fn attachment(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid, index)): Path<(String, String, String)>,
    Query(query): Query<DetailQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let (Ok(uid), Ok(index)) = (uid.parse::<u64>(), index.parse::<usize>()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let inline_requested = query.inline.as_deref() == Some("1");
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        let folder = location.folder.clone();
        let (_, message) = folder_view::message_by_uid(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &folder,
            uid,
        )?;
        let message = message.ok_or_else(|| anyhow::anyhow!("no such message"))?;
        unseal(&rmail_common::maildir::read_message_file(&message.path)?)
            .attachment(index)
            .ok_or_else(|| anyhow::anyhow!("no such attachment"))
    })
    .await;
    let (meta, bytes) = match result {
        Ok(found) => found,
        Err(error) => return busy::or(error, |_| StatusCode::NOT_FOUND),
    };
    let previewable = matches!(
        meta.content_type.as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    );
    let inline = inline_requested && previewable;
    let content_type = if previewable {
        meta.content_type.as_str()
    } else {
        "application/octet-stream"
    };
    let disposition = format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        if inline { "inline" } else { "attachment" },
        meta.filename
            .replace(['"', '\\'], "_")
            .chars()
            .filter(char::is_ascii)
            .collect::<String>(),
        percent_encode(&meta.filename)
    );
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'; img-src 'self'"),
    );
    response
}

/// The message as stored, headers included: as text to show
/// (`text/plain`, sandboxed) or, with `?download=1`, as an `.eml` file.
async fn raw_message(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, String)>,
    Query(query): Query<RawQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(uid) = uid.parse::<u64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let result = blocking(move || {
        let location = locate(&state, &session, &folder)?;
        let folder = location.folder.clone();
        let (_, message) = folder_view::message_by_uid(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &folder,
            uid,
        )?;
        let message = message.ok_or_else(|| anyhow::anyhow!("no such message"))?;
        Ok(rmail_common::maildir::read_message_file(&message.path)?)
    })
    .await;
    let bytes = match result {
        Ok(bytes) => bytes,
        Err(error) => return busy::or(error, |_| StatusCode::NOT_FOUND),
    };
    let download = query.download.as_deref() == Some("1");
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if download {
            "message/rfc822"
        } else {
            "text/plain; charset=utf-8"
        }),
    );
    if download
        && let Ok(value) =
            HeaderValue::from_str(&format!("attachment; filename=\"message-{uid}.eml\""))
    {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    response
}

#[derive(Deserialize)]
struct RawQuery {
    #[serde(default)]
    download: Option<String>,
}

/// RFC 5987 percent-encoding for `filename*`.
fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[derive(Deserialize)]
struct FolderName {
    name: String,
}

/// Folder names users may create or rename to: what IMAP accepts, minus INBOX.
pub(crate) fn valid_new_folder(name: &str) -> Option<String> {
    let name = name.trim();
    let normalized = rmail_common::maildir::normalize_mailbox_name(name).ok()?;
    // Names under "Other Users" are where shared folders appear.
    (!normalized.eq_ignore_ascii_case("INBOX")
        && !normalized.starts_with(OTHER_USERS.trim_end_matches('/'))
        && normalized.chars().count() <= 200)
        .then_some(normalized)
}

async fn create_folder(app: State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<FolderName>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    let Some(name) = valid_new_folder(&input.name) else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "invalid folder name").into_response();
    };
    let result = blocking(move || {
        imap_state::create_folder(&state.mail_root, &session.domain, &session.localpart, &name)
    })
    .await;
    match result {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(error) => busy::or(error, |error| (StatusCode::CONFLICT, error.to_string())),
    }
}

/// Only the user's own folders can be renamed or deleted, never INBOX or
/// special-use folders such as Sent and Trash.
fn own_folder(
    root: &std::path::Path,
    domain: &str,
    local: &str,
    name: &str,
) -> Result<Option<String>> {
    Ok(imap_state::list_folders(root, domain, local)?
        .into_iter()
        .filter(rmail_common::classifier_store::is_user_folder)
        .find(|folder| folder.name == name)
        .map(|folder| folder.name))
}

async fn rename_folder(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<FolderName>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json").into_response();
    };
    let Some(name) = valid_new_folder(&input.name) else {
        return (StatusCode::UNPROCESSABLE_ENTITY, "invalid folder name").into_response();
    };
    let result = blocking(move || {
        let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
        let Some(current) = own_folder(root, domain, local, &folder)? else {
            return Ok(false);
        };
        imap_state::rename_folder(root, domain, local, &current, &name)?;
        Ok(true)
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => busy::or(error, |error| (StatusCode::CONFLICT, error.to_string())),
    }
}

async fn delete_folder(
    app: State<Shared>,
    headers: HeaderMap,
    Path(folder): Path<String>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
        let Some(current) = own_folder(root, domain, local, &folder)? else {
            return Ok(false);
        };
        let id = imap_state::find_folder(root, domain, local, &current)?.map(|f| f.mailbox_id);
        imap_state::delete_folder(root, domain, local, &current)?;
        if let Some(id) = id {
            acl::forget_mailbox(&state.db_path, &session.address, &id)?;
        }
        Ok(true)
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => busy::or(error, |error| (StatusCode::CONFLICT, error.to_string())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::body::Body;
    use rmail_common::maildir;
    use rmail_common::sqlite_pool::work;
    use std::fs;
    use tower::ServiceExt;

    pub(crate) fn state(td: &tempfile::TempDir) -> Arc<AppState> {
        let db_path = td.path().join("accounts.sqlite");
        db::init_db(&db_path).unwrap();
        db::add_mailbox(
            &db_path,
            "user@example.test",
            Some("plain:secret"),
            None,
            None,
        )
        .unwrap();
        Arc::new(AppState {
            mail_root: td.path().join("mail"),
            db_path,
            static_dir: td.path().join("static"),
            session_secret: b"test secret".to_vec(),
            secure_cookies: false,
            throttle: AuthThrottle::default(),
            revoked: websession::RevocationList::default(),
            submission: None,
            oauth: None,
            jmap_logins: Default::default(),
            shutdown: None,
            assist_limiter: Default::default(),
        })
    }

    pub(crate) fn req(
        method: &str,
        path: &str,
        body: &[u8],
        cookie: Option<String>,
    ) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(CSRF_HEADER, "1");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let mut request = builder.body(Body::from(body.to_vec())).unwrap();
        request
            .extensions_mut()
            .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
        request
    }

    pub(crate) struct TestResponse {
        pub(crate) status: u16,
        pub(crate) content_type: String,
        pub(crate) headers: Vec<(String, String)>,
        pub(crate) body: Vec<u8>,
    }

    impl TestResponse {
        pub(crate) fn header(&self, name: &str) -> &str {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map_or("", |(_, value)| value.as_str())
        }
    }

    /// Run a request through the real router.
    /// The answer to a request that waits for as long as the user's sign-in
    /// stays as it is, which here it does not.
    pub(crate) async fn while_sign_in_changes(
        state: &Arc<AppState>,
        waiting: impl Future<Output = TestResponse>,
    ) -> TestResponse {
        let changing = std::sync::atomic::AtomicBool::new(false);
        let change = async {
            let phone = |n| {
                rmail_common::two_factor::create_app_password(
                    &state.db_path,
                    "user@example.test",
                    &format!("Device {n}"),
                )
                .unwrap()
            };
            // One more way in takes nothing from the others.
            for n in 0..8 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                phone(n);
            }
            changing.store(true, std::sync::atomic::Ordering::SeqCst);
            // More than once, as the first may come before the request got to
            // wait.
            for n in 8..40 {
                let (made, _) = phone(n);
                rmail_common::two_factor::revoke_app_password(
                    &state.db_path,
                    "user@example.test",
                    made.id,
                )
                .unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };
        tokio::select! {
            answer = waiting => {
                assert!(
                    changing.load(std::sync::atomic::Ordering::SeqCst),
                    "ended by a new app password"
                );
                answer
            }
            () = change => panic!("still waiting"),
        }
    }

    pub(crate) async fn route(
        request: axum::http::Request<Body>,
        state: &Arc<AppState>,
    ) -> TestResponse {
        let response = router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                // Title-case names ("set-cookie" -> "Set-Cookie") as on the wire.
                let name = name
                    .as_str()
                    .split('-')
                    .map(|part| {
                        let mut chars = part.chars();
                        chars.next().map_or(String::new(), |first| {
                            first.to_ascii_uppercase().to_string() + chars.as_str()
                        })
                    })
                    .collect::<Vec<_>>()
                    .join("-");
                (name, value.to_str().unwrap_or_default().to_string())
            })
            .collect::<Vec<_>>();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        TestResponse {
            status,
            content_type,
            headers,
            body,
        }
    }

    #[tokio::test]
    async fn login_success_and_failure() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let bad = route(
            req(
                "POST",
                "/api/login",
                br#"{"address":"user@example.test","password":"bad"}"#,
                None,
            ),
            &state,
        )
        .await;
        assert_eq!(bad.status, 401);
        let ok = route(
            req(
                "POST",
                "/api/login",
                br#"{"address":"user@example.test","password":"secret"}"#,
                None,
            ),
            &state,
        )
        .await;
        assert_eq!(ok.status, 200);
        assert!(ok.headers.iter().any(|(k, _)| k == "Set-Cookie"));

        let typed = br#"{"address":"User@Example.test","password":"secret"}"#;
        let ok = route(req("POST", "/api/login", typed, None), &state).await;
        assert_eq!(ok.status, 200);
        let session: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
        assert_eq!(session["address"], "user@example.test");
        assert!(!state.mail_root.join("example.test/User").exists());
    }

    #[tokio::test]
    async fn folders_require_cookie_and_return_maildir_state() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let denied = route(req("GET", "/api/folders", b"", None), &state).await;
        assert_eq!(denied.status, 401);
        maildir::deliver(
            &state.mail_root,
            "example.test",
            "user",
            b"From: a@example.test\r\nTo: user@example.test\r\nSubject: hello\r\n\r\nbody",
        )
        .unwrap();
        let token = sign_session(&state, "user@example.test");
        let ok = route(
            req(
                "GET",
                "/api/folders",
                b"",
                Some(format!("{SESSION_COOKIE}={token}")),
            ),
            &state,
        )
        .await;
        assert_eq!(ok.status, 200);
        let folders: Vec<FolderResponse> = serde_json::from_slice(&ok.body).unwrap();
        let inbox = folders.iter().find(|f| f.name == "INBOX").unwrap();
        assert_eq!(inbox.messages, 1);
        assert_eq!(inbox.unread, 1);
    }

    #[tokio::test]
    async fn calendars_are_shared_from_webmail() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        db::add_mailbox(
            &state.db_path,
            "friend@example.test",
            Some("plain:secret"),
            None,
            None,
        )
        .unwrap();
        let cookie = |address: &str| {
            Some(format!(
                "{SESSION_COOKIE}={}",
                sign_session(&state, address)
            ))
        };
        let (owner, friend) = (cookie("user@example.test"), cookie("friend@example.test"));
        let call = |method: &'static str, path: &str, body: &str, cookie: &Option<String>| {
            let request = req(method, path, body.as_bytes(), cookie.clone());
            let state = state.clone();
            async move { route(request, &state).await }
        };
        let share = |access: &str, address: &str| {
            format!(r#"{{"address":"{address}","access":"{access}"}}"#)
        };
        let calendar = "/api/calendars/calendar/default/sharing";
        let unknown = share("read", "nobody@example.test");
        assert_eq!(call("PUT", calendar, &unknown, &owner).await.status, 422);
        let missing = "/api/calendars/calendar/nope/sharing";
        let friend_edit = share("edit", "friend@example.test");
        assert_eq!(call("PUT", missing, &friend_edit, &owner).await.status, 404);
        assert_eq!(
            call("PUT", calendar, &friend_edit, &owner).await.status,
            204
        );

        let listing = call("GET", "/api/calendars", "", &owner).await;
        let listing: serde_json::Value = serde_json::from_slice(&listing.body).unwrap();
        assert_eq!(
            listing["own"][0],
            serde_json::json!({
                "kind": "calendar", "name": "default", "displayname": "Calendar",
                "grants": [{"address": "friend@example.test", "access": "edit"}],
            })
        );
        assert_eq!(listing["own"][1]["kind"], "addressbook");
        let received = call("GET", "/api/calendars", "", &friend).await;
        let received: serde_json::Value = serde_json::from_slice(&received.body).unwrap();
        assert_eq!(
            received["shared"],
            serde_json::json!([{
                "kind": "calendar", "owner": "user@example.test", "name": "default",
                "displayname": "Calendar", "access": "edit",
            }])
        );
        let stop = share("none", "friend@example.test");
        assert_eq!(call("PUT", calendar, &stop, &owner).await.status, 204);
        let received = call("GET", "/api/calendars", "", &friend).await;
        let received: serde_json::Value = serde_json::from_slice(&received.body).unwrap();
        assert_eq!(received["shared"], serde_json::json!([]));
    }

    /// A search goes back to its folder many times. One that is renamed or
    /// deleted meanwhile is not made again, in nobody's account.
    #[tokio::test]
    async fn a_search_does_not_bring_back_a_folder_that_went_meanwhile() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let friend = "friend@example.test";
        db::add_mailbox(&state.db_path, friend, Some("plain:secret"), None, None).unwrap();
        let root = &state.mail_root;
        for (reader, folder) in [
            ("user@example.test", "Work"),
            (friend, "Other Users/user@example.test/Work"),
        ] {
            let cookie = format!("{SESSION_COOKIE}={}", sign_session(&state, reader));
            let headers = HeaderMap::from_iter([(header::COOKIE, cookie.parse().unwrap())]);
            let session = Session::signed_in(&state, &headers).await.unwrap();
            for (rename, indexed) in [(true, true), (false, true), (true, false), (false, false)] {
                imap_state::create_folder(root, "example.test", "user", "Work").unwrap();
                for n in 0..3 {
                    let raw = format!("Subject: report {n}\r\n\r\nthe report");
                    let raw = raw.as_bytes();
                    imap_state::append_message(root, "example.test", "user", "Work", raw, vec![])
                        .unwrap();
                }
                let work = folder_view::folder(root, "example.test", "user", "Work").unwrap();
                acl::set_rights(
                    &state.db_path,
                    "user@example.test",
                    &work.mailbox_id,
                    friend,
                    Rights::READ,
                )
                .unwrap();
                let location = locate(&state, &session, folder).unwrap();
                let (domain, local) = (&location.domain, &location.localpart);
                let (info, uids) =
                    folder_view::newest_uids(root, domain, local, &location.folder).unwrap();
                assert_eq!(uids.len(), 3);
                // Too short for the index, a needle is looked for in the files.
                let needle = if indexed { "report" } else { "re" };
                let search = |uids| search_words(root, domain, local, &info, uids, needle).unwrap();
                match rename {
                    true => imap_state::rename_folder(root, "example.test", "user", "Work", "Old"),
                    false => imap_state::delete_folder(root, "example.test", "user", "Work"),
                }
                .unwrap();
                assert!(search(uids.clone()).is_empty());
                assert!(
                    still_there(root, domain, local, &info, &uids)
                        .unwrap()
                        .is_empty()
                );
                let folders = imap_state::list_folders(root, "example.test", "user").unwrap();
                assert!(folders.iter().all(|folder| folder.name != "Work"));
                let dir = maildir::mailbox_dir(root, "example.test", "user", "Work").unwrap();
                assert!(!dir.exists());
                if rename {
                    let old = folder_view::newest_uids(root, "example.test", "user", "Old");
                    assert_eq!(old.unwrap().1.len(), 3);
                    imap_state::delete_folder(root, "example.test", "user", "Old").unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn folders_shared_by_another_account_follow_its_grants() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        db::add_mailbox(
            &state.db_path,
            "friend@example.test",
            Some("plain:secret"),
            None,
            None,
        )
        .unwrap();
        imap_state::create_folder(&state.mail_root, "example.test", "user", "Projects").unwrap();
        imap_state::append_message(
            &state.mail_root,
            "example.test",
            "user",
            "Projects",
            b"From: a@example.test\r\nSubject: plan\r\n\r\nthe plan",
            Vec::new(),
        )
        .unwrap();
        let owner = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let friend = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "friend@example.test")
        ));
        let call = |method: &'static str, path: &str, body: &str, cookie: &Option<String>| {
            let request = req(method, path, body.as_bytes(), cookie.clone());
            let state = state.clone();
            async move { route(request, &state).await }
        };
        let shared = "/api/folders/Other%20Users%2Fuser%40example.test%2FProjects";
        assert_eq!(
            call("GET", &format!("{shared}/messages"), "", &friend)
                .await
                .status,
            404
        );

        let share = |access: &str, address: &str| {
            format!(r#"{{"address":"{address}","access":"{access}"}}"#)
        };
        assert_eq!(
            call(
                "PUT",
                "/api/folders/Projects/sharing",
                &share("read", "nobody@example.test"),
                &owner
            )
            .await
            .status,
            422
        );
        assert_eq!(
            call(
                "PUT",
                "/api/folders/Projects/sharing",
                &share("read", "friend@example.test"),
                &owner
            )
            .await
            .status,
            204
        );
        let grants = call("GET", "/api/folders/Projects/sharing", "", &owner).await;
        assert_eq!(
            String::from_utf8(grants.body).unwrap(),
            r#"[{"address":"friend@example.test","rights":"lr","access":"read"}]"#
        );
        // The grantee cannot see who else the owner's folders are shared with.
        assert_eq!(
            call("GET", &format!("{shared}/sharing"), "", &friend)
                .await
                .status,
            404
        );

        let folders = call("GET", "/api/folders", "", &friend).await;
        let folders: Vec<FolderResponse> = serde_json::from_slice(&folders.body).unwrap();
        let listed = folders
            .iter()
            .find(|folder| folder.name == "Other Users/user@example.test/Projects")
            .unwrap();
        assert_eq!(listed.owner.as_deref(), Some("user@example.test"));
        assert_eq!(listed.rights.as_deref(), Some("lr"));
        assert_eq!(listed.messages, 1);

        let page = call("GET", &format!("{shared}/messages"), "", &friend).await;
        let page: MessagePage = serde_json::from_slice(&page.body).unwrap();
        let uid = page.messages[0].uid;
        let detail = call("GET", &format!("{shared}/messages/{uid}"), "", &friend).await;
        assert_eq!(detail.status, 200);
        // Read access changes nothing.
        let seen = call(
            "PATCH",
            &format!("{shared}/messages/{uid}"),
            r#"{"seen":true}"#,
            &friend,
        );
        assert_eq!(seen.await.status, 403);
        let bulk = |action: &str| format!(r#"{{"action":"{action}","uids":[{uid}]}}"#);
        let flagged = call(
            "POST",
            &format!("{shared}/messages/bulk"),
            &bulk("flag"),
            &friend,
        );
        assert_eq!(flagged.await.status, 422);

        // Edit access allows marking and deleting, never moving out.
        assert_eq!(
            call(
                "PUT",
                "/api/folders/Projects/sharing",
                &share("edit", "friend@example.test"),
                &owner
            )
            .await
            .status,
            204
        );
        let seen = call(
            "PATCH",
            &format!("{shared}/messages/{uid}"),
            r#"{"seen":true}"#,
            &friend,
        );
        assert_eq!(seen.await.status, 204);
        let moved = call(
            "POST",
            &format!("{shared}/messages/bulk"),
            &bulk("archive"),
            &friend,
        );
        assert_eq!(moved.await.status, 422);
        let (_, messages) =
            imap_state::load_folder(&state.mail_root, "example.test", "user", "Projects").unwrap();
        assert!(messages[0].flags.iter().any(|flag| flag == "\\Seen"));
        // A delete goes to the owner's Trash, out of the user's reach: the
        // answer offers nothing to undo.
        let deleted = call(
            "POST",
            &format!("{shared}/messages/bulk"),
            &bulk("delete"),
            &friend,
        )
        .await;
        assert_eq!(deleted.status, 200);
        assert_eq!(
            serde_json::from_slice::<BulkMoved>(&deleted.body).unwrap(),
            BulkMoved {
                done: vec![uid],
                moved_to: None
            }
        );
        let (_, trash) =
            imap_state::load_folder(&state.mail_root, "example.test", "user", "Trash").unwrap();
        assert_eq!(trash.len(), 1);

        assert_eq!(
            call(
                "PUT",
                "/api/folders/Projects/sharing",
                &share("none", "friend@example.test"),
                &owner
            )
            .await
            .status,
            204
        );
        assert_eq!(
            call("GET", &format!("{shared}/messages"), "", &friend)
                .await
                .status,
            404
        );
        // Own folders cannot take names where shared folders appear.
        let created = call(
            "POST",
            "/api/folders",
            r#"{"name":"Other Users/x"}"#,
            &friend,
        );
        assert_eq!(created.await.status, 422);
    }

    #[tokio::test]
    async fn message_endpoints_and_bulk_archive() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        maildir::deliver(
            &state.mail_root,
            "example.test",
            "user",
            b"From: a@example.test\r\nTo: user@example.test\r\nSubject: hello\r\n\r\nbody text",
        )
        .unwrap();
        let token = sign_session(&state, "user@example.test");
        let cookie = Some(format!("{SESSION_COOKIE}={token}"));
        let list = route(
            req(
                "GET",
                "/api/folders/INBOX/messages?q=hello",
                b"",
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(list.status, 200);
        let page: MessagePage = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(page.total, page.messages.len());
        let items = page.messages;
        assert_eq!(items.len(), 1);
        let patch = route(
            req(
                "PATCH",
                &format!("/api/folders/INBOX/messages/{}", items[0].uid),
                br#"{"seen":true}"#,
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(patch.status, 204);
        let bulk = route(
            req(
                "POST",
                "/api/folders/INBOX/messages/bulk",
                format!(r#"{{"action":"archive","uids":[{}]}}"#, items[0].uid).as_bytes(),
                cookie,
            ),
            &state,
        )
        .await;
        assert_eq!(bulk.status, 200);
        assert_eq!(
            imap_state::load_folder(&state.mail_root, "example.test", "user", "INBOX")
                .unwrap()
                .1
                .len(),
            0
        );
        assert_eq!(
            imap_state::load_folder(&state.mail_root, "example.test", "user", "Archive")
                .unwrap()
                .1
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn moves_say_where_messages_went_so_they_can_be_undone() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let folder = |name: &str| {
            imap_state::load_folder(&state.mail_root, "example.test", "user", name).unwrap()
        };
        for subject in ["one", "two", "three"] {
            let raw = format!("From: a@example.test\r\nSubject: {subject}\r\n\r\nbody");
            maildir::deliver(&state.mail_root, "example.test", "user", raw.as_bytes()).unwrap();
        }
        let token = sign_session(&state, "user@example.test");
        let cookie = Some(format!("{SESSION_COOKIE}={token}"));
        let bulk = |folder: &str, body: serde_json::Value| {
            let path = format!("/api/folders/{folder}/messages/bulk");
            let request = req("POST", &path, body.to_string().as_bytes(), cookie.clone());
            let state = state.clone();
            async move { route(request, &state).await }
        };
        let moved = |response: &TestResponse| {
            assert_eq!(response.status, 200);
            serde_json::from_slice::<BulkMoved>(&response.body).unwrap()
        };
        let (inbox, messages) = folder("INBOX");
        let uids: Vec<u64> = messages.iter().map(|m| m.uid).collect();
        imap_state::set_uid_flags(
            &state.mail_root,
            "example.test",
            "user",
            "INBOX",
            uids[0],
            vec!["\\Flagged".into()],
        )
        .unwrap();

        // One of the UIDs is gone already; the rest still move.
        for (action, target) in [
            ("archive", "Archive"),
            ("junk", "Junk"),
            ("delete", "Trash"),
        ] {
            let (inbox, before) = folder("INBOX");
            let wanted: Vec<u64> = before.iter().map(|m| m.uid).take(2).collect();
            let gone = moved(
                &bulk(
                    "INBOX",
                    serde_json::json!({"action": action, "uidvalidity": inbox.uidvalidity,
                        "uids": [wanted[0], 9999, wanted[1]]}),
                )
                .await,
            );
            assert_eq!(gone.done, wanted);
            let to = gone.moved_to.unwrap();
            assert_eq!(to.folder, target);
            assert_eq!(folder(target).0.uidvalidity, to.uidvalidity);
            assert_eq!(folder("INBOX").1.len(), 1);

            // Undo is a move back, with the UIDs and UIDVALIDITY it answered.
            let back = moved(
                &bulk(
                    target,
                    serde_json::json!({"action": "move", "target": "INBOX",
                        "uids": to.uids, "uidvalidity": to.uidvalidity}),
                )
                .await,
            );
            assert_eq!(back.done, to.uids);
            assert_eq!(folder(target).1.len(), 0);
            assert_eq!(folder("INBOX").1.len(), 3);
        }
        let restored = folder("INBOX").1;
        assert!(restored.iter().any(|m| m.flags == ["\\Flagged"]));

        // Moving a folder's messages onto itself is not a move.
        let same = moved(
            &bulk(
                "INBOX",
                serde_json::json!({"action": "move", "target": "INBOX", "uids": [restored[0].uid]}),
            )
            .await,
        );
        assert_eq!(same.done, Vec::<u64>::new());
        assert_eq!(folder("INBOX").1.len(), 3);

        // UIDs listed under another UIDVALIDITY name other messages.
        let stale = serde_json::json!({"action": "delete", "uids": [restored[0].uid],
            "uidvalidity": inbox.uidvalidity + 1});
        assert_eq!(bulk("INBOX", stale).await.status, 409);
        let patch = req(
            "PATCH",
            &format!("/api/folders/INBOX/messages/{}", restored[0].uid),
            format!(r#"{{"seen":true,"uidvalidity":{}}}"#, inbox.uidvalidity + 1).as_bytes(),
            cookie.clone(),
        );
        assert_eq!(route(patch, &state).await.status, 409);
        assert_eq!(folder("INBOX").1, restored);

        // Deleting in Trash is for good, so there is nowhere to undo from.
        let trashed = moved(
            &bulk(
                "INBOX",
                serde_json::json!({"action": "delete", "uids": [restored[0].uid]}),
            )
            .await,
        )
        .moved_to
        .unwrap();
        let deleted = moved(
            &bulk(
                "Trash",
                serde_json::json!({"action": "delete", "uids": trashed.uids}),
            )
            .await,
        );
        assert_eq!(deleted.done, trashed.uids);
        assert_eq!(deleted.moved_to, None);
        assert_eq!(folder("Trash").1.len(), 0);
    }

    #[tokio::test]
    async fn serves_static_webmail_assets_when_present() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        fs::create_dir_all(&state.static_dir).unwrap();
        fs::write(
            state.static_dir.join("index.html"),
            "<!doctype html><p>built ui</p>",
        )
        .unwrap();
        fs::create_dir_all(state.static_dir.join("assets")).unwrap();
        fs::write(
            state.static_dir.join("assets/app.js"),
            "console.log('built')",
        )
        .unwrap();

        let index = route(req("GET", "/", b"", None), &state).await;
        assert_eq!(index.status, 200);
        assert_eq!(index.content_type, "text/html; charset=utf-8");
        assert!(
            String::from_utf8(index.body.clone())
                .unwrap()
                .contains("built ui")
        );

        let asset = route(req("GET", "/assets/app.js", b"", None), &state).await;
        assert_eq!(asset.status, 200);
        assert_eq!(asset.content_type, "application/javascript; charset=utf-8");
        assert_eq!(asset.body, b"console.log('built')");

        // The app revalidates with an ETag, and keeps its security headers.
        assert_eq!(index.header("cache-control"), "no-cache");
        assert_eq!(index.header("content-security-policy"), APP_CSP);
        let mut again = req("GET", "/", b"", None);
        again
            .headers_mut()
            .insert(header::IF_NONE_MATCH, index.header("etag").parse().unwrap());
        assert_eq!(route(again, &state).await.status, 304);
        // A script of an older build is missing, not the app's HTML.
        let old = route(req("GET", "/assets/index-AAAAAAAA.js", b"", None), &state).await;
        assert_eq!(old.status, 404);
    }

    #[tokio::test]
    async fn state_changes_require_csrf_header() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let mut request = req(
            "POST",
            "/api/login",
            br#"{"address":"user@example.test","password":"secret"}"#,
            None,
        );
        request.headers_mut().remove(CSRF_HEADER);
        assert_eq!(route(request, &state).await.status, 403);
    }

    #[tokio::test]
    async fn sessions_end_on_logout_and_password_change() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let login = route(
            req(
                "POST",
                "/api/login",
                br#"{"address":"user@example.test","password":"secret"}"#,
                None,
            ),
            &state,
        )
        .await;
        let cookie = login
            .headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .map(|(_, v)| v.split(';').next().unwrap().to_string())
            .unwrap();
        assert!(
            login
                .headers
                .iter()
                .any(|(_, v)| v.contains("SameSite=Strict"))
        );
        let ok = route(
            req("GET", "/api/session", b"", Some(cookie.clone())),
            &state,
        )
        .await;
        assert_eq!(ok.status, 200);

        route(
            req("POST", "/api/logout", b"", Some(cookie.clone())),
            &state,
        )
        .await;
        let after = route(req("GET", "/api/session", b"", Some(cookie)), &state).await;
        assert_eq!(after.status, 401);

        let token = sign_session(&state, "user@example.test");
        db::add_mailbox(
            &state.db_path,
            "user@example.test",
            Some("plain:changed"),
            None,
            None,
        )
        .unwrap();
        let stale = route(
            req(
                "GET",
                "/api/session",
                b"",
                Some(format!("{SESSION_COOKIE}={token}")),
            ),
            &state,
        )
        .await;
        assert_eq!(stale.status, 401);
    }

    #[test]
    fn file_links_are_not_logged() {
        for path in ["/f/00ff", "//f/00ff", "/f/00ff/", "/f/00ff/more"] {
            assert_eq!(super::logged_path(path), "/f/[REDACTED]", "{path}");
        }
        for path in [
            "/",
            "/f",
            "/f/",
            "/files/a",
            "/api/files/a/finish",
            "/jmap/f/a",
        ] {
            assert_eq!(super::logged_path(path), path);
        }
    }

    #[tokio::test]
    async fn repeated_failed_logins_are_throttled() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        for _ in 0..5 {
            let bad = route(
                req(
                    "POST",
                    "/api/login",
                    br#"{"address":"user@example.test","password":"bad"}"#,
                    None,
                ),
                &state,
            )
            .await;
            assert_eq!(bad.status, 401);
        }
        let locked = route(
            req(
                "POST",
                "/api/login",
                br#"{"address":"user@example.test","password":"secret"}"#,
                None,
            ),
            &state,
        )
        .await;
        assert_eq!(locked.status, 429);
    }

    #[tokio::test]
    async fn guesses_from_everywhere_do_not_lock_the_owner_out() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let login = |host: u8, password: &str, cookie: Option<String>| {
            let body = format!(r#"{{"address":"user@example.test","password":"{password}"}}"#);
            let mut request = req("POST", "/api/login", body.as_bytes(), cookie);
            request
                .extensions_mut()
                .insert(Peer(Some(std::net::SocketAddr::from((
                    [203, 0, 113, host],
                    9,
                )))));
            request
        };
        let first = route(login(200, "secret", None), &state).await;
        assert_eq!(first.status, 200);
        let device = first
            .headers
            .iter()
            .find(|(_, value)| value.starts_with(DEVICE_COOKIE))
            .map(|(_, value)| value.split(';').next().unwrap().to_string())
            .unwrap();
        // The cookie is no session.
        let as_session = device.replace(DEVICE_COOKIE, SESSION_COOKIE);
        let refused = route(req("GET", "/api/session", b"", Some(as_session)), &state).await;
        assert_eq!(refused.status, 401);

        let mut refused = 0;
        for host in 1..=40 {
            let status = route(login(host, "bad", None), &state).await.status;
            refused += usize::from(status == 429);
        }
        assert!(refused >= 15, "{refused} guesses refused");
        // The owner signs in from an address used before, and on a browser
        // used before wherever it is.
        assert_eq!(route(login(200, "secret", None), &state).await.status, 200);
        assert_eq!(
            route(login(201, "secret", Some(device)), &state)
                .await
                .status,
            200
        );
    }

    /// A submission service stand-in: checks webmail's credential against
    /// the real key, refuses one recipient, and records what it receives.
    async fn fake_submission(
        mail_root: std::path::PathBuf,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<(Vec<String>, String)>,
    ) {
        use base64::Engine;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut lines = tokio::io::BufReader::new(read).lines();
                write.write_all(b"220 test ESMTP\r\n").await.unwrap();
                let mut envelope = Vec::new();
                let mut data = String::new();
                let mut in_data = false;
                while let Ok(Some(line)) = lines.next_line().await {
                    if in_data {
                        if line == "." {
                            in_data = false;
                            write.write_all(b"250 2.0.0 queued\r\n").await.unwrap();
                        } else {
                            data.push_str(&line);
                            data.push('\n');
                        }
                        continue;
                    }
                    let reply: &[u8] = if line.starts_with("EHLO") {
                        b"250-test\r\n250 8BITMIME\r\n"
                    } else if let Some(token) = line.strip_prefix("AUTH X-RMAIL-WEBMAIL ") {
                        let decoded = String::from_utf8(
                            base64::engine::general_purpose::STANDARD
                                .decode(token)
                                .unwrap(),
                        )
                        .unwrap();
                        let key =
                            rmail_common::runtime::webmail_submission_key(&mail_root).unwrap();
                        if decoded == format!("user@example.test\0{key}") {
                            b"235 ok\r\n"
                        } else {
                            b"535 no\r\n"
                        }
                    } else if line.starts_with("MAIL FROM:") || line.starts_with("RCPT TO:") {
                        envelope.push(line.clone());
                        if line.contains("blocked@") {
                            b"550 5.1.1 Recipient rejected\r\n"
                        } else {
                            b"250 ok\r\n"
                        }
                    } else if line == "DATA" {
                        in_data = true;
                        b"354 go\r\n"
                    } else if line == "QUIT" {
                        write.write_all(b"221 bye\r\n").await.unwrap();
                        break;
                    } else {
                        b"250 ok\r\n"
                    };
                    write.write_all(reply).await.unwrap();
                }
                if !data.is_empty() {
                    tx.send((envelope, data)).unwrap();
                }
            }
        });
        (address, rx)
    }

    #[tokio::test]
    async fn a_body_signed_in_the_browser_is_sent_as_it_is() {
        let td = tempfile::tempdir().unwrap();
        let base = state(&td);
        let (root, d, l) = (base.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let (address, mut received) = fake_submission(root.clone()).await;
        let state = Arc::new(AppState {
            mail_root: base.mail_root.clone(),
            db_path: base.db_path.clone(),
            static_dir: base.static_dir.clone(),
            session_secret: base.session_secret.clone(),
            secure_cookies: false,
            throttle: AuthThrottle::default(),
            revoked: websession::RevocationList::default(),
            submission: Some(address),
            oauth: None,
            jmap_logins: Default::default(),
            shutdown: None,
            assist_limiter: Default::default(),
        });
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: &'static str, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, path, &body, cookie), &state).await }
        };
        let request = serde_json::json!({"to": ["a@b.test"], "cc": ["c@d.test"], "subject": "Signed", "text": "hello"});
        let made = call(
            "POST",
            "/api/compose/entity",
            request.to_string().into_bytes(),
        )
        .await;
        assert_eq!(made.status, 200);
        let made: serde_json::Value = serde_json::from_slice(&made.body).unwrap();
        let inner = made["entity"].as_str().unwrap();
        assert!(inner.starts_with("Content-Type: text/plain"), "{inner}");
        assert_eq!(
            made["recipients"],
            serde_json::json!(["a@b.test", "c@d.test"])
        );
        assert_eq!(made["from"], "user@example.test");

        // What the browser would make of it: a detached signature around it.
        let outer = format!(
            "Content-Type: multipart/signed; micalg=pgp-sha256;\r\n protocol=\"application/pgp-signature\"; boundary=\"s1\"\r\n\r\n\
             --s1\r\n{inner}\r\n--s1\r\nContent-Type: application/pgp-signature\r\n\r\n\
             -----BEGIN PGP SIGNATURE-----\r\nabc\r\n-----END PGP SIGNATURE-----\r\n--s1--\r\n"
        );
        let mut send = request.clone();
        send["entity"] = serde_json::json!(outer);
        let sent = call("POST", "/api/send", send.to_string().into_bytes()).await;
        assert_eq!(sent.status, 200, "{}", String::from_utf8_lossy(&sent.body));
        let (_, data) = received.recv().await.unwrap();
        assert!(data.contains("Subject: Signed"));
        // The fake submission server hands back lines joined with LF.
        assert!(
            data.contains(&outer.replace("\r\n", "\n")),
            "the body is sent as it is"
        );
        let copy = &imap_state::load_folder(&root, d, l, "Sent").unwrap().1[0];
        let copy = rmail_common::maildir::read_message_file(&copy.path).unwrap();
        assert_eq!(rmail_common::mime::protection(&copy), Some("pgp-signed"));

        // A body that a server on the way would re-encode is refused.
        send["entity"] = serde_json::json!("Content-Type: text/plain\r\n\r\nbare\nnewline\r\n");
        let refused = call("POST", "/api/send", send.to_string().into_bytes()).await;
        assert_eq!(refused.status, 422);
    }

    #[tokio::test]
    async fn only_what_a_signature_covers_is_the_message() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (state.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let calendar = |title: &str| {
            format!(
                "Content-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\n\
                 BEGIN:VEVENT\r\nUID:{title}\r\nDTSTAMP:20300101T000000Z\r\nDTSTART:20300101T100000Z\r\nDTEND:20300101T110000Z\r\nSUMMARY:{title}\r\n\
                 ORGANIZER:mailto:bob@example.com\r\nATTENDEE:mailto:user@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR"
            )
        };
        let html = |words: &str| format!("Content-Type: text/html\r\n\r\n<p>{words}</p>");
        let message = |kind: &str, signed: &str, extra: &str| {
            format!(
                "From: Bob <bob@example.com>\r\nSubject: {kind}\r\n\
                 Content-Type: multipart/signed; protocol=\"application/{kind}-signature\"; boundary=b\r\n\r\n\
                 --b\r\n{signed}\r\n--b\r\nContent-Type: application/{kind}-signature\r\n\r\nx\r\n--b\r\n{extra}\r\n--b--\r\n"
            )
        };
        let get = |path: String| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move {
                let response = route(req("GET", &path, b"", cookie), &state).await;
                assert_eq!(response.status, 200, "{path}");
                response.body
            }
        };
        let json = |body: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        for kind in ["pgp", "pkcs7"] {
            let deliver = |signed: &str, extra: &str| {
                let message = message(kind, signed, extra);
                imap_state::deliver_message(&root, d, l, message.as_bytes())
                    .unwrap()
                    .1
            };
            // Whatever is added, it is not shown for the message.
            let uid = deliver("Content-Type: text/plain\r\n\r\nSigned.", &html("Added."));
            let path = format!("/api/folders/INBOX/messages/{uid}");
            let detail = json(get(path.clone()).await);
            assert_eq!(detail["text_body"], "Signed.");
            assert_eq!(detail["html_body"], serde_json::Value::Null);
            assert_eq!(detail["attachments"], serde_json::json!([]));
            assert_eq!(detail["beside"]["text"], "Added.");
            assert!(detail["signed_digest"].is_string());
            let source = json(get(format!("{path}/compose")).await);
            assert_eq!(source["html"], serde_json::Value::Null);
            let list = json(get("/api/folders/INBOX/messages".into()).await);
            let row = &list["messages"][0];
            assert_eq!(
                (&row["uid"], &row["snippet"]),
                (&uid.into(), &"Signed.".into())
            );
            assert_eq!(row["has_attachments"], false);

            let uid = deliver(&html("Signed."), &html("Added."));
            let source = json(get(format!("/api/folders/INBOX/messages/{uid}/compose")).await);
            assert_eq!(source["html"], "<p>Signed.</p>");

            // An invitation is one when it is signed.
            let uid = deliver(&calendar("signed"), &calendar("added"));
            let detail = json(get(format!("/api/folders/INBOX/messages/{uid}")).await);
            assert_eq!(detail["invitation"]["summary"], "signed");
            let uid = deliver("\r\nWords.", &calendar("added"));
            let detail = json(get(format!("/api/folders/INBOX/messages/{uid}")).await);
            assert_eq!(detail["invitation"], serde_json::Value::Null);
            let index = &detail["beside"]["attachments"][0]["index"];
            let file = get(format!(
                "/api/folders/INBOX/messages/{uid}/attachments/{index}"
            ))
            .await;
            assert!(String::from_utf8(file).unwrap().contains("SUMMARY:added"));
        }
    }

    #[tokio::test]
    async fn related_messages_come_from_the_search_index_across_folders() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (state.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let mut uids = Vec::new();
        for subject in ["Sailing club", "Regatta", "Invoice 7"] {
            let message = format!("From: a@b.test\r\nSubject: {subject}\r\n\r\nbody");
            uids.push(
                imap_state::deliver_message(&root, d, l, message.as_bytes())
                    .unwrap()
                    .1,
            );
        }
        let (archive_validity, archived) = imap_state::append_message(
            &root,
            d,
            l,
            "Archive",
            b"From: c@d.test\r\nSubject: Boat for sale\r\n\r\nbody",
            Vec::new(),
        )
        .unwrap();
        let validity = imap_state::load_folder(&root, d, l, "INBOX")
            .unwrap()
            .0
            .uidvalidity;
        let store = rmail_common::classifier_store::open_or_create(&root, d, l).unwrap();
        let put = |folder: &str, validity: u64, uid: u64, model: &str, vector: [f32; 2]| {
            rmail_common::classifier_store::put_search_vector(
                &store, folder, validity, uid, model, &vector,
            )
            .unwrap()
        };
        put("INBOX", validity, uids[0], "m", [1.0, 0.0]);
        put("INBOX", validity, uids[1], "m", [0.8, 0.6]);
        put("INBOX", validity, uids[2], "m", [0.0, 1.0]);
        put("Archive", archive_validity, archived, "m", [0.6, 0.8]);
        put("INBOX", validity, 999, "m", [1.0, 0.0]); // deleted since
        put(
            "Archive",
            archive_validity,
            archived + 1,
            "other",
            [1.0, 0.0],
        );
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let path = format!("/api/folders/INBOX/messages/{}/related", uids[0]);
        let related = |response: &TestResponse| {
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            body["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    (
                        m["folder"].as_str().unwrap().to_string(),
                        m["subject"].as_str().unwrap().to_string(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let off = route(req("GET", &path, b"", cookie.clone()), &state).await;
        assert_eq!(off.status, 200);
        assert!(related(&off).is_empty(), "nothing while search is off");
        let mut prefs = rmail_common::classifier_store::prefs(&store).unwrap();
        prefs.search_enabled = true;
        rmail_common::classifier_store::set_prefs(&store, &prefs).unwrap();
        let on = route(req("GET", &path, b"", cookie), &state).await;
        assert_eq!(
            related(&on),
            vec![
                ("INBOX".to_string(), "Regatta".to_string()),
                ("Archive".to_string(), "Boat for sale".to_string()),
            ],
            "closest first, across folders, without the far one or the gone one"
        );
    }

    #[tokio::test]
    async fn search_by_meaning_ranks_the_folder_from_the_index() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (state.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let mut uids = Vec::new();
        for subject in ["Sailing club", "Invoice 7", "Harbour fees"] {
            let message = format!("From: a@b.test\r\nSubject: {subject}\r\n\r\nbody");
            uids.push(
                imap_state::deliver_message(&root, d, l, message.as_bytes())
                    .unwrap()
                    .1,
            );
        }
        let validity = imap_state::load_folder(&root, d, l, "INBOX")
            .unwrap()
            .0
            .uidvalidity;
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let path = "/api/folders/INBOX/messages?q=boats&semantic=1";
        let off = route(req("GET", path, b"", cookie.clone()), &state).await;
        assert_eq!(off.status, 409, "not turned on");

        let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
        rmail_common::settings::write_raw(
            &mut settings,
            &[
                (
                    "classifier.embed_model".to_string(),
                    Some(serde_json::json!("e.gguf")),
                ),
                (
                    "classifier.enabled".to_string(),
                    Some(serde_json::json!(true)),
                ),
            ]
            .into_iter()
            .collect(),
        )
        .unwrap();
        let store = rmail_common::classifier_store::open_or_create(&root, d, l).unwrap();
        let mut prefs = rmail_common::classifier_store::prefs(&store).unwrap();
        prefs.search_enabled = true;
        rmail_common::classifier_store::set_prefs(&store, &prefs).unwrap();

        let socket = rmail_common::classifier_control::socket_path(&root);
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (first, third) = (uids[0], uids[2]);
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            let reply = serde_json::json!({"ok": true, "data": {"results": [
                {"uidvalidity": validity, "uid": 998, "score": 2.0},
                {"uidvalidity": validity, "uid": third, "score": 0.8},
                {"uidvalidity": validity, "uid": first, "score": 0.7},
                {"uidvalidity": validity, "uid": 999, "score": 0.6},
                {"uidvalidity": validity + 1, "uid": first, "score": 0.5},
            ]}});
            write
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        });
        let found = route(req("GET", path, b"", cookie), &state).await;
        assert_eq!(
            found.status,
            200,
            "{}",
            String::from_utf8_lossy(&found.body)
        );
        let found: serde_json::Value = serde_json::from_slice(&found.body).unwrap();
        let subjects: Vec<&str> = found["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["subject"].as_str().unwrap())
            .collect();
        assert_eq!(
            subjects,
            ["Harbour fees", "Sailing club"],
            "closest first; gone and stale entries dropped"
        );
        let request = daemon.await.unwrap();
        assert_eq!(
            (request["command"].as_str(), request["folder"].as_str()),
            (Some("search"), Some("INBOX"))
        );
        assert_eq!(request["query"], "boats");
    }

    /// Compose takes what the server takes (`security.max_message_bytes`),
    /// and says so to the page.
    #[tokio::test]
    async fn compose_follows_the_message_size_limit() {
        use rmail_common::message_size::{max_attachment_bytes, max_message_bytes};
        let td = tempfile::tempdir().unwrap();
        let state = Arc::new(state(&td));
        imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: &'static str, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, path, &body, cookie), &state).await }
        };
        let settings = call("GET", "/api/compose/settings", vec![]).await.body;
        let settings: serde_json::Value = serde_json::from_slice(&settings).unwrap();
        assert_eq!(settings["max_attachment_bytes"], max_attachment_bytes());
        assert!(max_attachment_bytes() >= 25 * 1024 * 1024);

        // More than the request body limit of the other routes.
        let draft = |size: usize| {
            let data = "A".repeat(size / 4 * 4);
            format!(
                r#"{{"to":["a@b.test"],"attachments":[{{"filename":"f","content_type":"image/png","data":"{data}"}}]}}"#
            )
            .into_bytes()
        };
        let saved = call("POST", "/api/drafts", draft(MAX_BODY_BYTES + 1024)).await;
        assert_eq!(
            saved.status,
            200,
            "{}",
            String::from_utf8_lossy(&saved.body)
        );
        let refused = call("POST", "/api/drafts", draft(max_message_bytes() + 1024)).await;
        assert!(refused.status >= 400, "{}", refused.status);
        let refused = call("POST", "/api/drafts", draft(max_message_bytes() * 2)).await;
        assert_eq!(refused.status, 413);
        // The others keep the small limit.
        let refused = call("PUT", "/api/compose/settings", draft(MAX_BODY_BYTES + 1024)).await;
        assert_eq!(refused.status, 413);
    }

    #[tokio::test]
    async fn sending_goes_through_submission_and_keeps_a_copy() {
        use base64::Engine;
        let td = tempfile::tempdir().unwrap();
        let base = state(&td);
        let (root, d, l) = (base.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let (address, mut received) = fake_submission(root.clone()).await;
        let state = Arc::new(AppState {
            mail_root: base.mail_root.clone(),
            db_path: base.db_path.clone(),
            static_dir: base.static_dir.clone(),
            session_secret: base.session_secret.clone(),
            secure_cookies: false,
            throttle: AuthThrottle::default(),
            revoked: websession::RevocationList::default(),
            submission: Some(address),
            oauth: None,
            jmap_logins: Default::default(),
            shutdown: None,
            assist_limiter: Default::default(),
        });
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: &'static str, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, path, &body, cookie), &state).await }
        };
        let session: serde_json::Value =
            serde_json::from_slice(&call("GET", "/api/session", vec![]).await.body).unwrap();
        assert_eq!(session["can_send"], true);

        let (_, original) = imap_state::deliver_message(
            &root,
            d,
            l,
            b"From: a@b.test\r\nMessage-ID: <o1@b.test>\r\nSubject: Hi\r\n\r\nhello",
        )
        .unwrap();
        let draft: serde_json::Value = serde_json::from_slice(
            &call(
                "POST",
                "/api/drafts",
                br#"{"to":["a@b.test"],"subject":"Re: Hi","text":"draft"}"#.to_vec(),
            )
            .await
            .body,
        )
        .unwrap();
        assert_eq!(draft["folder"], "Drafts");
        let draft_uid = draft["uid"].as_u64().unwrap();
        let (folder, drafts) = imap_state::load_folder(&root, d, l, "Drafts").unwrap();
        assert!(drafts[0].flags.iter().any(|f| f == "\\Draft"));
        // A draft saved before Drafts was replaced is not a UID in the new one.
        let stale = serde_json::json!({
            "text": "draft", "draft_uid": draft_uid, "draft_uidvalidity": folder.uidvalidity + 1,
        });
        let saved = call("POST", "/api/drafts", stale.to_string().into_bytes()).await;
        let second: serde_json::Value = serde_json::from_slice(&saved.body).unwrap();
        assert_eq!(
            imap_state::load_folder(&root, d, l, "Drafts")
                .unwrap()
                .1
                .len(),
            2
        );
        // Nor is a file sent along that was seen in a folder replaced since.
        let (inbox, _) = imap_state::load_folder(&root, d, l, "INBOX").unwrap();
        for (validity, gone) in [(1, "message is gone"), (0, "attachment is gone")] {
            let forward = serde_json::json!({
                "text": "draft", "stored_attachments": [{
                    "folder": "INBOX", "uid": original, "index": 0,
                    "uidvalidity": inbox.uidvalidity + validity,
                }],
            });
            let refused = call("POST", "/api/drafts", forward.to_string().into_bytes()).await;
            assert_ne!(refused.status, 200);
            let body = String::from_utf8_lossy(&refused.body).into_owned();
            assert!(body.contains(gone), "{body}");
        }
        let again = serde_json::json!({
            "text": "draft", "draft_uid": second["uid"], "draft_uidvalidity": folder.uidvalidity,
        });
        let saved = call("POST", "/api/drafts", again.to_string().into_bytes()).await;
        let third: serde_json::Value = serde_json::from_slice(&saved.body).unwrap();
        let drafts = imap_state::load_folder(&root, d, l, "Drafts").unwrap().1;
        assert_eq!(drafts.len(), 2);
        imap_state::delete_message_by_uid(&root, d, l, "Drafts", third["uid"].as_u64().unwrap())
            .unwrap();

        let file = base64::engine::general_purpose::STANDARD.encode(b"report");
        let body = serde_json::json!({
            "to": ["Ann <a@b.test>"], "bcc": ["hidden@c.test"], "subject": "Re: Hi", "text": ".leading dot\nthanks",
            "in_reply_to": "<o1@b.test>", "references": "<o1@b.test>",
            "attachments": [{"filename": "r.txt", "content_type": "text/plain", "data": file}],
            "source": {"folder": "INBOX", "uid": original, "kind": "reply"},
            "draft_uid": draft_uid,
        });
        let sent = call("POST", "/api/send", body.to_string().into_bytes()).await;
        assert_eq!(sent.status, 200, "{}", String::from_utf8_lossy(&sent.body));
        let (envelope, data) = received.recv().await.unwrap();
        assert_eq!(
            envelope,
            vec![
                "MAIL FROM:<user@example.test>",
                "RCPT TO:<a@b.test>",
                "RCPT TO:<hidden@c.test>"
            ]
        );
        assert!(!data.contains("hidden@c.test"), "Bcc stays off the wire");
        assert!(data.contains("..leading dot"), "dot-stuffed");
        assert!(data.contains("In-Reply-To: <o1@b.test>"));

        let sent_folder = imap_state::load_folder(&root, d, l, "Sent").unwrap().1;
        assert_eq!(sent_folder.len(), 1);
        let copy = std::fs::read_to_string(&sent_folder[0].path).unwrap();
        assert!(
            copy.contains("Bcc: hidden@c.test"),
            "the Sent copy keeps Bcc"
        );
        assert!(
            imap_state::load_folder(&root, d, l, "Drafts")
                .unwrap()
                .1
                .is_empty(),
            "draft removed"
        );
        let inbox = imap_state::load_folder(&root, d, l, "INBOX").unwrap().1;
        assert!(inbox[0].flags.iter().any(|f| f == "\\Answered"));

        let refused = call(
            "POST",
            "/api/send",
            br#"{"to":["blocked@b.test"],"subject":"x","text":"y"}"#.to_vec(),
        )
        .await;
        assert_eq!(refused.status, 422);
        assert!(String::from_utf8_lossy(&refused.body).contains("550 5.1.1 Recipient rejected"));
        let empty = call(
            "POST",
            "/api/send",
            br#"{"to":[],"subject":"x","text":"y"}"#.to_vec(),
        )
        .await;
        assert_eq!(empty.status, 422);
        let injected = call(
            "POST",
            "/api/send",
            b"{\"to\":[\"a@b.test\\r\\nRCPT TO:<x@y.test>\"],\"text\":\"y\"}".to_vec(),
        )
        .await;
        assert_eq!(injected.status, 422);
    }

    #[tokio::test]
    async fn html_compose_identities_scheduling_and_suggestions() {
        let td = tempfile::tempdir().unwrap();
        let base = state(&td);
        let (root, d, l) = (base.mail_root.clone(), "example.test", "user");
        imap_state::init_account(&root, d, l).unwrap();
        let (address, mut received) = fake_submission(root.clone()).await;
        let state = Arc::new(AppState {
            mail_root: base.mail_root.clone(),
            db_path: base.db_path.clone(),
            static_dir: base.static_dir.clone(),
            session_secret: base.session_secret.clone(),
            secure_cookies: false,
            throttle: AuthThrottle::default(),
            revoked: websession::RevocationList::default(),
            submission: Some(address),
            oauth: None,
            jmap_logins: Default::default(),
            shutdown: None,
            assist_limiter: Default::default(),
        });
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: String, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, &path, &body, cookie), &state).await }
        };
        let json = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).unwrap();

        // The default identity gets a name and an HTML signature.
        let identities = json(&call("GET", "/api/identities".into(), vec![]).await.body);
        let id = identities[0]["id"].as_str().unwrap().to_string();
        assert_eq!(identities[0]["email"], "user@example.test");
        let saved = call(
            "PUT",
            format!("/api/identities/{id}"),
            br#"{"name":"Ulla User","html_signature":"<div><b>Ulla</b><script>x()</script></div>"}"#.to_vec(),
        )
        .await;
        assert_eq!(saved.status, 204);
        let identities = json(&call("GET", "/api/identities".into(), vec![]).await.body);
        assert_eq!(identities[0]["html_signature"], "<div><b>Ulla</b></div>");
        assert_eq!(identities[0]["text_signature"], "Ulla");

        // Preferences round-trip and are normalized.
        let prefs = json(
            &call(
                "PUT",
                "/api/compose/settings".into(),
                br#"{"format":"text","language":"da","undo_seconds":10}"#.to_vec(),
            )
            .await
            .body,
        );
        assert_eq!(prefs["language"], "da");
        let prefs = json(
            &call("GET", "/api/compose/settings".into(), vec![])
                .await
                .body,
        );
        assert_eq!(prefs["format"], "text");

        // An HTML message goes out as text + HTML with the image inline.
        let body = serde_json::json!({
            "to": ["Ann <ann@b.test>"], "subject": "Hi", "identity_id": id,
            "html": "<div>Hello <b>Ann</b><img src=\"data:image/png;base64,iVBORw0KGgo=\"></div><img src=x onerror=alert(1)>",
        });
        let sent = call("POST", "/api/send".into(), body.to_string().into_bytes()).await;
        assert_eq!(sent.status, 200, "{}", String::from_utf8_lossy(&sent.body));
        let (_, data) = received.recv().await.unwrap();
        assert!(data.contains("From: \"Ulla User\" <user@example.test>"));
        assert!(data.contains("multipart/alternative"));
        assert!(data.contains("multipart/related"));
        assert!(!data.contains("onerror"));
        let parsed = rmail_common::mime::parse_message(data.replace('\n', "\r\n").as_bytes());
        assert_eq!(parsed.text_body, "Hello Ann");

        // Suggestions know the recipient now.
        let found = json(&call("GET", "/api/contacts?q=an".into(), vec![]).await.body);
        assert_eq!(found[0]["email"], "ann@b.test");
        assert_eq!(found[0]["name"], "Ann");

        // With a delay the message waits; cancelling turns it into a draft.
        let body = serde_json::json!({
            "to": ["ann@b.test"], "bcc": ["hidden@c.test"], "subject": "Later", "html": "<p>later</p>", "delay": 30,
        });
        let held = json(
            &call("POST", "/api/send".into(), body.to_string().into_bytes())
                .await
                .body,
        );
        let held_id = held["scheduled"]["id"].as_str().unwrap().to_string();
        let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
        assert_eq!(list[0]["subject"], "Later");
        assert_eq!(list[0]["recipients"].as_array().unwrap().len(), 2);
        let sent_before = imap_state::load_folder(&root, d, l, "Sent")
            .unwrap()
            .1
            .len();
        db::add_mailbox(
            &state.db_path,
            "other@example.test",
            Some("plain:x"),
            None,
            None,
        )
        .unwrap();
        let other = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "other@example.test")
        ));
        let stranger = route(
            req(
                "POST",
                &format!("/api/scheduled/{held_id}/cancel"),
                b"",
                other,
            ),
            &state,
        )
        .await;
        assert_ne!(stranger.status, 200, "only the sender may cancel");
        // Once some recipients have it, it can no longer be taken back.
        let entry = root.join("outbound/held").join(format!("{held_id}.json"));
        let waiting = std::fs::read_to_string(&entry).unwrap();
        std::fs::write(
            &entry,
            waiting.replace("\"partly_sent\":false", "\"partly_sent\":true"),
        )
        .unwrap();
        let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
        assert_eq!(list[0]["cancellable"], false);
        assert_eq!(list[0]["stoppable"], true);
        let late = call("POST", format!("/api/scheduled/{held_id}/cancel"), vec![]).await;
        assert_eq!(late.status, 409);
        // A notice that cannot be stored shows here instead.
        let failed = r#""unreported":[{"address":"ann@b.test","reason":"550 gone"}]"#;
        let unreported = waiting.replace("\"unreported\":[]", failed);
        assert_ne!(unreported, waiting);
        for (partly_sent, cancellable) in [("true", false), ("false", true)] {
            let text = unreported.replace(
                "\"partly_sent\":false",
                &format!("\"partly_sent\":{partly_sent}"),
            );
            std::fs::write(&entry, text).unwrap();
            let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
            let problem = list[0]["problem"].as_str().unwrap();
            assert!(
                problem.starts_with("Not sent to ann@b.test: 550 gone. "),
                "{problem}"
            );
            assert_eq!(list[0]["cancellable"], cancellable);
        }
        // A message there is no room to give back stays where it is.
        imap_state::set_storage_quota(&root, d, l, Some(10)).unwrap();
        let no_room = call("POST", format!("/api/scheduled/{held_id}/cancel"), vec![]).await;
        assert_eq!(no_room.status, 500);
        assert!(entry.exists());
        imap_state::set_storage_quota(&root, d, l, None).unwrap();
        std::fs::write(&entry, &waiting).unwrap();
        // While the worker is at it, it cannot be taken back either.
        let claim = rmail_common::hold::Claim::take(&root, &held_id).unwrap();
        assert!(matches!(claim, rmail_common::hold::Taken::Claimed(_)));
        for action in ["cancel", "stop"] {
            let busy = call("POST", format!("/api/scheduled/{held_id}/{action}"), vec![]).await;
            assert_eq!(busy.status, 409);
            let reason = String::from_utf8(busy.body).unwrap();
            assert!(reason.contains("being sent right now"), "{reason}");
        }
        let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
        assert_eq!(list[0]["id"], *held_id, "it stays listed");
        drop(claim);
        // It was not sent at all, so there is nothing to stop.
        let stop = call("POST", format!("/api/scheduled/{held_id}/stop"), vec![]).await;
        assert_eq!(stop.status, 409);
        let draft = json(
            &call("POST", format!("/api/scheduled/{held_id}/cancel"), vec![])
                .await
                .body,
        );
        assert_eq!(draft["folder"], "Drafts");
        let drafts = imap_state::load_folder(&root, d, l, "Drafts").unwrap().1;
        let copy = std::fs::read_to_string(&drafts[0].path).unwrap();
        assert!(copy.contains("Bcc: hidden@c.test"), "the draft keeps Bcc");
        assert_eq!(
            imap_state::load_folder(&root, d, l, "Sent")
                .unwrap()
                .1
                .len(),
            sent_before - 1
        );
        assert!(
            json(&call("GET", "/api/scheduled".into(), vec![]).await.body)
                .as_array()
                .unwrap()
                .is_empty()
        );
        let again = call("POST", format!("/api/scheduled/{held_id}/cancel"), vec![]).await;
        assert_eq!(again.status, 404);

        // One nobody tries to send says so, once it is clearly late.
        for (late, told) in [(60, false), (3600, true)] {
            let mut due: rmail_common::hold::Held = serde_json::from_str(&waiting).unwrap();
            due.release_at = chrono::Utc::now().timestamp() - late;
            let due = rmail_common::hold::hold(&root, due, b"Subject: Late\r\n\r\nx").unwrap();
            let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
            let problem = list[0]["problem"].as_str().unwrap_or_default();
            assert_eq!(problem.contains("administrator"), told, "{problem}");
            assert!(rmail_common::hold::cancel(&root, &due.id).unwrap());
        }

        // One that may have been sent is not sent again if they say so.
        let mut unsure: rmail_common::hold::Held = serde_json::from_str(&waiting).unwrap();
        unsure.unconfirmed = 1;
        let unsure = rmail_common::hold::hold(&root, unsure, b"Subject: Later\r\n\r\nx").unwrap();
        let list = json(&call("GET", "/api/scheduled".into(), vec![]).await.body);
        let problem = list[0]["problem"].as_str().unwrap();
        assert!(problem.starts_with("May have been sent"), "{problem}");
        assert_eq!(list[0]["stoppable"], true);
        let stop = format!("/api/scheduled/{}/stop", unsure.id);
        let other = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "other@example.test")
        ));
        let stranger = route(req("POST", &stop, b"", other), &state).await;
        assert_eq!(stranger.status, 404);
        assert_eq!(call("POST", stop.clone(), vec![]).await.status, 204);
        assert_eq!(call("POST", stop, vec![]).await.status, 404);
        assert!(
            rmail_common::hold::get(&root, &unsure.id)
                .unwrap()
                .is_none()
        );

        // The draft's HTML comes back cleaned for the editor.
        let source = json(
            &call(
                "GET",
                format!("/api/folders/Drafts/messages/{}/compose", draft["uid"]),
                vec![],
            )
            .await
            .body,
        );
        assert_eq!(source["html"], "<p>later</p>");
    }

    #[tokio::test]
    async fn reading_organizing_and_ai_endpoints() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (&state.mail_root, "example.test", "user");
        imap_state::init_account(root, d, l).unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: String, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, &path, &body, cookie), &state).await }
        };
        let json = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).unwrap();

        for n in 0..5 {
            let raw = format!("From: a@b.test\r\nSubject: Note {n}\r\n\r\nbody {n}");
            imap_state::deliver_message(root, d, l, raw.as_bytes()).unwrap();
        }
        let with_files = b"From: s@b.test\r\nSubject: Files\r\nContent-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--x\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=\"pic.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n--x\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=\"evil.html\"\r\n\r\n<script>alert(1)</script>\r\n--x--\r\n";
        let (_, files_uid) = imap_state::deliver_message(root, d, l, with_files).unwrap();

        // Paging reports the folder total; search narrows it.
        let page = json(
            &call(
                "GET",
                "/api/folders/INBOX/messages?limit=2&offset=1".into(),
                vec![],
            )
            .await
            .body,
        );
        assert_eq!(page["total"], 6);
        assert_eq!(page["messages"].as_array().unwrap().len(), 2);
        let found = json(
            &call(
                "GET",
                "/api/folders/INBOX/messages?q=note%203".into(),
                vec![],
            )
            .await
            .body,
        );
        assert_eq!(found["total"], 1);

        // Attachments: listed, downloaded under a sandbox, previewed only when safe.
        let detail = json(
            &call(
                "GET",
                format!("/api/folders/INBOX/messages/{files_uid}"),
                vec![],
            )
            .await
            .body,
        );
        assert_eq!(detail["text_body"], "see attached");
        let attachments = detail["attachments"].as_array().unwrap();
        assert_eq!(attachments.len(), 2);
        let png = attachments[0]["index"].as_u64().unwrap();
        let html = attachments[1]["index"].as_u64().unwrap();
        let shown = call(
            "GET",
            format!("/api/folders/INBOX/messages/{files_uid}/attachments/{png}?inline=1"),
            vec![],
        )
        .await;
        assert_eq!(shown.status, 200);
        assert_eq!(shown.header("content-type"), "image/png");
        assert!(shown.header("content-disposition").starts_with("inline"));
        assert!(
            shown
                .header("content-security-policy")
                .starts_with("sandbox")
        );
        let script = call(
            "GET",
            format!("/api/folders/INBOX/messages/{files_uid}/attachments/{html}?inline=1"),
            vec![],
        )
        .await;
        assert_eq!(script.header("content-type"), "application/octet-stream");
        assert!(
            script
                .header("content-disposition")
                .starts_with("attachment; filename=\"evil.html\"")
        );
        let missing = call(
            "GET",
            format!("/api/folders/INBOX/messages/{files_uid}/attachments/9"),
            vec![],
        )
        .await;
        assert_eq!(missing.status, 404);

        // Raw source, as text or as an .eml download.
        let raw = call(
            "GET",
            format!("/api/folders/INBOX/messages/{files_uid}/raw"),
            vec![],
        )
        .await;
        assert!(raw.header("content-type").starts_with("text/plain"));
        assert!(String::from_utf8_lossy(&raw.body).starts_with("From: s@b.test\r\nSubject: Files"));
        let eml = call(
            "GET",
            format!("/api/folders/INBOX/messages/{files_uid}/raw?download=1"),
            vec![],
        )
        .await;
        assert_eq!(eml.header("content-type"), "message/rfc822");

        // Bulk: star, move to an existing folder only, junk.
        let uids: Vec<u64> = page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["uid"].as_u64().unwrap())
            .collect();
        let bulk = |body: String| {
            call(
                "POST",
                "/api/folders/INBOX/messages/bulk".into(),
                body.into_bytes(),
            )
        };
        assert_eq!(
            bulk(format!(r#"{{"action":"flag","uids":[{}]}}"#, uids[0]))
                .await
                .status,
            204
        );
        let (_, inbox) = imap_state::load_folder(root, d, l, "INBOX").unwrap();
        assert!(
            inbox
                .iter()
                .find(|m| m.uid == uids[0])
                .unwrap()
                .flags
                .iter()
                .any(|f| f == "\\Flagged")
        );
        assert_eq!(
            bulk(format!(
                r#"{{"action":"move","uids":[{}],"target":"Nope"}}"#,
                uids[0]
            ))
            .await
            .status,
            422
        );
        assert_eq!(
            call(
                "POST",
                "/api/folders".into(),
                br#"{"name":"Projects"}"#.to_vec()
            )
            .await
            .status,
            201
        );
        assert_eq!(
            bulk(format!(
                r#"{{"action":"move","uids":[{}],"target":"Projects"}}"#,
                uids[0]
            ))
            .await
            .status,
            200
        );
        assert_eq!(
            imap_state::load_folder(root, d, l, "Projects")
                .unwrap()
                .1
                .len(),
            1
        );
        assert_eq!(
            bulk(format!(r#"{{"action":"junk","uids":[{}]}}"#, uids[1]))
                .await
                .status,
            200
        );
        assert_eq!(
            imap_state::load_folder(root, d, l, "Junk").unwrap().1.len(),
            1
        );

        // Folders: create, rename and delete the user's own; never INBOX or system folders.
        assert_eq!(
            call(
                "POST",
                "/api/folders".into(),
                br#"{"name":"../x"}"#.to_vec()
            )
            .await
            .status,
            422
        );
        assert_eq!(
            call(
                "POST",
                "/api/folders".into(),
                br#"{"name":"inbox"}"#.to_vec()
            )
            .await
            .status,
            422
        );
        assert_eq!(
            call(
                "PATCH",
                "/api/folders/Projects".into(),
                br#"{"name":"Work"}"#.to_vec()
            )
            .await
            .status,
            204
        );
        assert_eq!(
            call(
                "PATCH",
                "/api/folders/Junk".into(),
                br#"{"name":"Spam"}"#.to_vec()
            )
            .await
            .status,
            404
        );
        assert_eq!(
            call("DELETE", "/api/folders/INBOX".into(), vec![])
                .await
                .status,
            404
        );
        assert_eq!(
            call("DELETE", "/api/folders/Work".into(), vec![])
                .await
                .status,
            204
        );

        // AI actions: unavailable without a model, then gated on consent.
        let ai = |action: &'static str| {
            call(
                "POST",
                format!("/api/folders/INBOX/messages/{files_uid}/ai"),
                format!(r#"{{"action":"{action}"}}"#).into_bytes(),
            )
        };
        assert_eq!(ai("labels").await.status, 409);
        let mut conn = rmail_common::settings::open(&state.db_path).unwrap();
        rmail_common::settings::write_raw(
            &mut conn,
            &[
                (
                    "classifier.enabled".to_string(),
                    Some(serde_json::Value::from(true)),
                ),
                (
                    "classifier.chat_provider".to_string(),
                    Some(serde_json::Value::from("jev")),
                ),
            ]
            .into_iter()
            .collect(),
        )
        .unwrap();
        assert_eq!(ai("summary").await.status, 409, "Jev cannot summarize");
        let refused = ai("labels").await;
        assert_eq!(refused.status, 403);
        assert_eq!(String::from_utf8_lossy(&refused.body), "consent:typesafe");
        let overview = json(&call("GET", "/api/organize".into(), vec![]).await.body);
        assert_eq!(
            (
                overview["ai_labels"].as_bool(),
                overview["ai_summary"].as_bool()
            ),
            (Some(true), Some(false))
        );
        call(
            "PUT",
            "/api/organize".into(),
            br#"{"enabled":false,"cloud_consent":true}"#.to_vec(),
        )
        .await;
        // Consented, but no classifier daemon is running in the test.
        assert_eq!(ai("labels").await.status, 502);
    }

    #[tokio::test]
    async fn labels_are_their_own_setting_and_suggest_folders() {
        use rmail_common::classifier_store as store;
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (&state.mail_root, "example.test", "user");
        imap_state::init_account(root, d, l).unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let call = |method: &'static str, path: String, body: Vec<u8>| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move { route(req(method, &path, &body, cookie), &state).await }
        };
        let json = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).unwrap();

        let saved = call(
            "PUT",
            "/api/organize".into(),
            br#"{"enabled":false,"labels_enabled":true,"labels":[{"name":"To do","description":"Needs a reply"},{"name":"Invoices"}]}"#.to_vec(),
        )
        .await;
        assert_eq!(saved.status, 204);
        let conn = store::open_existing(root, d, l).unwrap().unwrap();
        let prefs = store::prefs(&conn).unwrap();
        assert!(
            prefs.labels_enabled && !prefs.enabled,
            "labels do not need folder suggestions"
        );

        let overview = json(&call("GET", "/api/organize".into(), vec![]).await.body);
        assert_eq!(overview["labels_enabled"], true);
        assert_eq!(overview["labels"][0]["keyword"], "To_do");
        assert_eq!(
            overview["labels_available"], false,
            "no fallback model is configured"
        );
        assert_eq!(overview["labels"][0]["origin"], "user");
        let starter = overview["labels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"] == "Receipts")
            .expect("starter labels are seeded when labels are turned on");
        assert_eq!(starter["origin"], "starter");

        let duplicate = call(
            "PUT",
            "/api/organize".into(),
            br#"{"enabled":false,"labels":[{"name":"A"},{"name":"a"}]}"#.to_vec(),
        )
        .await;
        assert_eq!(duplicate.status, 422);
        // Saving folder preferences alone keeps labels on.
        call(
            "PUT",
            "/api/organize".into(),
            br#"{"enabled":false}"#.to_vec(),
        )
        .await;
        assert!(store::prefs(&conn).unwrap().labels_enabled);

        // A label on a message can be removed from webmail; system flags cannot be touched.
        let (_, uid) = imap_state::deliver_message(root, d, l, b"Subject: x\r\n\r\ny").unwrap();
        store::set_keyword(root, d, l, "INBOX", uid, "To_do", true).unwrap();
        // The message list names the labels a message carries.
        let listed = json(
            &call("GET", "/api/folders/INBOX/messages".into(), vec![])
                .await
                .body,
        );
        assert_eq!(listed["messages"][0]["labels"][0]["name"], "To do");
        assert_eq!(listed["messages"][0]["labels"][0]["keyword"], "To_do");
        let path = format!("/api/folders/INBOX/messages/{uid}");
        let removed = call(
            "PATCH",
            path.clone(),
            br#"{"keywords":{"To_do":false}}"#.to_vec(),
        )
        .await;
        assert_eq!(removed.status, 204);
        let (_, messages) = imap_state::load_folder(root, d, l, "INBOX").unwrap();
        assert!(!messages[0].flags.iter().any(|f| f == "To_do"));
        let system = call(
            "PATCH",
            path,
            br#"{"keywords":{"\\Deleted":true}}"#.to_vec(),
        )
        .await;
        assert_eq!(system.status, 400);

        // A label used often, with no folder of that name, is offered as a folder.
        for uid in 0..10 {
            store::record_labels(&conn, 1, 100 + uid, &[("Invoices".into(), 0.9)]).unwrap();
        }
        let overview = json(&call("GET", "/api/organize".into(), vec![]).await.body);
        assert_eq!(overview["folder_ideas"][0]["label"], "Invoices");
        assert_eq!(overview["folder_ideas"][0]["count"], 10);
        // Folders are only created from a stored label, inside an existing folder.
        let unknown = call(
            "POST",
            "/api/organize/folders".into(),
            br#"{"label":"../etc"}"#.to_vec(),
        )
        .await;
        assert_eq!(unknown.status, 422);
        let no_parent = call(
            "POST",
            "/api/organize/folders".into(),
            br#"{"label":"Invoices","parent":"Nope"}"#.to_vec(),
        )
        .await;
        assert_eq!(no_parent.status, 422);
        imap_state::create_folder(root, d, l, "Money").unwrap();
        let created = call(
            "POST",
            "/api/organize/folders".into(),
            br#"{"label":"Invoices","parent":"Money"}"#.to_vec(),
        )
        .await;
        assert_eq!(created.status, 200);
        assert_eq!(json(&created.body)["folder"], "Money/Invoices");
        let overview = json(&call("GET", "/api/organize".into(), vec![]).await.body);
        assert_eq!(overview["folder_ideas"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn organize_asks_for_cloud_consent_per_provider() {
        use rmail_common::classifier_store as store;
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (&state.mail_root, "example.test", "user");
        imap_state::init_account(root, d, l).unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));
        let get = |state: Arc<AppState>, cookie: Option<String>| async move {
            let response = route(req("GET", "/api/organize", b"", cookie), &state).await;
            serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()
        };

        // Everything local: nothing to consent to.
        let local = get(state.clone(), cookie.clone()).await;
        assert_eq!(local["cloud_providers"], serde_json::json!([]));
        assert_eq!(local["cloud_consent"], false);

        let mut conn = rmail_common::settings::open(&state.db_path).unwrap();
        rmail_common::settings::write_raw(
            &mut conn,
            &[(
                "classifier.embed_provider".to_string(),
                Some(serde_json::Value::from("openrouter")),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap();
        let cloud = get(state.clone(), cookie.clone()).await;
        assert_eq!(cloud["cloud_providers"], serde_json::json!(["openrouter"]));
        assert_eq!(cloud["cloud_consent"], false);
        assert_eq!(cloud["cloud_required"], true);

        let put = |body: &'static [u8]| {
            let (state, cookie) = (state.clone(), cookie.clone());
            async move {
                route(req("PUT", "/api/organize", body, cookie), &state)
                    .await
                    .status
            }
        };
        assert_eq!(put(br#"{"enabled":true,"cloud_consent":true}"#).await, 204);
        assert_eq!(
            get(state.clone(), cookie.clone()).await["cloud_consent"],
            true
        );
        let prefs = || store::prefs(&store::open_existing(root, d, l).unwrap().unwrap()).unwrap();
        assert_eq!(prefs().cloud_consent, vec!["openrouter".to_string()]);

        // Saving folders without the field keeps the decision.
        assert_eq!(put(br#"{"enabled":true}"#).await, 204);
        assert_eq!(prefs().cloud_consent, vec!["openrouter".to_string()]);

        assert_eq!(put(br#"{"enabled":true,"cloud_consent":false}"#).await, 204);
        assert!(prefs().cloud_consent.is_empty());
    }

    #[tokio::test]
    async fn organize_opt_in_suggestions_accept_and_dismiss() {
        use rmail_common::classifier_store as store;
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let (root, d, l) = (&state.mail_root, "example.test", "user");
        imap_state::init_account(root, d, l).unwrap();
        imap_state::create_folder(root, d, l, "Receipts").unwrap();
        let cookie = Some(format!(
            "{SESSION_COOKIE}={}",
            sign_session(&state, "user@example.test")
        ));

        let before = route(req("GET", "/api/organize", b"", cookie.clone()), &state).await;
        assert_eq!(before.status, 200);
        let body = String::from_utf8(before.body).unwrap();
        assert!(body.contains("\"enabled\":false"), "{body}");
        assert!(body.contains("\"name\":\"Receipts\""), "{body}");
        assert!(
            !body.contains("\"name\":\"Sent\""),
            "special-use folders are not offered: {body}"
        );
        assert!(
            store::open_existing(root, d, l).unwrap().is_none(),
            "reading does not opt in"
        );

        let saved = route(
            req(
                "PUT",
                "/api/organize",
                br#"{"enabled":true,"excluded_folders":["Nope"],"autofile_folders":["Receipts"]}"#,
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(saved.status, 204);
        let conn = store::open_existing(root, d, l).unwrap().unwrap();
        let prefs = store::prefs(&conn).unwrap();
        assert!(prefs.enabled);
        assert!(
            prefs.excluded_folders.is_empty(),
            "unknown folders are dropped"
        );
        assert_eq!(prefs.autofile_folders, vec!["Receipts".to_string()]);

        // Simulate the daemon's work: two INBOX messages with suggestions.
        let mut uids = Vec::new();
        for subject in ["Receipt one", "Receipt two"] {
            let data = format!("From: shop@example.net\r\nSubject: {subject}\r\n\r\nthanks");
            let (uidvalidity, uid) =
                imap_state::deliver_message(root, d, l, data.as_bytes()).unwrap();
            store::record_suggestion(
                &conn,
                &store::Suggestion {
                    uidvalidity,
                    uid,
                    folder: "Receipts".into(),
                    score: 0.9,
                    method: "knn".into(),
                    state: "pending".into(),
                    sender: "shop@example.net".into(),
                    created_at: store::now(),
                },
            )
            .unwrap();
            store::set_keyword(root, d, l, "INBOX", uid, store::SUGGESTED_KEYWORD, true).unwrap();
            uids.push(uid);
        }

        let list = route(
            req("GET", "/api/folders/INBOX/messages", b"", cookie.clone()),
            &state,
        )
        .await;
        let body = String::from_utf8(list.body).unwrap();
        assert_eq!(
            body.matches("\"suggestion\":{\"folder\":\"Receipts\"")
                .count(),
            2,
            "{body}"
        );

        let accepted = route(
            req(
                "POST",
                &format!("/api/suggestions/{}/accept", uids[0]),
                b"",
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(accepted.status, 200);
        let (_, receipts) = imap_state::load_folder(root, d, l, "Receipts").unwrap();
        assert_eq!(receipts.len(), 1);

        let dismissed = route(
            req(
                "POST",
                &format!("/api/suggestions/{}/dismiss", uids[1]),
                b"",
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(dismissed.status, 204);
        let again = route(
            req(
                "POST",
                &format!("/api/suggestions/{}/accept", uids[1]),
                b"",
                cookie.clone(),
            ),
            &state,
        )
        .await;
        assert_eq!(
            again.status, 409,
            "dismissed suggestions cannot be accepted"
        );
        let (_, inbox) = imap_state::load_folder(root, d, l, "INBOX").unwrap();
        assert_eq!(inbox.len(), 1);
        assert!(!inbox[0].flags.iter().any(|f| f == store::SUGGESTED_KEYWORD));
        assert_eq!(
            store::dismissals(&conn).unwrap()["shop@example.net"],
            vec!["Receipts".to_string()]
        );

        let other = route(
            req("POST", "/api/suggestions/abc/accept", b"", cookie.clone()),
            &state,
        )
        .await;
        assert_eq!(other.status, 404);
        let anonymous = route(req("GET", "/api/organize", b"", None), &state).await;
        assert_eq!(anonymous.status, 401);
    }

    #[tokio::test]
    async fn indexed_search_pages_decodes_and_follows_new_mail() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let deliver = |raw: &str| {
            maildir::deliver(&state.mail_root, "example.test", "user", raw.as_bytes()).unwrap();
        };
        for n in 0..5 {
            deliver(&format!(
                "From: a@b.test\r\nSubject: Invoice {n}\r\n\r\ntotals {n}"
            ));
        }
        deliver(
            "From: c@d.test\r\nSubject: Lunch\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9 receipt attached",
        );
        deliver("From: e@f.test\r\nSubject: Other\r\n\r\nnothing relevant");
        let token = sign_session(&state, "user@example.test");
        let cookie = Some(format!("{SESSION_COOKIE}={token}"));
        let search = |query: &str| {
            let state = state.clone();
            let cookie = cookie.clone();
            let path = format!("/api/folders/INBOX/messages?{query}");
            async move {
                let response = route(req("GET", &path, b"", cookie), &state).await;
                assert_eq!(response.status, 200);
                let page: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                (
                    page["total"].as_u64().unwrap(),
                    page["messages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|m| m["subject"].as_str().unwrap().to_string())
                        .collect::<Vec<_>>(),
                )
            }
        };

        // Newest first; the total counts all matches while the page is a window.
        let (total, all) = search("q=INVOICE&limit=10").await;
        assert_eq!(total, 5);
        assert_eq!(all.len(), 5);
        let (total, window) = search("q=invoice&limit=2&offset=3").await;
        assert_eq!(total, 5);
        assert_eq!(window, all[3..5]);
        // Text is searched decoded: the quoted-printable body matches "café".
        assert_eq!(search("q=caf%C3%A9").await, (1, vec!["Lunch".to_string()]));
        assert_eq!(
            search("q=totals%203").await,
            (1, vec!["Invoice 3".to_string()])
        );
        // Repeating a search (now served from the index) gives the same answer.
        assert_eq!(search("q=invoice&limit=10").await, (total, all.clone()));
        assert!(
            rmail_common::search_index::index_path(&state.mail_root, "example.test", "user")
                .exists()
        );
        // New mail is found; needles too short for the index still work.
        deliver("From: g@h.test\r\nSubject: Invoice F\r\n\r\nlate");
        assert_eq!(search("q=invoice&limit=10").await.0, 6);
        assert_eq!(search("q=zz").await.0, 0);
        assert_eq!(search("q=g@").await.0, 1);
    }

    /// Lists and single messages read no more of a folder ten times as large.
    #[tokio::test]
    async fn requests_do_not_read_the_whole_folder() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        let mut steps = Vec::new();
        for (local, messages) in [("few", 100), ("many", 1000)] {
            let address = format!("{local}@example.test");
            db::add_mailbox(&state.db_path, &address, Some("plain:secret"), None, None).unwrap();
            imap_state::init_account(&state.mail_root, "example.test", local).unwrap();
            for _ in 0..messages {
                imap_state::append_message(
                    &state.mail_root,
                    "example.test",
                    local,
                    "INBOX",
                    b"Subject: x\r\n\r\nbody",
                    Vec::new(),
                )
                .unwrap();
            }
            let token = sign_session(&state, &address);
            let cookie = Some(format!("{SESSION_COOKIE}={token}"));
            let database = imap_state::state_db_path(&state.mail_root, "example.test", local);
            for path in [
                "/api/folders",
                "/api/folders/INBOX/messages?limit=20",
                "/api/folders/INBOX/messages?limit=20&offset=50",
                "/api/folders/INBOX/messages/30",
                "/api/folders/INBOX/messages/30/raw",
            ] {
                // The least of a few times, as in `work::least`.
                let mut least = u64::MAX;
                for _ in 0..3 {
                    let before = work::steps(&database);
                    let response = route(req("GET", path, b"", cookie.clone()), &state).await;
                    assert_eq!(response.status, 200, "{path}");
                    least = least.min(work::steps(&database) - before);
                }
                steps.push((path, least));
            }
        }
        let (few, many) = steps.split_at(steps.len() / 2);
        for ((path, few), (_, many)) in few.iter().zip(many) {
            assert!(many <= &(few + 20), "{path}: {few} steps, then {many}");
        }
    }
}
