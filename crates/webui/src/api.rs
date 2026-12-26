//! HTTP API of the admin console: an axum router with authentication, CSRF
//! and security-header middleware. Data access helpers live in `main.rs`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rmail_common::activity::Actor;
use rmail_common::http::Peer;
use rmail_common::throttle::{Attempt, AuthThrottle};
use rmail_common::{two_factor, websession};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite};

use crate::*;

pub(crate) mod activity_log;
pub(crate) mod alerts;
mod backups;
pub(crate) mod certificates;
pub(crate) mod checkup;
mod discovery;
pub(crate) mod dnscheck;
mod feedback;
mod messages;
mod organization;
mod queue;
pub(crate) mod security;
pub(crate) mod services;
mod setup_guide;

pub(crate) const SESSION_COOKIE: &str = "rmail_admin";
const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
/// Mutating requests must carry this header. Browsers cannot add custom
/// headers to cross-site form posts, so this blocks CSRF for both cookie and
/// Basic authentication.
pub(crate) const CSRF_HEADER: &str = "x-rmail-admin";
const BASIC_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_BODY_BYTES: usize = 1024 * 1024;
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

pub(crate) struct AdminState {
    pub mail_root: PathBuf,
    pub db_path: Option<String>,
    /// Credentials loaded at startup; the settings database is checked first
    /// on every login, so later changes take effect without a restart.
    pub file_admin: Option<(String, String)>,
    /// Names the console may be opened under for the first-run setup, besides
    /// localhost and plain addresses (see `setup_host_allowed`).
    pub setup_hosts: Vec<String>,
    /// Where the plain-HTTP listener redirects to; `None` keeps the host.
    pub http_redirect_url: Option<String>,
    pub readiness: ReadinessConfig,
    /// Re-read readiness settings from here so edits show up without restart.
    pub config_path: Option<String>,
    pub secure_cookies: bool,
    pub session_key: Vec<u8>,
    pub throttle: AuthThrottle,
    pub revoked: websession::RevocationList,
    basic_cache: Mutex<HashMap<[u8; 32], Instant>>,
    downloads: organization::Downloads,
    pub(crate) checkup: checkup::Cache,
    restore: backups::Slot,
    pub(crate) dns_checks: dnscheck::Cache,
    failed_sign_ins: Arc<activity::FailedSignIns>,
    scripts: activity_log::Scripts,
}

impl AdminState {
    pub fn new(
        mail_root: PathBuf,
        db_path: Option<String>,
        file_admin: Option<(String, String)>,
        readiness: ReadinessConfig,
    ) -> Self {
        let mut session_key = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut session_key);
        Self {
            mail_root,
            db_path,
            file_admin,
            setup_hosts: Vec::new(),
            http_redirect_url: None,
            readiness,
            config_path: None,
            secure_cookies: false,
            session_key,
            throttle: AuthThrottle::default(),
            revoked: websession::RevocationList::default(),
            basic_cache: Mutex::new(HashMap::new()),
            downloads: organization::Downloads::default(),
            checkup: checkup::Cache::default(),
            restore: backups::Slot::default(),
            dns_checks: dnscheck::Cache::default(),
            failed_sign_ins: Default::default(),
            scripts: Default::default(),
        }
    }
}

type Shared = Arc<AdminState>;

pub(crate) fn router(state: Shared) -> Router {
    let protected = Router::new()
        .route("/stats", get(stats))
        .route("/metrics", get(metrics))
        .route("/dmarc", get(dmarc))
        .route("/logs", get(logs))
        .route("/api/overview", get(overview))
        .route("/api/queue", get(queue::listing))
        .route("/api/queue/summary", get(queue::summary))
        .route("/api/queue/names", get(queue::names))
        .route("/api/queue/action", post(queue::action))
        .route("/api/messages", get(messages::search))
        .route("/api/messages/show", get(messages::show))
        .route(
            "/api/accounts",
            get(accounts)
                .post(save_account)
                .patch(update_account)
                .delete(delete_account),
        )
        .route("/api/accounts/two-factor-reset", post(reset_two_factor))
        .route("/api/accounts/resource", post(set_resource))
        .route("/api/journal", get(journal).put(set_journal))
        .route("/api/accounts/legal-hold", post(set_legal_hold))
        .route("/api/retention", get(retention).put(set_retention))
        .route(
            "/api/two-factor-policy",
            get(two_factor_policy).put(set_two_factor_policy),
        )
        .route(
            "/api/directory-policy",
            get(directory_policy).put(set_directory_policy),
        )
        .route("/api/sharing", get(sharing).delete(delete_sharing))
        .route(
            "/api/dav-sharing",
            get(dav_sharing).delete(delete_dav_sharing),
        )
        .route("/api/routing", get(routing))
        .route("/api/routing/alias", post(save_alias).delete(delete_alias))
        .route(
            "/api/routing/catchall",
            post(save_catchall).delete(delete_catchall),
        )
        .route(
            "/api/routing/transport",
            post(save_transport).delete(delete_transport),
        )
        .route("/api/settings", get(settings).put(update_settings))
        .route("/api/settings/clashes", post(settings_clashes))
        .route("/api/services", get(services::services))
        .route("/api/services/restart", post(restart_services))
        .route("/api/admin/credentials", post(change_credentials))
        .merge(security::routes())
        .merge(organization::routes())
        .merge(feedback::routes())
        .merge(discovery::protected_routes())
        .merge(checkup::routes())
        .merge(dnscheck::routes())
        .merge(certificates::routes())
        .merge(activity_log::routes())
        .merge(alerts::routes())
        .merge(backups::routes())
        .merge(setup_guide::routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    let app = Router::new()
        .route(
            "/.well-known/acme-challenge/{*token}",
            get(certificates::challenge),
        )
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
        .route("/readyz", get(ready))
        .route("/api/session", get(session_info))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .merge(protected)
        .fallback(fallback)
        .layer(middleware::from_fn(reject_cross_site))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn(log_request))
        .with_state(state.clone());
    // Public discovery endpoints sit outside the CSRF layer (see
    // `discovery::public_routes`), so they are merged after it.
    let app = app.merge(discovery::public_routes().with_state(state));
    rmail_common::http::harden(app, MAX_BODY_BYTES)
}

/// Serve one connection (used by the tests with in-memory streams).
#[cfg(test)]
pub(crate) async fn serve<S>(stream: S, peer: String, state: Shared)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _ =
        rmail_common::http::serve_connection(stream, peer.parse().ok(), router(state), None).await;
}

// ---------------------------------------------------------------------------
// Responses

/// JSON error body the frontend can show verbatim.
fn error(status: StatusCode, message: impl AsRef<str>) -> Response {
    (status, Json(json!({"error": message.as_ref()}))).into_response()
}

/// The accounts database cannot be read: whether it is worth another try.
fn unavailable(err: &anyhow::Error) -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, why_unavailable(err))
}

fn why_unavailable(err: &anyhow::Error) -> String {
    match rmail_common::sqlite_pool::is_busy(err) {
        true => "The server is busy. Try again in a moment.".to_string(),
        false => err.to_string(),
    }
}

fn ok() -> Response {
    Json(json!({"result": "ok"})).into_response()
}

fn outcome<T: serde::Serialize>(result: Result<T>, failure: StatusCode) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(err) => error(failure, format!("{err:#}")),
    }
}

/// An error answered as `{"error": message}` with the given status.
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        error(self.0, self.1)
    }
}

/// Parse a JSON body regardless of Content-Type (scripts often omit it).
fn parse<T: DeserializeOwned>(body: &Bytes) -> std::result::Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|err| ApiError(StatusCode::BAD_REQUEST, format!("invalid JSON: {err}")))
}

fn require_db(state: &AdminState) -> std::result::Result<String, ApiError> {
    state.db_path.clone().ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "no database is configured (global.db_path)".to_string(),
        )
    })
}

/// Do `work` where it may wait. It is done by whoever the request is from,
/// for the record of what administrators do.
async fn blocking<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let actor = activity_log::actor();
    let work = move || {
        let _acting = actor.map(activity::act_as);
        work()
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| anyhow!("background task failed: {err}"))?
}

fn with_cookie(response: impl IntoResponse, cookie: String) -> Response {
    let mut response = response.into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

// ---------------------------------------------------------------------------
// Middleware

async fn log_request(request: Request, next: Next) -> Response {
    let request_id = rmail_common::tracking::new_tracking_id("admin-http");
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let peer = request.extensions().get::<Peer>().and_then(Peer::label);
    let response = next.run(request).await;
    web_log!("info", "request_completed", { "request_id": request_id, "peer": peer, "method": method.as_str(), "path": path, "status": response.status().as_u16() });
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
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

/// Reject cross-site state changes: require the custom header and, when the
/// browser sends an Origin, require it to match the Host.
async fn reject_cross_site(request: Request, next: Next) -> Response {
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return next.run(request).await;
    }
    let headers = request.headers();
    if !headers.contains_key(CSRF_HEADER) {
        return error(
            StatusCode::FORBIDDEN,
            format!("missing {CSRF_HEADER} header"),
        );
    }
    if let (Some(origin), Some(host)) = (
        headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()),
        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
    ) {
        let origin_host = origin
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(origin);
        if !origin_host.eq_ignore_ascii_case(host) {
            return error(StatusCode::FORBIDDEN, "cross-origin request rejected");
        }
    }
    next.run(request).await
}

/// Let only the administrator through.
async fn require_admin(State(state): State<Shared>, mut request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<Peer>()
        .copied()
        .unwrap_or(Peer(None));
    match authenticate(request.headers(), peer, &state).await {
        Ok((sign_in, user)) => {
            request.extensions_mut().insert(sign_in);
            let actor = Actor::new(&user, sign_in.via(), peer.ip());
            activity_log::recording(&state, actor, request, next).await
        }
        Err(response) => *response,
    }
}

// ---------------------------------------------------------------------------
// Authentication

/// 401 response. API clients (curl, Prometheus) get a Basic challenge; the
/// console's own requests do not, so browsers never show their native dialog.
fn unauthorized(headers: &HeaderMap) -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "authentication required");
    if !headers.contains_key(CSRF_HEADER) {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"rMail\""),
        );
    }
    response
}

fn too_many_attempts(remaining: Duration) -> Response {
    let seconds = remaining.as_secs().max(1);
    let wait = if seconds < 60 {
        format!("{seconds} seconds")
    } else {
        format!("{} minutes", seconds.div_ceil(60))
    };
    let mut response = error(
        StatusCode::TOO_MANY_REQUESTS,
        format!("too many failed sign-in attempts; try again in {wait}"),
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// The admin account.
#[derive(Debug, Clone)]
struct Admin {
    user: String,
    hash: String,
    /// The TOTP secret, with two-factor sign-in on.
    two_factor: Option<String>,
}

impl SignIn {
    fn via(self) -> activity::Via {
        match self {
            SignIn::Session => activity::Via::Console,
            SignIn::Basic => activity::Via::Script,
        }
    }
}

impl Admin {
    /// What sessions are bound to: they end when any of it changes.
    fn credential(&self) -> String {
        match &self.two_factor {
            Some(secret) => format!("{}|{secret}", self.hash),
            None => self.hash.clone(),
        }
    }
}

/// The current admin account: the settings database wins over the file.
async fn admin_account(state: &AdminState) -> Result<Option<Admin>> {
    let admin = |(user, hash), two_factor| Admin {
        user,
        hash,
        two_factor,
    };
    let Some(db_path) = state.db_path.clone() else {
        return Ok(state.file_admin.clone().map(|account| admin(account, None)));
    };
    let (stored, secret) = blocking(move || {
        let conn = rmail_common::settings::open(&db_path)?;
        let user = rmail_common::settings::get_string(&conn, "global.web_admin_user")?;
        let hash = rmail_common::settings::get_string(&conn, "global.web_admin_password_hash")?;
        let secret = two_factor::secret_of(Path::new(&db_path), &two_factor::Admin)?;
        Ok((user.zip(hash), secret))
    })
    .await?;
    Ok(stored
        .or_else(|| state.file_admin.clone())
        .map(|account| admin(account, secret)))
}

/// How a request signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignIn {
    /// The console's cookie, given out after the password and, with
    /// two-factor sign-in on, a code.
    Session,
    /// HTTP Basic: an app password or, without two-factor sign-in, the
    /// password.
    Basic,
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookie| websession::cookie_value(cookie, SESSION_COOKIE))
}

/// Whether the request has a valid session cookie of `admin`.
fn has_session(headers: &HeaderMap, state: &AdminState, admin: &Admin) -> bool {
    session_token(headers).is_some_and(|token| {
        !state.revoked.is_revoked(token)
            && websession::verify(&state.session_key, token).is_some_and(|session| {
                session.subject == admin.user
                    && session.binding
                        == websession::credential_binding(&state.session_key, &admin.credential())
            })
    })
}

/// How the request signed in, and as whom.
// The error is an HTTP response returned straight to axum.
#[allow(clippy::result_large_err)]
async fn authenticate(
    headers: &HeaderMap,
    peer: Peer,
    state: &AdminState,
) -> std::result::Result<(SignIn, String), Box<Response>> {
    let admin = admin_account(state)
        .await
        .map_err(|err| unavailable(&err))?;
    // Until there is an admin account, creating it (`setup`) is all there is.
    let Some(admin) = admin else {
        return Err(Box::new(error(
            StatusCode::UNAUTHORIZED,
            "no admin account exists yet; finish the setup first",
        )));
    };
    if has_session(headers, state, &admin) {
        return Ok((SignIn::Session, admin.user));
    }
    let Some((basic_user, basic_password)) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_basic)
    else {
        return Err(Box::new(unauthorized(headers)));
    };
    // Something made at random cannot be guessed, so it is checked before
    // the limits on guessing apply. It is the only thing Basic takes with
    // two-factor sign-in on: a password alone must not get around the code.
    if rmail_common::http::constant_time_eq(admin.user.as_bytes(), basic_user.as_bytes())
        && let Some(db) = state.db_path.clone()
    {
        let password = basic_password.clone();
        let passed = blocking(move || {
            two_factor::check_app_password(Path::new(&db), &two_factor::Admin, &password)
        })
        .await
        .unwrap_or(false);
        if passed {
            activity_log::script_signed_in(state, &admin.user, peer).await;
            return Ok((SignIn::Basic, admin.user));
        }
    }
    let attempt = begin_attempt(state, peer, headers)
        .await
        .map_err(too_many_attempts)?;
    if admin.two_factor.is_none()
        && check_password(state, &admin, &basic_user, &basic_password).await
    {
        attempt.succeed();
        activity_log::script_signed_in(state, &admin.user, peer).await;
        Ok((SignIn::Basic, admin.user))
    } else {
        attempt.fail();
        activity_log::sign_in_failed(state, activity::Failure::Password, peer).await;
        Err(Box::new(unauthorized(headers)))
    }
}

/// Marks a browser the administrator signed in from, so that guesses made
/// elsewhere cannot keep them out (see `rmail_common::throttle`). It signs
/// nothing in by itself: the binding is never a session's.
const DEVICE_COOKIE: &str = "rmail_admin_device";
const DEVICE_BINDING: &str = "known-device";
const DEVICE_TTL_SECS: u64 = 365 * 24 * 60 * 60;

/// Reserve a try at the admin password, or how long to wait. There is one
/// admin account, so every try counts for it whatever name was typed.
async fn begin_attempt<'a>(
    state: &'a AdminState,
    peer: Peer,
    headers: &HeaderMap,
) -> std::result::Result<Attempt<'a>, Duration> {
    let known_device = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| websession::cookie_value(cookies, DEVICE_COOKIE))
        .and_then(|token| websession::verify(&state.session_key, token))
        .is_some_and(|device| device.binding == DEVICE_BINDING);
    let mut attempt = state.throttle.begin(peer.ip(), "").await?;
    attempt.admit_to_account(known_device)?;
    Ok(attempt)
}

fn device_cookie(state: &AdminState, user: &str) -> String {
    let token = websession::sign(&state.session_key, user, DEVICE_BINDING, DEVICE_TTL_SECS);
    websession::set_cookie(
        DEVICE_COOKIE,
        &token,
        DEVICE_TTL_SECS,
        state.secure_cookies,
        "Strict",
    )
}

fn parse_basic(header: &str) -> Option<(String, String)> {
    let (scheme, encoded) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

/// Verify admin credentials. Successful Basic logins are cached briefly so
/// API clients do not pay for Argon2 on every request.
async fn check_password(
    state: &AdminState,
    admin: &Admin,
    given_user: &str,
    given_password: &str,
) -> bool {
    let cache_key: [u8; 32] = Sha256::new()
        .chain_update(given_user.as_bytes())
        .chain_update([0])
        .chain_update(given_password.as_bytes())
        .chain_update([0])
        .chain_update(admin.hash.as_bytes())
        .finalize()
        .into();
    {
        let mut cache = state
            .basic_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        cache.retain(|_, expiry| *expiry > now);
        if cache.contains_key(&cache_key) {
            return true;
        }
    }
    let user_matches =
        rmail_common::http::constant_time_eq(admin.user.as_bytes(), given_user.as_bytes());
    let valid =
        rmail_common::auth::verify_password_async(given_password.to_string(), admin.hash.clone())
            .await
            .unwrap_or(false)
            && user_matches;
    if valid {
        state
            .basic_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(cache_key, Instant::now() + BASIC_CACHE_TTL);
    }
    valid
}

fn session_cookie(state: &AdminState, admin: &Admin) -> String {
    let binding = websession::credential_binding(&state.session_key, &admin.credential());
    let token = websession::sign(&state.session_key, &admin.user, &binding, SESSION_TTL_SECS);
    websession::set_cookie(
        SESSION_COOKIE,
        &token,
        SESSION_TTL_SECS,
        state.secure_cookies,
        "Strict",
    )
}

fn clear_cookie(state: &AdminState) -> String {
    websession::set_cookie(SESSION_COOKIE, "", 0, state.secure_cookies, "Strict")
}

// ---------------------------------------------------------------------------
// Public endpoints

async fn health() -> &'static str {
    "ok"
}

async fn ready(State(state): State<Shared>) -> Response {
    let report = readiness_report(
        state.mail_root.clone(),
        state.db_path.clone(),
        current_readiness(&state).await,
    )
    .await;
    let status = if report.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report)).into_response()
}

async fn current_readiness(state: &AdminState) -> ReadinessConfig {
    let Some(path) = state.config_path.clone() else {
        return state.readiness.clone();
    };
    let fallback = state.readiness.clone();
    blocking(move || rmail_common::config::Config::load(&path))
        .await
        .map(|config| readiness_from_config(&config))
        .unwrap_or(fallback)
}

async fn fallback(method: Method, uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let path = uri.path();
    if method != Method::GET || path.starts_with("/api/") {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    match admin_static(path, &headers) {
        Some(response) => response,
        None if path == "/" || !path.contains('.') => (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            admin_app_html(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

async fn session_info(State(state): State<Shared>, headers: HeaderMap) -> Response {
    let admin = match admin_account(&state).await {
        Ok(admin) => admin,
        Err(err) => return unavailable(&err),
    };
    let setup_required = admin.is_none();
    // Only the cookie counts here; Basic credentials are checked on use.
    let user = admin
        .filter(|admin| has_session(&headers, &state, admin))
        .map(|admin| admin.user);
    // The policy is public so the setup screen can check a password before
    // submitting it; it describes rules, not credentials.
    let policy = match password_policy(&state).await {
        Ok(policy) => policy,
        Err(err) => return unavailable(&err),
    };
    Json(json!({
        "authenticated": user.is_some(),
        "user": user,
        "setup_required": setup_required,
        "password_policy": policy,
    }))
    .into_response()
}

/// The admin password policy in effect: from the settings database when
/// there is one, otherwise the built-in defaults.
async fn password_policy(state: &AdminState) -> Result<rmail_common::config::AdminPasswordPolicy> {
    let Some(db) = state.db_path.clone() else {
        return Ok(Default::default());
    };
    blocking(move || {
        rmail_common::settings::admin_password_policy(&rmail_common::settings::open(&db)?)
    })
    .await
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    /// A two-factor or recovery code, once the console asked for it.
    #[serde(default)]
    code: Option<String>,
}

async fn login(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let input: LoginRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let attempt = match begin_attempt(&state, peer, &headers).await {
        Ok(attempt) => attempt,
        Err(remaining) => return too_many_attempts(remaining),
    };
    let admin = match admin_account(&state).await {
        Ok(admin) => admin,
        Err(err) => return unavailable(&err),
    };
    let Some(admin) = admin else {
        return error(
            StatusCode::CONFLICT,
            "no admin account exists yet; set a password first",
        );
    };
    if !check_password(&state, &admin, input.username.trim(), &input.password).await {
        attempt.fail();
        web_log!("warn", "admin_login_failed", { "peer": peer.label() });
        activity_log::sign_in_failed(&state, activity::Failure::Password, peer).await;
        return error(StatusCode::UNAUTHORIZED, "invalid username or password");
    }
    if admin.two_factor.is_some() {
        let Some(code) = input.code.filter(|code| !code.trim().is_empty()) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "enter the code from your authenticator app", "two_factor": true})),
            )
                .into_response();
        };
        let passes = match security::code_passes(&state, code).await {
            Ok(passes) => passes,
            Err(err) => return unavailable(&err),
        };
        if !passes {
            attempt.fail();
            web_log!("warn", "admin_login_failed", { "peer": peer.label(), "reason": "code" });
            activity_log::sign_in_failed(&state, activity::Failure::Code, peer).await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "that code is not right", "two_factor": true})),
            )
                .into_response();
        }
    }
    attempt.succeed();
    web_log!("info", "admin_login", { "peer": peer.label(), "user": admin.user });
    activity_log::signed_in(&state, &admin.user, peer).await;
    let response = with_cookie(
        Json(json!({"user": admin.user})),
        session_cookie(&state, &admin),
    );
    with_cookie(response, device_cookie(&state, &admin.user))
}

async fn logout(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers)
        && let Some(session) = websession::verify(&state.session_key, token)
    {
        state.revoked.revoke(token, session.expires_at);
    }
    with_cookie(ok(), clear_cookie(&state))
}

// ---------------------------------------------------------------------------
// Protected endpoints

async fn stats(State(state): State<Shared>) -> Response {
    let root = state.mail_root.clone();
    match blocking(move || scan_maildirs_sync(&root)).await {
        Ok(mut stats) => {
            stats.delivered_count = tokio::fs::read_to_string(
                rmail_common::runtime::delivered_count_path(&state.mail_root),
            )
            .await
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
            Json(stats).into_response()
        }
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn metrics(State(state): State<Shared>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        metrics_text(&state.mail_root).await,
    )
        .into_response()
}

async fn dmarc(State(state): State<Shared>) -> Response {
    match require_db(&state) {
        Ok(db) => outcome(
            blocking(move || dmarc_summary_sync(&db)).await,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        Err(err) => err.into_response(),
    }
}

async fn logs(
    State(state): State<Shared>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let component = params
        .get("component")
        .map(String::as_str)
        .unwrap_or("smtpd");
    let lines = params
        .get("lines")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(200)
        .min(2000);
    if !matches!(
        component,
        "smtpd" | "imapd" | "web" | "outbound" | "webmail" | "classifier"
    ) {
        return error(StatusCode::BAD_REQUEST, "invalid component");
    }
    let (root, component) = (state.mail_root.clone(), component.to_string());
    match blocking(move || Ok(rmail_common::logfile::tail(&root, &component, lines)?)).await {
        Ok(text) => text.into_response(),
        Err(err) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("reading the log: {err:#}"),
        ),
    }
}

async fn overview(State(state): State<Shared>) -> Response {
    let (root, db) = (state.mail_root.clone(), state.db_path.clone());
    outcome(
        blocking(move || overview_summary_sync(&root, db.as_deref())).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

async fn accounts(State(state): State<Shared>) -> Response {
    let (root, db) = (state.mail_root.clone(), state.db_path.clone());
    outcome(
        blocking(move || account_summaries_sync(&root, db.as_deref())).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

async fn save_account(State(state): State<Shared>, body: Bytes) -> Response {
    write_account(&state, &body, AccountWrite::Create).await
}

async fn update_account(State(state): State<Shared>, body: Bytes) -> Response {
    write_account(&state, &body, AccountWrite::Update).await
}

async fn write_account(state: &AdminState, body: &Bytes, write: AccountWrite) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: AccountRequest = match parse(body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    let result = blocking(move || write_account_sync(&root, &db, input, write)).await;
    let failure = match &result {
        Err(err) if err.is::<MailboxExists>() => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    };
    outcome(result.map(|_| json!({"result": "ok"})), failure)
}

async fn delete_account(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: AccountDeleteRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            delete_account_sync(&root, &db, input)
                .map(|removed| json!({"result": "ok", "kept_at": removed.kept_at}))
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(serde::Deserialize)]
struct AddressOnly {
    address: String,
}

/// Turn off a user's two-factor sign-in (a lost phone and no recovery
/// codes); their app passwords stay.
async fn reset_two_factor(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: AddressOnly = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            if !rmail_common::db::mailbox_exists(Path::new(&db), &input.address)? {
                anyhow::bail!("no mailbox {}", input.address);
            }
            let db = Path::new(&db);
            let entry = entries::mailbox_two_factor_off(&input.address);
            let removed = activity::change(db, entry, || {
                rmail_common::two_factor::disable(db, &input.address)
            })?;
            Ok(json!({ "result": if removed { "reset" } else { "not_enabled" } }))
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(serde::Deserialize)]
struct ResourceChange {
    address: String,
    /// `room`, `equipment`, or null for a person.
    kind: Option<String>,
    /// For a resource: the mailbox that approves its bookings, or null or
    /// empty for none.
    #[serde(default)]
    approver: Option<String>,
}

/// Mark a mailbox as a room or equipment (it then answers invitations from
/// its domain itself), or as a person again.
async fn set_resource(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: ResourceChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let kind = match input.kind.as_deref() {
        None | Some("") | Some("person") => None,
        Some(text) => match rmail_common::resources::ResourceKind::parse(text) {
            Some(kind) => Some(kind),
            None => {
                return (StatusCode::BAD_REQUEST, "kind must be room or equipment").into_response();
            }
        },
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let approver = input.approver.as_deref().map(str::trim);
            let approver = approver.filter(|a| !a.is_empty());
            let mut entry = entries::mailbox_resource(&input.address, kind.map(|k| k.as_str()));
            if kind.is_some() {
                entry = entry.detail("Bookings approved by", approver.unwrap_or("nobody"));
            }
            activity::change(db, entry, || {
                rmail_common::resources::set(db, &input.address, kind)?;
                if kind.is_some() {
                    rmail_common::resources::set_approver(db, &input.address, approver)?;
                }
                Ok(json!({ "result": "ok" }))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(serde::Deserialize)]
struct LegalHoldChange {
    address: String,
    on: bool,
}

/// Put a mailbox on legal hold (nothing in it can be permanently deleted,
/// and retention leaves it alone), or release it.
async fn set_legal_hold(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: LegalHoldChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            let Some(address) =
                rmail_common::db::mailbox_address(Path::new(&db), input.address.trim())?
            else {
                anyhow::bail!("no mailbox {}", input.address.trim());
            };
            let (local, domain) = address
                .split_once('@')
                .ok_or_else(|| anyhow::anyhow!("invalid address"))?;
            let entry = entries::mailbox_legal_hold(&address, input.on);
            activity::change(Path::new(&db), entry, || {
                rmail_common::imap_state::init_account(&root, domain, local)?;
                rmail_common::imap_state::set_legal_hold(&root, domain, local, input.on)?;
                Ok(json!({ "result": "ok" }))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Each local domain's retention limits.
async fn retention(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let policies: std::collections::HashMap<String, rmail_common::retention::Policy> =
                rmail_common::retention::list(Path::new(&db))?
                    .into_iter()
                    .collect();
            let mut domains = rmail_common::db::local_domains(&db)?;
            domains.extend(policies.keys().cloned());
            domains.sort();
            domains.dedup();
            Ok(json!({
                "domains": domains
                    .into_iter()
                    .map(|domain| {
                        let policy = policies.get(&domain).cloned().unwrap_or_default();
                        json!({
                            "domain": domain,
                            "trash_days": policy.trash_days,
                            "junk_days": policy.junk_days,
                            "max_age_days": policy.max_age_days,
                        })
                    })
                    .collect::<Vec<_>>(),
            }))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(serde::Deserialize)]
struct RetentionChange {
    domain: String,
    #[serde(flatten)]
    policy: rmail_common::retention::Policy,
}

async fn set_retention(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: RetentionChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            activity::change(db, entries::domain_retention(&input.domain), || {
                rmail_common::retention::set(db, &input.domain, &input.policy)?;
                Ok(json!({ "result": "ok" }))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Each local domain and the mailbox its mail is journaled to, if any.
async fn journal(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let archives: std::collections::HashMap<String, String> =
                rmail_common::journal::list(Path::new(&db))?
                    .into_iter()
                    .collect();
            let mut domains = rmail_common::db::local_domains(&db)?;
            domains.extend(archives.keys().cloned());
            domains.sort();
            domains.dedup();
            Ok(json!({
                "domains": domains
                    .into_iter()
                    .map(|domain| json!({ "archive": archives.get(&domain), "domain": domain }))
                    .collect::<Vec<_>>(),
            }))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(serde::Deserialize)]
struct JournalChange {
    domain: String,
    /// The archive mailbox, or null or empty to stop journaling.
    archive: Option<String>,
}

async fn set_journal(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: JournalChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let archive = input
                .archive
                .as_deref()
                .map(str::trim)
                .filter(|a| !a.is_empty());
            let db = Path::new(&db);
            activity::change(db, entries::domain_journal(&input.domain), || {
                rmail_common::journal::set(db, &input.domain, archive)?;
                Ok(json!({ "result": "ok" }))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Each local domain and whether its people get the global address list.
async fn directory_policy(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let enabled = rmail_common::directory::enabled_domains(Path::new(&db))?;
            let freebusy = rmail_common::directory::freebusy_shared_domains(Path::new(&db))?;
            let mut domains = rmail_common::db::local_domains(&db)?;
            domains.extend(enabled.iter().cloned());
            domains.extend(freebusy.iter().cloned());
            domains.sort();
            domains.dedup();
            Ok(json!({
                "domains": domains
                    .into_iter()
                    .map(|domain| json!({
                        "enabled": enabled.contains(&domain),
                        "freebusy_shared": freebusy.contains(&domain),
                        "domain": domain,
                    }))
                    .collect::<Vec<_>>(),
            }))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(serde::Deserialize)]
struct DirectoryChange {
    domain: String,
    enabled: Option<bool>,
    freebusy_shared: Option<bool>,
}

/// Turn the directory on or off for a domain, or share its free-busy
/// times with every domain on the server. Every account's directory book
/// is brought in step at once (webmail also does so every 30 minutes).
async fn set_directory_policy(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: DirectoryChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            if let Some(shared) = input.freebusy_shared {
                let entry = entries::domain_free_busy(&input.domain, shared);
                activity::change(db, entry, || {
                    rmail_common::directory::set_freebusy_shared(db, &input.domain, shared)
                })?;
            }
            let Some(enabled) = input.enabled else {
                return Ok(json!({ "result": "ok" }));
            };
            let entry = entries::domain_directory(&input.domain, enabled);
            activity::change(db, entry, || {
                rmail_common::directory::set_enabled(db, &input.domain, enabled)?;
                let failed = rmail_common::directory::sync_all(db, &root)?;
                if !failed.is_empty() {
                    anyhow::bail!(
                        "saved, but these accounts' directory could not be updated yet (webmail retries every 30 minutes): {}",
                        failed.join("; ")
                    );
                }
                Ok(json!({ "result": "ok" }))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Each local domain and whether it requires two-factor sign-in.
async fn two_factor_policy(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let required = rmail_common::two_factor::required_domains(Path::new(&db))?;
            let mut domains = rmail_common::db::local_domains(&db)?;
            domains.extend(required.iter().cloned());
            domains.sort();
            domains.dedup();
            Ok(json!({
                "domains": domains
                    .into_iter()
                    .map(|domain| json!({ "domain": domain, "required": required.contains(&domain) }))
                    .collect::<Vec<_>>(),
            }))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(serde::Deserialize)]
struct PolicyChange {
    domain: String,
    required: bool,
}

async fn set_two_factor_policy(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: PolicyChange = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let entry = entries::domain_two_factor(&input.domain, input.required);
            activity::change(db, entry, || {
                rmail_common::two_factor::set_required(db, &input.domain, input.required)
            })
            .map(|_| json!({ "result": "ok" }))
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

async fn routing(State(state): State<Shared>) -> Response {
    let db = state.db_path.clone();
    outcome(
        blocking(move || routing_summary_sync(db.as_deref())).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

async fn save_alias(State(state): State<Shared>, body: Bytes) -> Response {
    write_alias(&state, &body, false).await
}

async fn delete_alias(State(state): State<Shared>, body: Bytes) -> Response {
    write_alias(&state, &body, true).await
}

async fn write_alias(state: &AdminState, body: &Bytes, delete: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let mut input: AliasRequest = match parse(body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    if delete {
        input.targets = None;
    }
    outcome(
        blocking(move || upsert_alias_sync(&db, input).map(|_| json!({"result": "ok"}))).await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(serde::Deserialize)]
struct TransportRequest {
    domain: String,
    #[serde(flatten)]
    action: Option<rmail_common::transport::RouteAction>,
}

/// Store a delivery route; a relay saved without a password keeps the
/// stored one.
async fn save_transport(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: TransportRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let Some(action) = input.action else {
        return error(StatusCode::BAD_REQUEST, "action must be relay or reject");
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            activity::change(db, entries::route(&input.domain, false), || {
                rmail_common::transport::set_route(db, &input.domain, action)
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

async fn delete_transport(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: TransportRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            activity::change(db, entries::route(&input.domain, true), || {
                if !rmail_common::transport::delete_route(db, &input.domain)? {
                    anyhow::bail!("no route for {}", input.domain);
                }
                Ok(json!({"result": "ok"}))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Every folder an account shares with another (IMAP ACL grants).
async fn sharing(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            let db = std::path::Path::new(&db);
            let mut folders = std::collections::HashMap::new();
            let mut shares = Vec::new();
            for (owner, mailbox_id, grantee, rights) in rmail_common::acl::all_grants(db)? {
                let names = match folders.entry(owner.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let names = match owner.split_once('@') {
                            Some((local, domain)) => {
                                rmail_common::imap_state::list_folders(&root, domain, local)
                                    .unwrap_or_default()
                            }
                            None => Vec::new(),
                        };
                        entry.insert(names)
                    }
                };
                // Grants on folders deleted since are not shown.
                let Some(folder) = names.iter().find(|f| f.mailbox_id == mailbox_id) else {
                    continue;
                };
                shares.push(json!({
                    "owner": owner,
                    "folder": folder.name,
                    "mailbox_id": mailbox_id,
                    "grantee": grantee,
                    "rights": rights.to_string(),
                }));
            }
            Ok(shares)
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(Deserialize)]
struct SharingDelete {
    owner: String,
    mailbox_id: String,
    grantee: String,
}

/// Stop sharing a folder with one account.
async fn delete_sharing(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: SharingDelete = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let entry = entries::mailbox_share(&input.owner, "a folder", &input.grantee, None);
            activity::change(db, entry, || {
                if !rmail_common::acl::delete_rights(
                    db,
                    &input.owner,
                    &input.mailbox_id,
                    &input.grantee,
                )? {
                    anyhow::bail!(
                        "{} does not share that folder with {}",
                        input.owner,
                        input.grantee
                    );
                }
                Ok(json!({"result": "ok"}))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// Every calendar and address book an account shares with another.
async fn dav_sharing(State(state): State<Shared>) -> Response {
    use rmail_common::dav::{share, store};
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            let grants = share::all_grants(std::path::Path::new(&db))?;
            // Grants on collections deleted since are not shown.
            Ok(share::with_collections(&root, grants)?
                .into_iter()
                .map(|(grant, collection)| {
                    json!({
                        "owner": grant.owner,
                        "kind": match collection.kind {
                            store::Kind::Calendar => "calendar",
                            store::Kind::AddressBook => "addressbook",
                        },
                        "name": collection.displayname.unwrap_or(collection.name),
                        "collection_id": grant.collection_id,
                        "grantee": grant.grantee,
                        "access": grant.access.as_str(),
                    })
                })
                .collect::<Vec<_>>())
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(Deserialize)]
struct DavSharingDelete {
    owner: String,
    collection_id: i64,
    grantee: String,
}

/// Stop sharing a calendar or address book with one account.
async fn delete_dav_sharing(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: DavSharingDelete = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    outcome(
        blocking(move || {
            let db = Path::new(&db);
            let what = "a calendar or address book";
            let entry = entries::mailbox_share(&input.owner, what, &input.grantee, None);
            activity::change(db, entry, || {
                if !rmail_common::dav::share::delete(
                    db,
                    &input.owner,
                    input.collection_id,
                    &input.grantee,
                )? {
                    anyhow::bail!(
                        "{} does not share that collection with {}",
                        input.owner,
                        input.grantee
                    );
                }
                Ok(json!({"result": "ok"}))
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

async fn save_catchall(State(state): State<Shared>, body: Bytes) -> Response {
    write_catchall(&state, &body, false).await
}

async fn delete_catchall(State(state): State<Shared>, body: Bytes) -> Response {
    write_catchall(&state, &body, true).await
}

async fn write_catchall(state: &AdminState, body: &Bytes, delete: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let mut input: CatchallRequest = match parse(body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    if delete {
        input.target = None;
    }
    outcome(
        blocking(move || upsert_catchall_sync(&db, input).map(|_| json!({"result": "ok"}))).await,
        StatusCode::BAD_REQUEST,
    )
}

async fn settings(State(state): State<Shared>) -> Response {
    match require_db(&state) {
        Ok(db) => outcome(
            blocking(move || settings_view_sync(&db)).await,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        Err(err) => err.into_response(),
    }
}

#[derive(Deserialize)]
struct Changes {
    changes: BTreeMap<String, Value>,
}

/// Which services would want the same address if these changes were saved. They
/// can be saved all the same: a swap of two ports takes more than one step.
async fn settings_clashes(State(state): State<Shared>, body: Bytes) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: Changes = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let result = blocking(move || {
        let conn = rmail_common::settings::open(&db)?;
        let config = rmail_common::settings::config_with(&conn, &input.changes)?;
        Ok(rmail_common::checkup::presets::clashes(&config.global))
    })
    .await;
    // Half an address, while it is being typed.
    outcome(result, StatusCode::UNPROCESSABLE_ENTITY)
}

async fn update_settings(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    let input: Changes = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let result = blocking(move || {
        let mut conn = rmail_common::settings::open(&db)?;
        let entry = entries::settings(input.changes.keys());
        activity::change(Path::new(&db), entry, || {
            rmail_common::settings::update(&mut conn, &input.changes)
        })?;
        settings_view_sync(&db)
    })
    .await;
    if let Ok(view) = &result {
        web_log!("info", "settings_updated", { "peer": peer.label(), "revision": view["revision"] });
    }
    outcome(result, StatusCode::UNPROCESSABLE_ENTITY)
}

/// Queue a restart of the services whose saved settings are not yet applied.
/// A root-owned systemd path unit performs it (see `rmail_common::restart`).
async fn restart_services(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    if !rmail_common::restart::helper_installed() {
        return error(
            StatusCode::NOT_IMPLEMENTED,
            "the rmail_restart.path unit is not installed; restart services with rmail_ctl",
        );
    }
    let mail_root = state.mail_root.clone();
    let result = blocking(move || {
        activity::change(Path::new(&db), entries::restart_request(), || {
            let pending = rmail_common::restart::queue_pending(&db, &mail_root)?;
            activity::note("Services", None, Some(pending.join(", ")));
            Ok(json!({"restarting": pending}))
        })
    })
    .await;
    if let Ok(body) = &result {
        web_log!("info", "services_restart_requested", { "peer": peer.label(), "services": body["restarting"] });
    }
    outcome(result, StatusCode::BAD_REQUEST)
}

#[derive(Deserialize)]
struct CredentialsRequest {
    username: String,
    #[serde(default)]
    current_password: String,
    new_password: String,
    /// Leave the app passwords for scripts working.
    #[serde(default)]
    keep_app_passwords: bool,
}

/// The username as stored, if it and the password are acceptable.
async fn check_new_credentials(
    state: &AdminState,
    username: &str,
    password: &str,
) -> std::result::Result<String, Box<Response>> {
    let username = username.trim().to_string();
    if username.is_empty() || username.contains(':') {
        return Err(Box::new(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "username must be non-empty and must not contain ':'",
        )));
    }
    let policy = password_policy(state)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    policy
        .check(&username, password)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;
    Ok(username)
}

async fn hash_password(password: String) -> Result<String> {
    blocking(move || {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        argon2::Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| anyhow!(err.to_string()))
    })
    .await
}

#[derive(Deserialize)]
struct SetupRequest {
    code: String,
    username: String,
    password: String,
}

/// Whether the first-run setup may be used under this `Host`: this machine,
/// a plain address, or a name the server is configured with. Any other name
/// was pointed here by someone else, as in DNS rebinding.
fn setup_host_allowed(state: &AdminState, headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(ip, _)| ip),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    let name = name.trim_end_matches('.');
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<std::net::IpAddr>().is_ok()
        || state
            .setup_hosts
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
}

/// Create the first admin account with the setup code from the log (see
/// `rmail_common::admin_setup`).
async fn setup(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    if !setup_host_allowed(&state, &headers) {
        return error(
            StatusCode::FORBIDDEN,
            "open the console as localhost, by address, or under the server's own name to set it up",
        );
    }
    let input: SetupRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    match admin_account(&state).await {
        Ok(None) => {}
        Ok(Some(_)) => return error(StatusCode::CONFLICT, "an admin account exists already"),
        Err(err) => return unavailable(&err),
    }
    let username = match check_new_credentials(&state, &input.username, &input.password).await {
        Ok(username) => username,
        Err(response) => return *response,
    };
    let attempt = match state.throttle.begin(peer.ip(), "setup").await {
        Ok(attempt) => attempt,
        Err(remaining) => return too_many_attempts(remaining),
    };
    let hash = match hash_password(input.password).await {
        Ok(hash) => hash,
        Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let (code, stored_user, stored_hash) = (input.code, username.clone(), hash.clone());
    let created = blocking(move || {
        let mut conn = rmail_common::settings::open(&db)?;
        let _acting = activity::act_as(Actor::new(&stored_user, activity::Via::Console, peer.ip()));
        let entry = entries::first_administrator(&stored_user);
        activity::change(Path::new(&db), entry, || {
            let created =
                rmail_common::admin_setup::create(&mut conn, &code, &stored_user, &stored_hash)?;
            if created != rmail_common::admin_setup::Outcome::Created {
                activity::note_unchanged();
            }
            Ok(created)
        })
    })
    .await;
    match created {
        Ok(rmail_common::admin_setup::Outcome::Created) => {
            attempt.succeed();
            web_log!("info", "admin_account_created", { "peer": peer.label(), "user": username });
            let admin = Admin {
                user: username.clone(),
                hash,
                two_factor: None,
            };
            let response = with_cookie(
                Json(json!({"user": username})),
                session_cookie(&state, &admin),
            );
            with_cookie(response, device_cookie(&state, &username))
        }
        Ok(rmail_common::admin_setup::Outcome::WrongCode) => {
            attempt.fail();
            web_log!("warn", "admin_setup_refused", { "peer": peer.label() });
            activity_log::sign_in_failed(&state, activity::Failure::SetupCode, peer).await;
            error(
                StatusCode::FORBIDDEN,
                "that is not the current setup code; a new one is made each time the console starts",
            )
        }
        Ok(rmail_common::admin_setup::Outcome::Done) => {
            error(StatusCode::CONFLICT, "an admin account exists already")
        }
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn change_credentials(
    State(state): State<Shared>,
    Extension(sign_in): Extension<SignIn>,
    body: Bytes,
) -> Response {
    let Some(db) = state.db_path.clone() else {
        return error(
            StatusCode::BAD_REQUEST,
            "admin credentials are set in the configuration file when no database is configured",
        );
    };
    let input: CredentialsRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let username = match check_new_credentials(&state, &input.username, &input.new_password).await {
        Ok(username) => username,
        Err(response) => return *response,
    };
    let mut admin = match security::confirmed(&state, sign_in, &input.current_password).await {
        Ok(admin) => admin,
        Err(response) => return *response,
    };
    let hash = match hash_password(input.new_password).await {
        Ok(hash) => hash,
        Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let (stored_user, stored_hash) = (username.clone(), hash.clone());
    let keep = input.keep_app_passwords;
    let result = blocking(move || {
        let db = Path::new(&db);
        activity::change(
            db,
            entries::administrator_password(&stored_user, keep),
            || rmail_common::admin_setup::change(db, &stored_user, &stored_hash, keep),
        )
    })
    .await;
    match result {
        Ok(revoked) => {
            web_log!("info", "admin_credentials_changed", { "user": username, "app_passwords_removed": revoked });
            // The new hash invalidates every other session; keep this one.
            (admin.user, admin.hash) = (username.clone(), hash);
            with_cookie(
                Json(json!({"user": username})),
                session_cookie(&state, &admin),
            )
        }
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[cfg(test)]
mod transport_request_tests {
    use super::TransportRequest;
    use rmail_common::transport::RouteAction;

    #[test]
    fn save_and_delete_bodies_parse() {
        let save: TransportRequest = serde_json::from_str(
            r#"{"domain":"*","action":"relay","host":"smtp.example.net","port":587,"username":"u","password":"p"}"#,
        )
        .unwrap();
        assert!(matches!(
            save.action,
            Some(RouteAction::Relay { port: 587, .. })
        ));
        let delete: TransportRequest = serde_json::from_str(r#"{"domain":"old.example"}"#).unwrap();
        assert!(delete.action.is_none());
    }
}
