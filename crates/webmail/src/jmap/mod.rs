//! JMAP (RFC 8620 core, RFC 8621 mail and submission, RFC 9404 blobs, RFC 9425
//! quotas, RFC 9610 contacts) over the accounts' Maildir storage, served by
//! webmail next to its own API.
//!
//! - Clients authenticate every request with HTTP Basic (address and
//!   password) or, when OAuth introspection is configured, a Bearer token.
//!   The webmail cookie is not accepted, so cross-site requests cannot use
//!   it.
//! - Each user has their own account plus one account per owner who shared
//!   mailboxes with them (RFC 4314 grants); a shared account shows only the
//!   shared mailboxes and their emails, within the user's rights.
//! - State strings are the account's change-log sequence number
//!   (`rmail_common::jmap::store`); a shared account's state also carries a
//!   digest of the user's grants, so a changed grant makes the client
//!   resynchronize.
//! - A request runs on one blocking thread: storage is synchronous, and the
//!   one network step (submitting mail) waits there for its future.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use rmail_common::acl::{self, Rights};
use rmail_common::http::Peer;
use rmail_common::sqlite_pool::is_busy;
use rmail_common::throttle::Attempt;
use rmail_common::{auth, cancel, db, imap_state, two_factor};
use serde_json::{Map, Value, json};

use crate::api::AppState;
use crate::busy;
use limits::Room;

mod blob;
mod blob_methods;
mod calendars;
mod contacts;
mod email;
pub(crate) mod identity;
mod limits;
mod mailbox;
mod push;
mod query;
mod quota;
mod set;
mod snippet;
mod submission;
mod thread;
mod vacation;

#[cfg(test)]
mod blob_tests;
#[cfg(test)]
mod busy_tests;
#[cfg(test)]
mod limit_tests;
#[cfg(test)]
mod quota_tests;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) const CORE: &str = "urn:ietf:params:jmap:core";
pub(crate) const MAIL: &str = "urn:ietf:params:jmap:mail";
pub(crate) const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub(crate) const VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
pub(crate) use blob_methods::BLOB;
pub(crate) use calendars::CALENDARS;
pub(crate) use contacts::CONTACTS;
pub(crate) use quota::QUOTA;

const MAX_CALLS_IN_REQUEST: usize = 64;
pub(crate) const MAX_OBJECTS_IN_GET: usize = 1000;
pub(crate) const MAX_OBJECTS_IN_SET: usize = 1000;
const MAX_SIZE_REQUEST: usize = 10 * 1024 * 1024;

/// The largest upload: a whole message, or any other request's body.
pub(crate) fn max_size_upload() -> usize {
    rmail_common::message_size::max_message_bytes().max(crate::api::MAX_BODY_BYTES)
}

/// How long a verified password is trusted without running the password
/// hash again. Every request still checks the stored hash is unchanged.
const LOGIN_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

type Shared = Arc<AppState>;

/// Uploads, which may be whole messages (`crate::message_body`).
pub(crate) fn upload_routes() -> Router<Shared> {
    Router::new()
        .route("/jmap/upload/{account}", post(blob::upload))
        .route("/jmap/upload/{account}/", post(blob::upload))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/.well-known/jmap", get(session_resource))
        .route("/jmap/session", get(session_resource))
        .route("/jmap/api", post(api))
        .route("/jmap/api/", post(api))
        .route(
            "/jmap/download/{account}/{blob}/{name}",
            get(blob::download),
        )
        .route("/jmap/eventsource", get(push::event_source))
        .route("/jmap/eventsource/", get(push::event_source))
}

// ---------------------------------------------------------------------------
// Authentication

/// The authenticated user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct User {
    pub address: String,
    pub domain: String,
    pub localpart: String,
}

/// Passwords checked in the last [`LOGIN_CACHE_TTL`].
#[derive(Default)]
pub(crate) struct LoginCache {
    /// The right one, by address.
    accepted: Mutex<HashMap<String, CachedLogin>>,
    /// Wrong ones, by digest (which covers the address).
    rejected: Mutex<HashMap<Vec<u8>, (String, Instant)>>,
}

/// A keyed digest of the password, the stored credential it matched, and
/// when.
type CachedLogin = (Vec<u8>, String, Instant);

/// Wrong passwords remembered at once; more are simply checked again.
const MAX_REJECTED: usize = 4096;

impl LoginCache {
    fn accepts(&self, address: &str, digest: &[u8], credential: &str) -> bool {
        let accepted = self.accepted.lock().unwrap_or_else(|p| p.into_inner());
        accepted.get(address).is_some_and(|(known, against, at)| {
            known == digest && against == credential && at.elapsed() < LOGIN_CACHE_TTL
        })
    }

    fn accept(&self, address: &str, digest: Vec<u8>, credential: String) {
        let mut accepted = self.accepted.lock().unwrap_or_else(|p| p.into_inner());
        accepted.retain(|_, (_, _, at)| at.elapsed() < LOGIN_CACHE_TTL);
        accepted.insert(address.to_string(), (digest, credential, Instant::now()));
    }

    /// Whether this password was found wrong for the account as it is now.
    fn rejects(&self, digest: &[u8], credential: &str) -> bool {
        let rejected = self.rejected.lock().unwrap_or_else(|p| p.into_inner());
        rejected
            .get(digest)
            .is_some_and(|(against, at)| against == credential && at.elapsed() < LOGIN_CACHE_TTL)
    }

    fn reject(&self, digest: Vec<u8>, credential: String) {
        let mut rejected = self.rejected.lock().unwrap_or_else(|p| p.into_inner());
        if rejected.len() >= MAX_REJECTED {
            rejected.retain(|_, (_, at)| at.elapsed() < LOGIN_CACHE_TTL);
        }
        if rejected.len() < MAX_REJECTED {
            rejected.insert(digest, (credential, Instant::now()));
        }
    }
}

fn password_digest(secret: &[u8], address: &str, password: &str) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(address.as_bytes());
    mac.update(b"\0");
    mac.update(password.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub(crate) fn unauthorized() -> Response {
    let mut response = (StatusCode::UNAUTHORIZED, "authentication required").into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"rMail\", charset=\"UTF-8\""),
    );
    response
}

fn user_for(address: &str) -> Option<User> {
    let (localpart, domain) = address.split_once('@')?;
    if localpart.is_empty() || domain.is_empty() || address.contains('/') {
        return None;
    }
    Some(User {
        address: address.to_string(),
        domain: domain.to_string(),
        localpart: localpart.to_string(),
    })
}

/// Run `work` on a thread that may block. When the request is given up, because
/// it took too long or the client is gone, a query over a whole account stops
/// (see [`cancel`]); anything else is finished.
pub(crate) async fn blocking<T, F>(work: F) -> anyhow::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
{
    let (_waiting, request) = cancel::request();
    tokio::task::spawn_blocking(move || request.run(work))
        .await
        .map_err(|error| anyhow::anyhow!("background task failed: {error}"))?
}

/// Authenticate a request, or the response refusing it.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    peer: &Peer,
) -> Result<User, Box<Response>> {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Err(Box::new(unauthorized()));
    };
    let (scheme, credentials) = value.split_once(' ').unwrap_or((value, ""));
    let basic = scheme
        .eq_ignore_ascii_case("Basic")
        .then(|| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(credentials.trim())
                .ok()?;
            let text = String::from_utf8(bytes).ok()?;
            let (name, password) = text.split_once(':')?;
            let address = auth::saslprep(name.trim()).unwrap_or_default();
            Some((address, password.to_string()))
        })
        .flatten();
    // App passwords cannot be guessed, so a client that has one is let in
    // whatever others behind its address are doing.
    if let Some((address, password)) = &basic
        && !address.is_empty()
    {
        let (db_path, account, typed) = (state.db_path.clone(), address.clone(), password.clone());
        let found = blocking(move || {
            if !two_factor::check_app_password(&db_path, &account, &typed)? {
                return Ok(None);
            }
            db::get_mailbox(&db_path, &account)
        });
        match found.await {
            Ok(Some(mailbox)) => {
                if let Some(user) = user_for(&mailbox.address) {
                    return Ok(user);
                }
            }
            Ok(None) => {}
            // Whether it is one cannot be told: a 401 makes apps ask for the
            // password again, and an app password is wrong as any other.
            Err(error) if is_busy(&error) => return Err(Box::new(busy::response())),
            Err(_) => {}
        }
    }
    let named = basic.as_ref().map_or("", |(address, _)| address);
    let refused = |remaining| Box::new(crate::api::too_many_attempts(remaining));
    let mut attempt = state
        .throttle
        .begin(peer.ip(), named)
        .await
        .map_err(refused)?;
    let reject = |attempt: Attempt<'_>| {
        attempt.fail();
        rmail_common::metrics::inc_auth_failures();
        Box::new(unauthorized())
    };
    let address = if scheme.eq_ignore_ascii_case("Bearer") {
        let Some(validator) = &state.oauth else {
            return Err(reject(attempt));
        };
        match validator.validate(credentials.trim(), None).await {
            rmail_common::oauth::OAuthValidation::Active { identity } => {
                auth::saslprep(&identity).unwrap_or_default()
            }
            rmail_common::oauth::OAuthValidation::Rejected => return Err(reject(attempt)),
            rmail_common::oauth::OAuthValidation::Unavailable(error) => {
                webmail_log!("error", "oauth_introspection_failed", { "error": error });
                return Err(Box::new(
                    (StatusCode::SERVICE_UNAVAILABLE, "token check unavailable").into_response(),
                ));
            }
        }
    } else if let Some((address, password)) = basic {
        match verify_password(state, &address, &password, &mut attempt).await {
            Ok(Verdict::Right) => address,
            Ok(Verdict::Wrong) => return Err(reject(attempt)),
            // Not another guess: devices go on trying an old password by
            // themselves, and that must not lock out their neighbours.
            Ok(Verdict::WrongAgain) => {
                rmail_common::metrics::inc_auth_failures();
                return Err(Box::new(unauthorized()));
            }
            Err(refusal) => return Err(refusal),
        }
    } else {
        return Err(reject(attempt));
    };
    // The stored account decides the address's spelling from here on.
    let db_path = state.db_path.clone();
    let lookup = address.clone();
    let mailbox = blocking(move || db::get_mailbox(&db_path, &lookup)).await;
    let Ok(mailbox) = busy::optional(mailbox) else {
        return Err(Box::new(busy::response()));
    };
    let Some(user) = mailbox
        .flatten()
        .and_then(|mailbox| user_for(&mailbox.address))
    else {
        return Err(reject(attempt));
    };
    attempt.succeed();
    Ok(user)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Right,
    Wrong,
    /// The same wrong password as a short while ago.
    WrongAgain,
}

/// Whether `password`, which is not an app password, signs `address` in, or
/// the answer when that is not looked at: too many guesses were made at the
/// account, or its database is busy.
async fn verify_password(
    state: &AppState,
    address: &str,
    password: &str,
    attempt: &mut Attempt<'_>,
) -> Result<Verdict, Box<Response>> {
    let (db_path, lookup) = (state.db_path.clone(), address.to_string());
    let mailbox = blocking(move || match lookup.as_str() {
        "" => Ok(None),
        address => db::get_mailbox(&db_path, address),
    })
    .await;
    let mailbox = busy::optional(mailbox)
        .map_err(|_| Box::new(busy::response()))?
        .flatten();
    let digest = password_digest(&state.session_secret, address, password);
    // Remembered against what the account has now, so a password that becomes
    // right is not refused. Unknown accounts are treated just the same.
    let credential = mailbox
        .as_ref()
        .and_then(|mailbox| mailbox.session_credential())
        .unwrap_or_default();
    if state.jmap_logins.rejects(&digest, &credential) {
        return Ok(Verdict::WrongAgain);
    }
    // Mail apps (JMAP, CalDAV, CardDAV) sign in with an app password; with
    // two-factor sign-in on, nothing else.
    let hash = mailbox
        .filter(|mailbox| mailbox.two_factor.is_none())
        .and_then(|mailbox| mailbox.password_hash);
    if hash.is_some() && state.jmap_logins.accepts(address, &digest, &credential) {
        return Ok(Verdict::Right);
    }
    attempt
        .admit_to_account(false)
        .map_err(|remaining| Box::new(crate::api::too_many_attempts(remaining)))?;
    let verified = match hash {
        Some(hash) => matches!(
            auth::verify_password_async(password.to_string(), hash).await,
            Ok(true)
        ),
        None => {
            auth::burn_password_verification(password.to_string()).await;
            false
        }
    };
    if verified {
        state.jmap_logins.accept(address, digest, credential);
        return Ok(Verdict::Right);
    }
    state.jmap_logins.reject(digest, credential);
    Ok(Verdict::Wrong)
}

// ---------------------------------------------------------------------------
// Accounts

/// The JMAP id of the account holding `address`'s mail.
pub(crate) fn account_id(address: &str) -> String {
    let hex = address
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("a{hex}")
}

/// A JMAP account the user can use.
#[derive(Debug, Clone)]
pub(crate) struct Account {
    pub id: String,
    /// The address whose mail this is.
    pub owner: String,
    pub domain: String,
    pub localpart: String,
    /// For a shared account, the user's rights per MAILBOXID; `None` for
    /// the user's own account.
    pub shared: Option<HashMap<String, Rights>>,
}

impl Account {
    pub fn is_personal(&self) -> bool {
        self.shared.is_none()
    }

    pub fn rights(&self, mailbox_id: &str) -> Rights {
        match &self.shared {
            None => Rights::ALL,
            Some(rights) => rights.get(mailbox_id).copied().unwrap_or(Rights::NONE),
        }
    }

    /// The mailbox may be listed (`l`).
    pub fn lists(&self, mailbox_id: &str) -> bool {
        self.rights(mailbox_id).contains(Rights::LOOKUP)
    }

    /// The mailbox's emails may be read (`r`).
    pub fn reads(&self, mailbox_id: &str) -> bool {
        self.rights(mailbox_id).contains(Rights::READ)
    }

    /// The account accepts no changes at all.
    pub fn is_read_only(&self) -> bool {
        match &self.shared {
            None => false,
            Some(rights) => rights.values().all(|rights| {
                !rights.intersects(
                    Rights::ALL
                        .without(Rights::LOOKUP)
                        .without(Rights::READ)
                        .without(Rights::ADMIN),
                )
            }),
        }
    }

    /// A digest of the grants, part of a shared account's state.
    fn grants_digest(&self) -> String {
        let Some(rights) = &self.shared else {
            return String::new();
        };
        let mut pairs = rights
            .iter()
            .map(|(id, rights)| format!("{id}={rights}"))
            .collect::<Vec<_>>();
        pairs.sort();
        format!("{:016x}", fnv1a(pairs.join(",").as_bytes()))
    }

    /// The state string for change-log sequence `seq`.
    pub fn state(&self, seq: u64) -> String {
        match &self.shared {
            None => seq.to_string(),
            Some(_) => format!("{seq}-{}", self.grants_digest()),
        }
    }

    /// The sequence a state string names, if it is one of this account's
    /// with the current grants.
    pub fn parse_state(&self, state: &str) -> Option<u64> {
        match &self.shared {
            None => state.parse().ok(),
            Some(_) => {
                let (seq, digest) = state.split_once('-')?;
                (digest == self.grants_digest())
                    .then(|| seq.parse().ok())
                    .flatten()
            }
        }
    }
}

pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// The user's own account and one per owner who shares mailboxes with them.
pub(crate) fn accounts(state: &AppState, user: &User) -> anyhow::Result<Vec<Account>> {
    let mut accounts = vec![Account {
        id: account_id(&user.address),
        owner: user.address.clone(),
        domain: user.domain.clone(),
        localpart: user.localpart.clone(),
        shared: None,
    }];
    for shared in acl::shared_mailboxes(&state.mail_root, &state.db_path, &user.address)? {
        if !shared.rights.contains(Rights::LOOKUP) {
            continue;
        }
        let id = account_id(&shared.owner);
        let account = match accounts.iter_mut().find(|account| account.id == id) {
            Some(account) => account,
            None => {
                accounts.push(Account {
                    id,
                    owner: shared.owner.clone(),
                    domain: shared.domain.clone(),
                    localpart: shared.localpart.clone(),
                    shared: Some(HashMap::new()),
                });
                accounts.last_mut().unwrap()
            }
        };
        if let Some(rights) = &mut account.shared {
            rights.insert(shared.folder.mailbox_id.clone(), shared.rights);
        }
    }
    Ok(accounts)
}

// ---------------------------------------------------------------------------
// Session resource (RFC 8620 section 2)

pub(crate) fn base_url(state: &AppState, headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|host| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte))
        })
        .unwrap_or("localhost");
    let forwarded_https = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
    let scheme = if state.secure_cookies || forwarded_https {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host}")
}

pub(crate) fn mail_account_capabilities(account: &Account) -> Value {
    json!({
        "maxMailboxesPerEmail": null,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": 255,
        "maxSizeAttachmentsPerEmail": rmail_common::message_size::max_attachment_bytes(),
        "emailQuerySortOptions": query::EMAIL_SORT_OPTIONS,
        "mayCreateTopLevelMailbox": account.is_personal(),
    })
}

fn session_state(accounts: &[Account], can_send: bool) -> String {
    let mut text = accounts
        .iter()
        .map(|account| format!("{}:{}", account.id, account.grants_digest()))
        .collect::<Vec<_>>();
    text.sort();
    text.push(can_send.to_string());
    // Clients that know the session from before these were offered fetch it
    // again.
    text.extend([BLOB, QUOTA].map(str::to_string));
    format!("{:016x}", fnv1a(text.join(",").as_bytes()))
}

fn session_object(state: &AppState, user: &User, accounts: &[Account], base: &str) -> Value {
    let can_send = state.submission.is_some();
    let mut account_map = Map::new();
    for account in accounts {
        let mut capabilities = Map::new();
        capabilities.insert(MAIL.to_string(), mail_account_capabilities(account));
        capabilities.insert(BLOB.to_string(), blob_methods::account_capability());
        if account.is_personal() {
            capabilities.insert(QUOTA.to_string(), json!({}));
            capabilities.insert(VACATION.to_string(), json!({}));
            capabilities.insert(CONTACTS.to_string(), contacts::account_capability());
            capabilities.insert(CALENDARS.to_string(), calendars::account_capability());
        }
        if account.is_personal() && can_send {
            capabilities.insert(
                SUBMISSION.to_string(),
                json!({
                    "maxDelayedSend": rmail_common::hold::MAX_HOLD_SECONDS,
                    "submissionExtensions": {
                        "FUTURERELEASE": [
                            rmail_common::hold::MAX_HOLD_SECONDS.to_string(),
                            utc_date(
                                chrono::Utc::now().timestamp()
                                    + rmail_common::hold::MAX_HOLD_SECONDS,
                            ),
                        ],
                    },
                }),
            );
        }
        account_map.insert(
            account.id.clone(),
            json!({
                "name": account.owner,
                "isPersonal": account.is_personal(),
                "isReadOnly": account.is_read_only(),
                "accountCapabilities": capabilities,
            }),
        );
    }
    let own = account_id(&user.address);
    let mut primary = Map::new();
    primary.insert(MAIL.to_string(), json!(own));
    let mut capabilities = Map::new();
    capabilities.insert(
        CORE.to_string(),
        json!({
            "maxSizeUpload": max_size_upload(),
            "maxConcurrentUpload": 4,
            "maxSizeRequest": MAX_SIZE_REQUEST,
            "maxConcurrentRequests": 8,
            "maxCallsInRequest": MAX_CALLS_IN_REQUEST,
            "maxObjectsInGet": MAX_OBJECTS_IN_GET,
            "maxObjectsInSet": MAX_OBJECTS_IN_SET,
            "collationAlgorithms": ["i;ascii-casemap", "i;unicode-casemap"],
        }),
    );
    capabilities.insert(MAIL.to_string(), json!({}));
    capabilities.insert(VACATION.to_string(), json!({}));
    primary.insert(VACATION.to_string(), json!(own));
    capabilities.insert(CONTACTS.to_string(), json!({}));
    primary.insert(CONTACTS.to_string(), json!(own));
    capabilities.insert(CALENDARS.to_string(), json!({}));
    primary.insert(CALENDARS.to_string(), json!(own));
    for extension in [BLOB, QUOTA] {
        capabilities.insert(extension.to_string(), json!({}));
        primary.insert(extension.to_string(), json!(own));
    }
    if can_send {
        capabilities.insert(SUBMISSION.to_string(), json!({}));
        primary.insert(SUBMISSION.to_string(), json!(own));
    }
    json!({
        "capabilities": capabilities,
        "accounts": account_map,
        "primaryAccounts": primary,
        "username": user.address,
        "apiUrl": format!("{base}/jmap/api/"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": session_state(accounts, can_send),
    })
}

async fn session_resource(
    app: State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let state = app.0;
    let user = match authenticate(&state, &headers, &peer).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    let base = base_url(&state, &headers);
    let task_state = state.clone();
    let task_user = user.clone();
    match blocking(move || {
        imap_state::init_account(
            &task_state.mail_root,
            &task_user.domain,
            &task_user.localpart,
        )?;
        accounts(&task_state, &task_user)
    })
    .await
    {
        Ok(accounts) => json_response(&session_object(&state, &user, &accounts, &base)),
        Err(error) => failure(error),
    }
}

pub(crate) fn json_response(value: &Value) -> Response {
    let mut response = (StatusCode::OK, value.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// A request-level error (RFC 8620 section 3.6.1) as RFC 7807 problem JSON.
fn problem(kind: &str, detail: &str) -> Response {
    let mut response = (
        StatusCode::BAD_REQUEST,
        json!({"type": kind, "status": 400, "detail": detail}).to_string(),
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

// ---------------------------------------------------------------------------
// API requests (RFC 8620 section 3)

/// A method-level error (RFC 8620 section 3.6.2).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MethodError {
    pub kind: &'static str,
    pub description: Option<String>,
}

impl MethodError {
    pub fn new(kind: &'static str) -> Self {
        Self {
            kind,
            description: None,
        }
    }

    pub fn with(kind: &'static str, description: impl Into<String>) -> Self {
        Self {
            kind,
            description: Some(description.into()),
        }
    }

    pub fn invalid(description: impl Into<String>) -> Self {
        Self::with("invalidArguments", description)
    }

    fn to_json(&self) -> Value {
        let mut object = json!({"type": self.kind});
        if let Some(description) = &self.description {
            object["description"] = json!(description);
        }
        object
    }
}

/// `serverUnavailable`: the same call works a little later (RFC 8620 section
/// 3.6.2).
const UNAVAILABLE: &str = "serverUnavailable";

impl MethodError {
    fn busy() -> Self {
        webmail_log!("warn", "jmap_mailbox_busy", {});
        Self::with(UNAVAILABLE, busy::MESSAGE)
    }

    pub fn is_busy(&self) -> bool {
        self.kind == UNAVAILABLE
    }

    /// For answers outside of method calls.
    pub fn into_error(self) -> anyhow::Error {
        match self.is_busy() {
            true => rmail_common::sqlite_pool::Busy.into(),
            false => anyhow::anyhow!("{self:?}"),
        }
    }
}

impl From<anyhow::Error> for MethodError {
    fn from(error: anyhow::Error) -> Self {
        if is_busy(&error) {
            return Self::busy();
        }
        log_internal(format!("{error:#}"));
        Self::with("serverFail", INTERNAL_ERROR)
    }
}

impl From<rusqlite::Error> for MethodError {
    fn from(error: rusqlite::Error) -> Self {
        anyhow::Error::from(error).into()
    }
}

/// What clients are told about an internal failure; the detail (paths,
/// database errors) goes to the log only.
pub(crate) const INTERNAL_ERROR: &str = "internal server error";

pub(crate) fn log_internal(detail: impl std::fmt::Display) {
    webmail_log!("error", "jmap_internal_error", { "error": detail.to_string() });
}

/// A 500 response for an internal failure, logged.
pub(crate) fn internal_response(detail: impl std::fmt::Display) -> Response {
    log_internal(detail);
    (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR).into_response()
}

/// The response for something that failed: 503 when a database was busy, 500
/// otherwise.
pub(crate) fn failure(error: anyhow::Error) -> Response {
    busy::or(error, |error| internal_response(format!("{error:#}")))
}

/// The SetError for an internal failure, logged: `serverFail`, or
/// `serverUnavailable` when a database was busy.
pub(crate) fn server_fail(error: impl Into<MethodError>) -> Value {
    let error = error.into();
    if error.is_busy() {
        return set_error(error.kind, busy::MESSAGE);
    }
    if error.kind != "serverFail" {
        log_internal(format!("{error:?}"));
    }
    set_error("serverFail", INTERNAL_ERROR)
}

pub(crate) type MethodResult = Result<Vec<(String, Value)>, MethodError>;

/// A per-object error in a `/set` or similar response (RFC 8620 section
/// 5.3).
pub(crate) fn set_error(kind: &str, description: impl Into<String>) -> Value {
    json!({"type": kind, "description": description.into()})
}

pub(crate) fn set_error_properties(kind: &str, description: &str, properties: &[&str]) -> Value {
    json!({"type": kind, "description": description, "properties": properties})
}

/// Everything a method call can reach.
pub(crate) struct Ctx {
    pub app: Shared,
    pub user: User,
    pub accounts: Vec<Account>,
    /// Creation ids from this request and the client's `createdIds`.
    pub created_ids: HashMap<String, String>,
    pub using: HashSet<String>,
    synced: HashSet<String>,
    /// A database was in use for longer than this request waits for one.
    pub busy: bool,
    /// Room for what result references copy.
    copies: Room,
    /// Room for the answers, which are kept until the last call is through.
    pub answers: Room,
    /// What the `Blob/*` calls of this request did so far.
    pub blob_work: blob_methods::Work,
}

impl Ctx {
    pub(crate) fn new(app: Shared, user: User, accounts: Vec<Account>) -> Self {
        Self {
            app,
            user,
            accounts,
            created_ids: HashMap::new(),
            using: HashSet::new(),
            synced: HashSet::new(),
            busy: false,
            copies: Room::for_references(),
            answers: Room::for_answers(),
            blob_work: Default::default(),
        }
    }

    /// The account `args.accountId` names (synchronized with its Maildir
    /// once per request).
    pub fn account(&mut self, args: &Map<String, Value>) -> Result<Account, MethodError> {
        let id = match args.get("accountId") {
            Some(Value::String(id)) => id.clone(),
            Some(_) => return Err(MethodError::invalid("accountId must be a string")),
            None => account_id(&self.user.address),
        };
        self.account_by_id(&id)
    }

    pub fn account_by_id(&mut self, id: &str) -> Result<Account, MethodError> {
        let account = self
            .accounts
            .iter()
            .find(|account| account.id == id)
            .cloned()
            .ok_or_else(|| MethodError::new("accountNotFound"))?;
        if !self.synced.contains(&account.id) {
            busy::hooks::step("sync");
            rmail_common::jmap::store::sync_account(
                &self.app.mail_root,
                &account.domain,
                &account.localpart,
            )?;
            self.synced.insert(account.id.clone());
        }
        Ok(account)
    }

    pub fn open(
        &self,
        account: &Account,
    ) -> Result<rmail_common::sqlite_pool::SqliteConnection, MethodError> {
        busy::hooks::step("open");
        if busy::hooks::unreadable() {
            return Err(MethodError::busy());
        }
        Ok(rmail_common::jmap::store::open(
            &self.app.mail_root,
            &account.domain,
            &account.localpart,
        )?)
    }

    /// Mark an account as changed, so later calls index what was written.
    pub fn touched(&mut self, account: &Account) {
        self.synced.remove(&account.id);
    }

    /// Resolve `#creationId` references to ids created in this request.
    pub fn resolve_id(&self, id: &str) -> Option<String> {
        match id.strip_prefix('#') {
            Some(creation_id) => self.created_ids.get(creation_id).cloned(),
            None => Some(id.to_string()),
        }
    }

    pub fn mail_root(&self) -> PathBuf {
        self.app.mail_root.clone()
    }
}

/// The capability a method needs in `using`.
fn method_capability(name: &str) -> &'static str {
    match name.split('/').next().unwrap_or_default() {
        "Core" => CORE,
        "Identity" | "EmailSubmission" => SUBMISSION,
        "VacationResponse" => VACATION,
        "AddressBook" | "ContactCard" => CONTACTS,
        "Calendar" | "CalendarEvent" | "ParticipantIdentity" => CALENDARS,
        "Blob" => BLOB,
        "Quota" => QUOTA,
        _ => MAIL,
    }
}

fn call_method(ctx: &mut Ctx, name: &str, args: Map<String, Value>) -> MethodResult {
    if !ctx.using.contains(method_capability(name)) {
        return Err(MethodError::new("unknownMethod"));
    }
    if name.ends_with("/query") || name.ends_with("/queryChanges") || name == "SearchSnippet/get" {
        limits::check_query(&args)?;
    }
    match name {
        "Core/echo" => Ok(vec![(name.to_string(), Value::Object(args))]),
        "Mailbox/get" => mailbox::get(ctx, args),
        "Mailbox/changes" => mailbox::changes(ctx, args),
        "Mailbox/query" => mailbox::query(ctx, args),
        "Mailbox/queryChanges" => query::cannot_calculate(ctx, args),
        "Mailbox/set" => mailbox::set(ctx, args),
        "Email/get" => email::get(ctx, args),
        "Email/changes" => email::changes(ctx, args),
        "Email/query" => query::email_query(ctx, args),
        "Email/queryChanges" => query::cannot_calculate(ctx, args),
        "Email/set" => email::set(ctx, args),
        "Email/import" => email::import(ctx, args),
        "Email/copy" => email::copy(ctx, args),
        "Email/parse" => email::parse(ctx, args),
        "Thread/get" => thread::get(ctx, args),
        "Thread/changes" => thread::changes(ctx, args),
        "SearchSnippet/get" => snippet::get(ctx, args),
        "Identity/get" => identity::get(ctx, args),
        "Identity/changes" => identity::changes(ctx, args),
        "Identity/set" => identity::set(ctx, args),
        "EmailSubmission/get" => submission::get(ctx, args),
        "EmailSubmission/changes" => submission::changes(ctx, args),
        "EmailSubmission/query" => submission::query(ctx, args),
        "EmailSubmission/queryChanges" => query::cannot_calculate(ctx, args),
        "EmailSubmission/set" => submission::set(ctx, args),
        "VacationResponse/get" => vacation::get(ctx, args),
        "VacationResponse/set" => vacation::set(ctx, args),
        "AddressBook/get" => contacts::book_get(ctx, args),
        "AddressBook/changes" => contacts::book_changes(ctx, args),
        "AddressBook/set" => contacts::book_set(ctx, args),
        "ContactCard/get" => contacts::card_get(ctx, args),
        "ContactCard/changes" => contacts::card_changes(ctx, args),
        "ContactCard/query" => contacts::card_query(ctx, args),
        "ContactCard/queryChanges" => query::cannot_calculate(ctx, args),
        "ContactCard/set" => contacts::card_set(ctx, args),
        "Calendar/get" => calendars::calendar_get(ctx, args),
        "Calendar/changes" => calendars::calendar_changes(ctx, args),
        "Calendar/set" => calendars::calendar_set(ctx, args),
        "CalendarEvent/get" => calendars::event_get(ctx, args),
        "CalendarEvent/changes" => calendars::event_changes(ctx, args),
        "CalendarEvent/query" => calendars::event_query(ctx, args),
        "CalendarEvent/queryChanges" => query::cannot_calculate(ctx, args),
        "CalendarEvent/set" => calendars::event_set(ctx, args),
        "ParticipantIdentity/get" => calendars::identity_get(ctx, args),
        "Blob/upload" => blob_methods::upload(ctx, args),
        "Blob/get" => blob_methods::get(ctx, args),
        "Blob/lookup" => blob_methods::lookup(ctx, args),
        "Quota/get" => quota::get(ctx, args),
        "Quota/changes" => quota::changes(ctx, args),
        "Quota/query" => quota::query(ctx, args),
        "Quota/queryChanges" => quota::query_changes(ctx, args),
        _ => Err(MethodError::new("unknownMethod")),
    }
}

/// Replace `#name` arguments by the values their result references point
/// to (RFC 8620 section 3.7), as far as there is `room` for the copies.
fn resolve_references(
    args: Map<String, Value>,
    responses: &[(String, Value, String)],
    room: &Room,
) -> Result<Map<String, Value>, MethodError> {
    let mut out = Map::new();
    for (key, value) in &args {
        let Some(name) = key.strip_prefix('#') else {
            continue;
        };
        if args.contains_key(name) {
            return Err(MethodError::invalid(format!(
                "both {name} and #{name} are given"
            )));
        }
        let reference = value.as_object().ok_or_else(|| {
            MethodError::with(
                "invalidResultReference",
                "a result reference must be an object",
            )
        })?;
        let field = |field: &str| {
            reference.get(field).and_then(Value::as_str).ok_or_else(|| {
                MethodError::with(
                    "invalidResultReference",
                    format!("result reference without {field}"),
                )
            })
        };
        let (result_of, method, path) = (field("resultOf")?, field("name")?, field("path")?);
        let response = responses
            .iter()
            .find(|(_, _, call_id)| call_id == result_of)
            .filter(|(name, _, _)| name == method)
            .ok_or_else(|| {
                MethodError::with(
                    "invalidResultReference",
                    format!("no {method} response for call {result_of}"),
                )
            })?;
        // One that finds nothing takes something too, or many of them would
        // cost nothing.
        let resolved = room
            .take(size_of::<Value>())
            .then(|| limits::copy_at(&response.1, path, room))
            .flatten()
            .ok_or_else(|| {
                let description = match room.is_full() {
                    true => "the request refers to too much data".to_string(),
                    false => "the path does not resolve".to_string(),
                };
                MethodError::with("invalidResultReference", description)
            })?;
        out.insert(name.to_string(), resolved);
    }
    for (key, value) in args {
        if !key.starts_with('#') {
            out.insert(key, value);
        }
    }
    Ok(out)
}

/// Process a whole API request; returns the Response object.
pub(crate) fn process(ctx: &mut Ctx, request: &Value) -> Result<Value, (&'static str, String)> {
    const NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";
    let request = request
        .as_object()
        .ok_or((NOT_REQUEST, "the request is not an object".to_string()))?;
    let using = request
        .get("using")
        .and_then(Value::as_array)
        .ok_or((NOT_REQUEST, "using is missing".to_string()))?;
    for capability in using {
        let capability = capability
            .as_str()
            .ok_or((NOT_REQUEST, "using holds a non-string".to_string()))?;
        let known = [CORE, MAIL, VACATION, CONTACTS, CALENDARS, BLOB, QUOTA].contains(&capability)
            || (capability == SUBMISSION && ctx.app.submission.is_some());
        if !known {
            return Err((
                "urn:ietf:params:jmap:error:unknownCapability",
                format!("unknown capability {capability}"),
            ));
        }
        ctx.using.insert(capability.to_string());
    }
    let calls = request
        .get("methodCalls")
        .and_then(Value::as_array)
        .ok_or((NOT_REQUEST, "methodCalls is missing".to_string()))?;
    if calls.len() > MAX_CALLS_IN_REQUEST {
        return Err((
            "urn:ietf:params:jmap:error:limit",
            format!("at most {MAX_CALLS_IN_REQUEST} method calls per request"),
        ));
    }
    let echo_created = request.get("createdIds").and_then(Value::as_object);
    if let Some(created) = echo_created {
        for (creation_id, id) in created {
            if let Some(id) = id.as_str() {
                if id.len() > limits::MAX_ID {
                    return Err((NOT_REQUEST, "createdIds holds what is no id".to_string()));
                }
                ctx.created_ids.insert(creation_id.clone(), id.to_string());
            }
        }
    }
    let mut responses: Vec<(String, Value, String)> = Vec::new();
    for call in calls {
        let Some(
            [
                Value::String(name),
                Value::Object(args),
                Value::String(call_id),
            ],
        ) = call.as_array().map(Vec::as_slice)
        else {
            return Err((
                NOT_REQUEST,
                "a method call is not [name, args, id]".to_string(),
            ));
        };
        // One call has waited for the database already. If each did, the
        // client would have given up on the request before the answer.
        let outcome = match ctx.busy {
            true => Err(MethodError::busy()),
            false if ctx.answers.is_full() => Err(limits::answers_too_large()),
            false => resolve_references(args.clone(), &responses, &ctx.copies)
                .and_then(|args| call_method(ctx, name, args)),
        };
        match outcome {
            Ok(results) => {
                for (name, result) in results {
                    // This call may have changed something, so it is answered
                    // in any case. There are no more after it.
                    ctx.answers.take_value(&result);
                    responses.push((name, result, call_id.clone()));
                }
            }
            Err(error) => {
                ctx.busy |= error.is_busy();
                responses.push(("error".to_string(), error.to_json(), call_id.clone()));
            }
        }
    }
    let session = session_state(&ctx.accounts, ctx.app.submission.is_some());
    let mut response = json!({"sessionState": session});
    // Moved, not copied.
    response["methodResponses"] = Value::Array(
        responses
            .into_iter()
            .map(|(name, result, call_id)| {
                Value::Array(vec![Value::String(name), result, Value::String(call_id)])
            })
            .collect(),
    );
    if echo_created.is_some() {
        response["createdIds"] = json!(ctx.created_ids);
    }
    Ok(response)
}

/// Whether a browser sent the request on behalf of another site. A browser
/// attaches cached Basic credentials even to a cross-site form post, so
/// such requests are refused before authentication (native clients send
/// neither header).
pub(crate) fn from_another_site(headers: &HeaderMap) -> bool {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    if let Some(site) = text("sec-fetch-site")
        && !matches!(site, "same-origin" | "none")
    {
        return true;
    }
    if let Some(origin) = text("origin") {
        let origin_host = origin.split_once("://").map(|(_, host)| host);
        if origin_host.is_none() || origin_host != text("host") {
            return true;
        }
    }
    false
}

pub(crate) fn cross_site_refusal() -> Response {
    (
        StatusCode::FORBIDDEN,
        "cross-site requests are not accepted",
    )
        .into_response()
}

async fn api(
    app: State<Shared>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let state = app.0;
    if from_another_site(&headers) {
        return cross_site_refusal();
    }
    // HTML forms cannot send this type, so a form can never pose as a
    // JMAP request (RFC 8620 section 3.3 requires it anyway).
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return problem(
            "urn:ietf:params:jmap:error:notJSON",
            "the request must be application/json",
        );
    }
    let user = match authenticate(&state, &headers, &peer).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    if body.len() > MAX_SIZE_REQUEST {
        return problem(
            "urn:ietf:params:jmap:error:limit",
            "the request is larger than maxSizeRequest",
        );
    }
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return problem(
            "urn:ietf:params:jmap:error:notJSON",
            "the request is not JSON",
        );
    };
    let outcome = blocking(move || {
        let accounts = accounts(&state, &user)?;
        let mut ctx = Ctx::new(state, user, accounts);
        Ok(process(&mut ctx, &request))
    })
    .await;
    match outcome {
        Ok(Ok(response)) => json_response(&response),
        Ok(Err((kind, detail))) => problem(kind, &detail),
        Err(error) => failure(error),
    }
}

// ---------------------------------------------------------------------------
// Helpers shared by the object types

/// `ids` from the arguments, each once (RFC 8620 section 5.1): `None` for null
/// (all objects).
pub(crate) fn ids_arg(
    ctx: &Ctx,
    args: &Map<String, Value>,
    name: &str,
) -> Result<Option<Vec<String>>, MethodError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            if items.len() > MAX_OBJECTS_IN_GET {
                return Err(MethodError::new("requestTooLarge"));
            }
            let ids = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(|id| ctx.resolve_id(id).unwrap_or_else(|| id.to_string()))
                        .ok_or_else(|| MethodError::invalid(format!("{name} must hold strings")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Some(unique(ids)))
        }
        Some(_) => Err(MethodError::invalid(format!("{name} must be a list"))),
    }
}

/// `items` without repetitions, in their order.
pub(crate) fn unique<T: Clone + Eq + std::hash::Hash>(items: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// `properties` from the arguments, each once, checked against `known`.
pub(crate) fn properties_arg(
    args: &Map<String, Value>,
    name: &str,
    known: &[&str],
    defaults: &[&str],
    accept: impl Fn(&str) -> bool,
) -> Result<Vec<String>, MethodError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(defaults.iter().map(|p| p.to_string()).collect()),
        Some(Value::Array(items)) => {
            let properties = items
                .iter()
                .map(|item| match item.as_str() {
                    Some(property) if known.contains(&property) || accept(property) => {
                        Ok(property.to_string())
                    }
                    _ => Err(MethodError::invalid(format!("unknown property {item}"))),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let properties = unique(properties);
            if properties.len() > limits::MAX_PROPERTIES {
                return Err(MethodError::invalid(format!(
                    "{name} holds more than {} properties",
                    limits::MAX_PROPERTIES
                )));
            }
            Ok(properties)
        }
        Some(_) => Err(MethodError::invalid(format!("{name} must be a list"))),
    }
}

pub(crate) fn uint_arg(args: &Map<String, Value>, name: &str) -> Result<Option<u64>, MethodError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| MethodError::invalid(format!("{name} must be an unsigned integer"))),
    }
}

pub(crate) fn bool_arg(args: &Map<String, Value>, name: &str) -> Result<bool, MethodError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(MethodError::invalid(format!("{name} must be a boolean"))),
    }
}

pub(crate) fn str_arg<'a>(
    args: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, MethodError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(MethodError::invalid(format!("{name} must be a string"))),
    }
}

/// Keep only `properties` of an object (`id` always stays).
pub(crate) fn project(mut object: Map<String, Value>, properties: &[String]) -> Value {
    object.retain(|key, _| key == "id" || properties.iter().any(|property| property == key));
    Value::Object(object)
}

/// A `/changes` response for one object kind.
pub(crate) fn changes_response(
    ctx: &mut Ctx,
    args: &Map<String, Value>,
    kind: &str,
    filter: impl Fn(
        &Account,
        &rusqlite::Connection,
        &std::path::Path,
        &mut rmail_common::jmap::store::Changes,
    ) -> Result<(), MethodError>,
) -> Result<(Account, Value, bool), MethodError> {
    let account = ctx.account(args)?;
    let since = str_arg(args, "sinceState")?
        .ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let max = uint_arg(args, "maxChanges")?;
    if max == Some(0) {
        return Err(MethodError::invalid("maxChanges must be positive"));
    }
    let since = account
        .parse_state(since)
        .ok_or_else(|| MethodError::new("cannotCalculateChanges"))?;
    let conn = ctx.open(&account)?;
    let mut changes = match rmail_common::jmap::store::changes(
        &conn,
        kind,
        since,
        max.map(|max| max as usize),
    )? {
        Ok(changes) => changes,
        Err(_) => return Err(MethodError::new("cannotCalculateChanges")),
    };
    filter(&account, &conn, &ctx.app.mail_root, &mut changes)?;
    let counts_only = changes.counts_only;
    Ok((
        account.clone(),
        json!({
            "accountId": account.id,
            "oldState": account.state(since),
            "newState": account.state(changes.new_state),
            "hasMoreChanges": changes.has_more,
            "created": changes.created,
            "updated": changes.updated,
            "destroyed": changes.destroyed,
        }),
        counts_only,
    ))
}

/// The account's current state string.
pub(crate) fn current_state(ctx: &Ctx, account: &Account) -> Result<String, MethodError> {
    let conn = ctx.open(account)?;
    Ok(account.state(rmail_common::jmap::store::state(&conn)?))
}

/// `ifInState` check for `/set` methods.
pub(crate) fn check_if_in_state(
    ctx: &Ctx,
    account: &Account,
    args: &Map<String, Value>,
) -> Result<String, MethodError> {
    let state = current_state(ctx, account)?;
    if let Some(expected) = str_arg(args, "ifInState")?
        && expected != state
    {
        return Err(MethodError::new("stateMismatch"));
    }
    Ok(state)
}

/// UTCDate for a Unix timestamp.
pub(crate) fn utc_date(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

pub(crate) fn parse_utc_date(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|date| date.timestamp())
}

/// The IMAP flag for a JMAP keyword and back (RFC 8621 section 4.1.1).
pub(crate) fn keyword_to_flag(keyword: &str) -> String {
    match keyword.to_ascii_lowercase().as_str() {
        "$seen" => "\\Seen".to_string(),
        "$flagged" => "\\Flagged".to_string(),
        "$answered" => "\\Answered".to_string(),
        "$draft" => "\\Draft".to_string(),
        "$forwarded" => "$Forwarded".to_string(),
        _ => keyword.to_string(),
    }
}

/// `None` for flags with no keyword (\Recent, \Deleted).
pub(crate) fn flag_to_keyword(flag: &str) -> Option<String> {
    match flag.to_ascii_lowercase().as_str() {
        "\\seen" => Some("$seen".to_string()),
        "\\flagged" => Some("$flagged".to_string()),
        "\\answered" => Some("$answered".to_string()),
        "\\draft" => Some("$draft".to_string()),
        "\\recent" | "\\deleted" => None,
        other if other.starts_with('\\') => None,
        other => Some(other.to_string()),
    }
}

/// A keyword is an atom of 1 to 255 printable ASCII characters without
/// `( ) { ] % * " \` (RFC 8621 section 4.1.1).
pub(crate) fn valid_keyword(keyword: &str) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 255
        && keyword
            .bytes()
            .all(|byte| (0x21..0x7f).contains(&byte) && !b"(){]%*\"\\".contains(&byte))
}

/// Generate an object id with a prefix.
pub(crate) fn new_id(prefix: &str) -> String {
    format!("{prefix}{:024x}", rand::random::<u128>() >> 32)
}
