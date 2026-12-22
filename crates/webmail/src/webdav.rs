//! Personal file storage over WebDAV (RFC 4918), at `/webdav/`, when the
//! admin turns it on (`files.*` settings). Webmail's Files view uses the
//! same endpoint.
//!
//! - Each user sees their own tree, kept in their account directory
//!   (`rmail-drive/`, outside the Maildir folders), within a quota.
//! - Clients sign in as for CalDAV and JMAP (password or app password, or a
//!   Bearer token); webmail sends its session cookie with its CSRF header.
//! - Class 1 plus the LOCK and UNLOCK that macOS Finder and Windows need
//!   to write: locks are granted but not enforced (one user, own files).
//!   Properties clients set (PROPPATCH) are kept next to the tree
//!   (`rmail-drive-props.sqlite`) and follow moves, copies and deletes.
//! - Uploads stream to disk and stop at the file size or quota limit, so
//!   this route has its own body limit and a longer request deadline than
//!   the rest of webmail.
//! - Downloads are always attachments, never rendered, so an uploaded HTML
//!   file cannot run as a page of this site.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use futures_util::StreamExt;
use rmail_common::http::Peer;
use tokio::io::AsyncWriteExt;

use crate::api::AppState;
use crate::jmap::{self, User};

const PREFIX: &str = "/webdav";
/// How long one request (a large upload or download) may take.
const REQUEST_DEADLINE: Duration = Duration::from_secs(4 * 3600);
/// Largest PROPPATCH or LOCK body read.
const MAX_XML_BYTES: usize = 64 * 1024;
/// What a file or folder counts for besides its content, so that empty ones
/// use up the quota too.
const ENTRY_BYTES: u64 = 4096;
/// Files and folders directly in one folder. Listing reads them all.
const MAX_FOLDER_ENTRIES: usize = 10_000;
/// Properties clients may keep on one file or folder, and the length of a
/// property's namespace or name and of its value.
const MAX_PROPS: i64 = 100;
const MAX_PROP_NAME: usize = 256;
const MAX_PROP_VALUE: usize = 4096;

pub(crate) fn routes(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/webdav", any(handle))
        .route("/webdav/", any(handle))
        .route("/webdav/{*path}", any(handle))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_DEADLINE,
        ))
        .with_state(state)
}

/// One writer per user at a time, so parallel uploads cannot each fit
/// under the quota and together go over it.
static WRITERS: LazyLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);

fn writer(root: &Path) -> Arc<tokio::sync::Mutex<()>> {
    let mut writers = WRITERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    writers.entry(root.to_path_buf()).or_default().clone()
}

// ---------------------------------------------------------------------------
// Dead properties

fn props(root: &Path) -> rusqlite::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(root.with_file_name("rmail-drive-props.sqlite"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS props (path TEXT NOT NULL, ns TEXT NOT NULL, name TEXT NOT NULL,
             value TEXT NOT NULL, PRIMARY KEY (path, ns, name))",
    )?;
    Ok(conn)
}

fn key(path: &[String]) -> String {
    path.join("/")
}

/// The properties stored for `path`: (namespace, name, value).
fn props_of(conn: Option<&rusqlite::Connection>, path: &[String]) -> Vec<(String, String, String)> {
    let Some(conn) = conn else {
        return Vec::new();
    };
    let Ok(mut statement) =
        conn.prepare("SELECT ns, name, value FROM props WHERE path = ?1 ORDER BY ns, name")
    else {
        return Vec::new();
    };
    statement
        .query_map([key(path)], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

/// Bytes the properties of `path` and everything below it take.
fn props_usage(conn: &rusqlite::Connection, path: &[String]) -> rusqlite::Result<u64> {
    let (path, prefix) = match path {
        [] => (String::new(), String::new()),
        path => (key(path), format!("{}/", key(path))),
    };
    conn.query_row(
        "SELECT COALESCE(SUM(length(CAST(path || ns || name || value AS BLOB))), 0) FROM props
         WHERE path = ?1 OR substr(path, 1, length(?2)) = ?2",
        [&path, &prefix],
        |row| row.get::<_, i64>(0),
    )
    .map(|bytes| bytes as u64)
}

/// `from`'s properties (and its descendants') moved or copied to `to`, or
/// forgotten (`to` = None).
fn carry_props(
    root: &Path,
    from: &[String],
    to: Option<&[String]>,
    keep: bool,
) -> rusqlite::Result<()> {
    let conn = props(root)?;
    let (from, prefix) = (key(from), format!("{}/", key(from)));
    let rows: Vec<(String, String, String, String)> = conn
        .prepare("SELECT path, ns, name, value FROM props WHERE path = ?1 OR substr(path, 1, length(?2)) = ?2")?
        .query_map([&from, &prefix], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if let Some(to) = to {
        let to = key(to);
        let to_prefix = format!("{to}/");
        conn.execute(
            "DELETE FROM props WHERE path = ?1 OR substr(path, 1, length(?2)) = ?2",
            [&to, &to_prefix],
        )?;
        for (path, ns, name, value) in &rows {
            let moved = format!("{to}{}", &path[from.len()..]);
            conn.execute(
                "INSERT OR REPLACE INTO props (path, ns, name, value) VALUES (?1, ?2, ?3, ?4)",
                [&moved, ns, name, value],
            )?;
        }
    }
    if !keep {
        conn.execute(
            "DELETE FROM props WHERE path = ?1 OR substr(path, 1, length(?2)) = ?2",
            [&from, &prefix],
        )?;
    }
    Ok(())
}

fn settings(state: &AppState) -> rmail_common::config::FilesConfig {
    rmail_common::settings::open(&state.db_path)
        .ok()
        .and_then(|conn| rmail_common::settings::files(&conn).ok())
        .unwrap_or_default()
}

/// The user's storage root.
pub(crate) fn root(state: &AppState, user: &User) -> PathBuf {
    rmail_common::imap_state::account_maildir(&state.mail_root, &user.domain, &user.localpart)
        .join("rmail-drive")
}

fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = segment.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// A name a file or folder may have: no separators, controls or `..`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
}

/// The decoded path segments under `/webdav/`, or `None` for a path that
/// is not one of the user's.
pub(crate) fn segments(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix(PREFIX)?;
    if !rest.is_empty() && !rest.starts_with('/') {
        return None;
    }
    rest.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s).filter(|name| valid_name(name)))
        .collect()
}

fn href(segments: &[String], collection: bool) -> String {
    let mut out = String::from(PREFIX);
    out.push('/');
    out.push_str(
        &segments
            .iter()
            .map(|s| percent_encode(s))
            .collect::<Vec<_>>()
            .join("/"),
    );
    if collection && !segments.is_empty() {
        out.push('/');
    }
    out
}

fn status(code: StatusCode) -> Response {
    code.into_response()
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn http_date(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time)
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

/// Bytes stored under `dir`, each entry counting [`ENTRY_BYTES`] more.
fn tree_usage(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => ENTRY_BYTES + tree_usage(&entry.path()),
            Ok(meta) => ENTRY_BYTES + meta.len(),
            Err(_) => 0,
        })
        .sum()
}

/// What the file or folder at `path` counts for by itself.
fn entry_usage(path: &Path) -> u64 {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() => ENTRY_BYTES + tree_usage(path),
        Ok(meta) => ENTRY_BYTES + meta.len(),
        Err(_) => 0,
    }
}

/// What counts toward the user's quota: files, folders and properties.
fn usage(root: &Path) -> u64 {
    let props = props(root).and_then(|conn| props_usage(&conn, &[]));
    tree_usage(root) + props.unwrap_or(0)
}

/// The refusal when no new entry fits at `target`. Call it holding the
/// user's [`writer`] lock.
fn no_room_for(root: &Path, target: &Path, quota: u64) -> Option<Response> {
    let siblings = target
        .parent()
        .and_then(|parent| std::fs::read_dir(parent).ok())
        .map_or(0, |entries| entries.take(MAX_FOLDER_ENTRIES).count());
    (siblings >= MAX_FOLDER_ENTRIES || usage(root) + ENTRY_BYTES > quota)
        .then(|| status(StatusCode::INSUFFICIENT_STORAGE))
}

fn options() -> Response {
    let mut response = status(StatusCode::OK);
    let headers = response.headers_mut();
    headers.insert("DAV", HeaderValue::from_static("1, 2"));
    headers.insert("MS-Author-Via", HeaderValue::from_static("DAV"));
    headers.insert(
        header::ALLOW,
        HeaderValue::from_static(
            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK",
        ),
    );
    response
}

/// The signed-in user: an app or mail client's credentials, or webmail's
/// session cookie (with its CSRF header for anything but reading).
async fn user_of(
    state: &AppState,
    headers: &HeaderMap,
    peer: &Peer,
    method: &Method,
) -> Result<User, Box<Response>> {
    if !headers.contains_key(header::AUTHORIZATION) {
        let reads = matches!(method.as_str(), "GET" | "HEAD" | "PROPFIND");
        if (reads || headers.contains_key("x-rmail-webmail"))
            && let Ok(session) = crate::api::Session::signed_in(state, headers).await
        {
            if let Some(refusal) = crate::api::needs_two_factor_setup(state, &session.address).await
            {
                return Err(Box::new(refusal));
            }
            return Ok(User {
                address: session.address,
                domain: session.domain,
                localpart: session.localpart,
            });
        }
    }
    jmap::authenticate(state, headers, peer).await
}

async fn handle(
    app: State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let state = app.0;
    if method == Method::OPTIONS {
        return options();
    }
    if !matches!(method, Method::GET | Method::HEAD) && jmap::from_another_site(&headers) {
        return jmap::cross_site_refusal();
    }
    let config = settings(&state);
    if !config.enabled {
        return status(StatusCode::NOT_FOUND);
    }
    let user = match user_of(&state, &headers, &peer, &method).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    let Some(path) = segments(uri.path()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let root = root(&state, &user);
    if let Err(error) = tokio::fs::create_dir_all(&root).await {
        return jmap::internal_response(error);
    }
    let target = path.iter().fold(root.clone(), |dir, name| dir.join(name));
    let quota = config.quota_mb * 1024 * 1024;
    match method.as_str() {
        "GET" | "HEAD" => get(&target, method == Method::HEAD).await,
        "PUT" => {
            let writer = writer(&root);
            let _writing = writer.lock().await;
            put(&root, &target, &headers, body, &config).await
        }
        "PROPFIND" => {
            let depth = headers
                .get("depth")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("1")
                .to_string();
            blocking(move || propfind(&root, &path, &target, &depth, quota)).await
        }
        "PROPPATCH" => {
            let Ok(bytes) = read_small(body).await else {
                return status(StatusCode::PAYLOAD_TOO_LARGE);
            };
            if !target.exists() {
                return status(StatusCode::NOT_FOUND);
            }
            let writer = writer(&root);
            let _writing = writer.lock().await;
            blocking(move || proppatch(&root, &path, target.is_dir(), &bytes, quota)).await
        }
        "MKCOL" => {
            let Ok(bytes) = read_small(body).await else {
                return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            };
            if !bytes.is_empty() {
                return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            let writer = writer(&root);
            let _writing = writer.lock().await;
            blocking(move || mkcol(&root, &target, quota)).await
        }
        "DELETE" => {
            if path.is_empty() {
                return status(StatusCode::FORBIDDEN);
            }
            let writer = writer(&root);
            let _writing = writer.lock().await;
            blocking(move || {
                let response = delete(&target);
                if response.status() == StatusCode::NO_CONTENT {
                    let _ = carry_props(&root, &path, None, false);
                }
                response
            })
            .await
        }
        "COPY" | "MOVE" => {
            let moving = method.as_str() == "MOVE";
            let Some(destination) = destination(&headers) else {
                return status(StatusCode::BAD_REQUEST);
            };
            if path.is_empty() || destination.is_empty() {
                return status(StatusCode::FORBIDDEN);
            }
            let to = destination
                .iter()
                .fold(root.clone(), |dir, name| dir.join(name));
            let overwrite = headers.get("overwrite").and_then(|v| v.to_str().ok()) != Some("F");
            let writer = writer(&root);
            let _writing = writer.lock().await;
            blocking(move || {
                let response = copy_or_move(&root, &path, &target, &to, moving, overwrite, quota);
                if response.status().is_success() {
                    let _ = carry_props(&root, &path, Some(&destination), !moving);
                }
                response
            })
            .await
        }
        "LOCK" => {
            let _ = read_small(body).await;
            let writer = writer(&root);
            let _writing = writer.lock().await;
            blocking(move || lock(&root, &path, &target, &headers, quota)).await
        }
        "UNLOCK" => status(StatusCode::NO_CONTENT),
        _ => status(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn blocking(work: impl FnOnce() -> Response + Send + 'static) -> Response {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(jmap::internal_response)
}

async fn read_small(body: Body) -> Result<Vec<u8>, ()> {
    let bytes = axum::body::to_bytes(body, MAX_XML_BYTES)
        .await
        .map_err(|_| ())?;
    Ok(bytes.to_vec())
}

/// The `Destination` header's path, if it is one of the user's.
fn destination(headers: &HeaderMap) -> Option<Vec<String>> {
    let value = headers.get("destination")?.to_str().ok()?;
    let path = match value.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/')?..],
        None => value,
    };
    segments(path.split(['?', '#']).next()?)
}

async fn get(target: &Path, head: bool) -> Response {
    let Ok(meta) = tokio::fs::metadata(target).await else {
        return status(StatusCode::NOT_FOUND);
    };
    if meta.is_dir() {
        // Folders are listed with PROPFIND (or in webmail).
        let mut response = (
            StatusCode::OK,
            "This is a folder. Open it in a WebDAV client or in webmail's Files view.",
        )
            .into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return response;
    }
    let body = if head {
        Body::empty()
    } else {
        match tokio::fs::File::open(target).await {
            Ok(file) => Body::from_stream(tokio_util::io::ReaderStream::new(file)),
            Err(_) => return status(StatusCode::NOT_FOUND),
        }
    };
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(meta.len()));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename*=UTF-8''{}",
        percent_encode(name)
    )) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    if let Ok(modified) = meta.modified()
        && let Ok(value) = HeaderValue::from_str(&http_date(modified))
    {
        headers.insert(header::LAST_MODIFIED, value);
    }
    if let Ok(value) = HeaderValue::from_str(&etag(&meta)) {
        headers.insert(header::ETAG, value);
    }
    response
}

fn etag(meta: &std::fs::Metadata) -> String {
    let modified = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("\"{:x}-{:x}\"", meta.len(), modified)
}

async fn put(
    root: &Path,
    target: &Path,
    headers: &HeaderMap,
    body: Body,
    config: &rmail_common::config::FilesConfig,
) -> Response {
    if target == root || target.is_dir() {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(parent) = target.parent().filter(|parent| parent.is_dir()) else {
        return status(StatusCode::CONFLICT);
    };
    let existed = target.exists();
    let (quota, max_file) = (
        config.quota_mb * 1024 * 1024,
        config.max_file_mb * 1024 * 1024,
    );
    let (root_owned, target_owned) = (root.to_path_buf(), target.to_path_buf());
    let room = tokio::task::spawn_blocking(move || {
        if !existed && let Some(refusal) = no_room_for(&root_owned, &target_owned, quota) {
            return Err(Box::new(refusal));
        }
        let others = usage(&root_owned).saturating_sub(entry_usage(&target_owned));
        Ok(quota.saturating_sub(others + ENTRY_BYTES))
    })
    .await;
    let room = match room {
        Ok(Ok(room)) => room,
        Ok(Err(refusal)) => return *refusal,
        Err(error) => return jmap::internal_response(error),
    };
    let limit = max_file.min(room);
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limit) {
        return status(if length_over_file(declared, max_file) {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::INSUFFICIENT_STORAGE
        });
    }
    // Into a temporary file next to it, then into place: a reader never
    // sees half a file, and a failed upload leaves the old one.
    let temporary = parent.join(format!(".rmail-upload-{:016x}", rand::random::<u64>()));
    let Ok(mut file) = tokio::fs::File::create(&temporary).await else {
        return jmap::internal_response("could not create the upload file");
    };
    let mut written: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            let _ = tokio::fs::remove_file(&temporary).await;
            return status(StatusCode::BAD_REQUEST);
        };
        written += chunk.len() as u64;
        if written > limit {
            let _ = tokio::fs::remove_file(&temporary).await;
            return status(if written > max_file {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::INSUFFICIENT_STORAGE
            });
        }
        if file.write_all(&chunk).await.is_err() {
            let _ = tokio::fs::remove_file(&temporary).await;
            return jmap::internal_response("could not write the upload");
        }
    }
    if file.flush().await.is_err() || tokio::fs::rename(&temporary, target).await.is_err() {
        let _ = tokio::fs::remove_file(&temporary).await;
        return jmap::internal_response("could not store the upload");
    }
    let mut response = status(if existed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::CREATED
    });
    if let Ok(meta) = std::fs::metadata(target)
        && let Ok(value) = HeaderValue::from_str(&etag(&meta))
    {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

fn length_over_file(declared: Option<u64>, max_file: u64) -> bool {
    declared.is_some_and(|length| length > max_file)
}

fn entry_xml(
    segments: &[String],
    meta: &std::fs::Metadata,
    quota: Option<(u64, u64)>,
    dead: &[(String, String, String)],
) -> String {
    let collection = meta.is_dir();
    let name = segments.last().map(String::as_str).unwrap_or("");
    let mut props = format!("<D:displayname>{}</D:displayname>", xml_escape(name));
    if collection {
        props.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
    } else {
        props.push_str(&format!(
            "<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>application/octet-stream</D:getcontenttype><D:getetag>{}</D:getetag>",
            meta.len(),
            xml_escape(&etag(meta))
        ));
    }
    if let Ok(modified) = meta.modified() {
        props.push_str(&format!(
            "<D:getlastmodified>{}</D:getlastmodified>",
            http_date(modified)
        ));
        props.push_str(&format!(
            "<D:creationdate>{}</D:creationdate>",
            chrono::DateTime::<chrono::Utc>::from(meta.created().unwrap_or(modified))
                .format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    if let Some((used, available)) = quota {
        props.push_str(&format!(
            "<D:quota-used-bytes>{used}</D:quota-used-bytes><D:quota-available-bytes>{available}</D:quota-available-bytes>"
        ));
    }
    for (ns, name, value) in dead {
        props.push_str(&format!(
            "<x:{name} xmlns:x=\"{}\">{}</x:{name}>",
            xml_escape(ns),
            xml_escape(value)
        ));
    }
    props.push_str("<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>");
    format!(
        "<D:response><D:href>{}</D:href><D:propstat><D:prop>{props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        xml_escape(&href(segments, collection))
    )
}

fn multistatus(body: String) -> Response {
    let mut response = (
        StatusCode::MULTI_STATUS,
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">{body}</D:multistatus>"),
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    response
}

fn propfind(root: &Path, path: &[String], target: &Path, depth: &str, quota: u64) -> Response {
    let Ok(meta) = std::fs::metadata(target) else {
        return status(StatusCode::NOT_FOUND);
    };
    let used = if meta.is_dir() { usage(root) } else { 0 };
    let quota_info = meta.is_dir().then(|| (used, quota.saturating_sub(used)));
    let props = props(root).ok();
    let mut body = entry_xml(path, &meta, quota_info, &props_of(props.as_ref(), path));
    if meta.is_dir() && depth != "0" {
        let mut children: Vec<(String, std::fs::Metadata)> = std::fs::read_dir(target)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|entry| {
                        let name = entry.file_name().into_string().ok()?;
                        (valid_name(&name) && !name.starts_with(".rmail-upload-"))
                            .then(|| Some((name, entry.metadata().ok()?)))
                            .flatten()
                    })
                    .collect()
            })
            .unwrap_or_default();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, child) in children {
            let mut segments = path.to_vec();
            segments.push(name);
            let dead = props_of(props.as_ref(), &segments);
            body.push_str(&entry_xml(&segments, &child, None, &dead));
        }
    }
    multistatus(body)
}

/// Set or remove properties (Windows timestamps, macOS tags...); they are
/// kept and listed by PROPFIND (RFC 4918 9.2).
fn proppatch(root: &Path, path: &[String], collection: bool, body: &[u8], quota: u64) -> Response {
    let Ok(text) = std::str::from_utf8(body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Ok(doc) = roxmltree::Document::parse(text) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Ok(mut store) = props(root) else {
        return jmap::internal_response("could not open the property store");
    };
    // All of the request's changes or none (RFC 4918 9.2).
    let Ok(conn) = store.transaction() else {
        return jmap::internal_response("could not open the property store");
    };
    let mut names = String::new();
    for action in doc.root_element().children().filter(|n| n.is_element()) {
        let setting = match action.tag_name().name() {
            "set" => true,
            "remove" => false,
            _ => continue,
        };
        for prop in action.children().filter(|n| n.tag_name().name() == "prop") {
            for element in prop.children().filter(|n| n.is_element()) {
                let ns = element.tag_name().namespace().unwrap_or("").to_string();
                let name = element.tag_name().name().to_string();
                if ns.len() > MAX_PROP_NAME || name.len() > MAX_PROP_NAME {
                    return status(StatusCode::INSUFFICIENT_STORAGE);
                }
                let value: String = element
                    .descendants()
                    .filter(|n| n.is_text())
                    .filter_map(|n| n.text())
                    .flat_map(str::chars)
                    .take(MAX_PROP_VALUE)
                    .collect();
                let stored = if setting {
                    conn.execute(
                        "INSERT OR REPLACE INTO props (path, ns, name, value) VALUES (?1, ?2, ?3, ?4)",
                        [&key(path), &ns, &name, &value],
                    )
                } else {
                    conn.execute(
                        "DELETE FROM props WHERE path = ?1 AND ns = ?2 AND name = ?3",
                        [&key(path), &ns, &name],
                    )
                };
                if stored.is_err() {
                    return jmap::internal_response("could not store the property");
                }
                names.push_str(&format!("<x:{name} xmlns:x=\"{}\"/>", xml_escape(&ns)));
            }
        }
    }
    let count = conn.query_row(
        "SELECT COUNT(*) FROM props WHERE path = ?1",
        [key(path)],
        |row| row.get::<_, i64>(0),
    );
    let (Ok(count), Ok(used)) = (count, props_usage(&conn, &[])) else {
        return jmap::internal_response("could not read the property store");
    };
    if count > MAX_PROPS || tree_usage(root) + used > quota {
        return status(StatusCode::INSUFFICIENT_STORAGE);
    }
    if conn.commit().is_err() {
        return jmap::internal_response("could not store the properties");
    }
    multistatus(format!(
        "<D:response><D:href>{}</D:href><D:propstat><D:prop>{names}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        xml_escape(&href(path, collection))
    ))
}

fn mkcol(root: &Path, target: &Path, quota: u64) -> Response {
    if target.exists() {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !target.parent().is_some_and(Path::is_dir) {
        return status(StatusCode::CONFLICT);
    }
    if let Some(refusal) = no_room_for(root, target, quota) {
        return refusal;
    }
    match std::fs::create_dir(target) {
        Ok(()) => status(StatusCode::CREATED),
        Err(error) => jmap::internal_response(error),
    }
}

fn delete(target: &Path) -> Response {
    let removed = if target.is_dir() {
        std::fs::remove_dir_all(target)
    } else if target.exists() {
        std::fs::remove_file(target)
    } else {
        return status(StatusCode::NOT_FOUND);
    };
    match removed {
        Ok(()) => status(StatusCode::NO_CONTENT),
        Err(error) => jmap::internal_response(error),
    }
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    if from.is_dir() {
        std::fs::create_dir(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        }
        Ok(())
    } else {
        std::fs::copy(from, to).map(|_| ())
    }
}

fn copy_or_move(
    root: &Path,
    path: &[String],
    from: &Path,
    to: &Path,
    moving: bool,
    overwrite: bool,
    quota: u64,
) -> Response {
    if !from.exists() {
        return status(StatusCode::NOT_FOUND);
    }
    // Not onto itself, into itself, or over a folder that holds it.
    if from == to || to.starts_with(from) || from.starts_with(to) {
        return status(StatusCode::FORBIDDEN);
    }
    if !to.parent().is_some_and(Path::is_dir) {
        return status(StatusCode::CONFLICT);
    }
    let existed = to.exists();
    if existed && !overwrite {
        return status(StatusCode::PRECONDITION_FAILED);
    }
    if !existed && let Some(refusal) = no_room_for(root, to, u64::MAX) {
        return refusal;
    }
    if !moving {
        let props = props(root).and_then(|conn| props_usage(&conn, path));
        let size = entry_usage(from) + props.unwrap_or(0);
        if usage(root).saturating_sub(entry_usage(to)) + size > quota {
            return status(StatusCode::INSUFFICIENT_STORAGE);
        }
    }
    // The new version is made beside the destination and swapped in, and an
    // existing destination is set aside until then: a failure part-way
    // leaves the destination as it was.
    let parent = to.parent().unwrap();
    let staged = if moving {
        from.to_path_buf()
    } else {
        let staged = parent.join(format!(".rmail-upload-copy-{:016x}", rand::random::<u64>()));
        if let Err(error) = copy_tree(from, &staged) {
            let _ = if staged.is_dir() {
                std::fs::remove_dir_all(&staged)
            } else {
                std::fs::remove_file(&staged)
            };
            return jmap::internal_response(error);
        }
        staged
    };
    let aside = parent.join(format!(".rmail-upload-old-{:016x}", rand::random::<u64>()));
    if existed && let Err(error) = std::fs::rename(to, &aside) {
        return jmap::internal_response(error);
    }
    if let Err(error) = std::fs::rename(&staged, to) {
        if existed {
            let _ = std::fs::rename(&aside, to);
        }
        return jmap::internal_response(error);
    }
    if existed {
        let _ = if aside.is_dir() {
            std::fs::remove_dir_all(&aside)
        } else {
            std::fs::remove_file(&aside)
        };
    }
    status(if existed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::CREATED
    })
}

/// A lock that is granted but not enforced; locking a name that does not
/// exist creates an empty file there (RFC 4918 9.10.4).
fn lock(root: &Path, path: &[String], target: &Path, headers: &HeaderMap, quota: u64) -> Response {
    let mut created = false;
    if !target.exists() {
        if !target.parent().is_some_and(Path::is_dir) {
            return status(StatusCode::CONFLICT);
        }
        if let Some(refusal) = no_room_for(root, target, quota) {
            return refusal;
        }
        if std::fs::File::create(target).is_err() {
            return jmap::internal_response("could not create the file");
        }
        created = true;
    }
    let token = headers
        .get("if")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once("<urn:uuid:"))
        .and_then(|(_, rest)| rest.split_once('>'))
        .map(|(uuid, _)| format!("urn:uuid:{uuid}"))
        .unwrap_or_else(|| {
            let hex = format!("{:032x}", rand::random::<u128>());
            format!(
                "urn:uuid:{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            )
        });
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\
         <D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>\
         <D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{token}</D:href></D:locktoken>\
         <D:lockroot><D:href>{}</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>",
        xml_escape(&href(path, target.is_dir()))
    );
    let mut response = (
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        body,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("<{token}>")) {
        headers.insert("lock-token", value);
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine;
    use rmail_common::http::Peer;
    use serde_json::json;

    use crate::api::tests::{route, state};

    fn dav(method: &str, path: &str, body: &[u8], extra: &[(&str, &str)]) -> Request<Body> {
        let auth = base64::engine::general_purpose::STANDARD.encode("user@example.test:secret");
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Basic {auth}"))
            .header("host", "mail.example.test");
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let mut request = builder.body(Body::from(body.to_vec())).unwrap();
        request
            .extensions_mut()
            .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
        request
    }

    #[tokio::test]
    async fn files_are_stored_listed_moved_and_limited() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        rmail_common::imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
        let off = route(dav("PROPFIND", "/webdav/", b"", &[("depth", "1")]), &state).await;
        assert_eq!(off.status, 404, "off until the admin turns it on");
        let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
        rmail_common::settings::write_raw(
            &mut settings,
            &[
                ("files.enabled".to_string(), Some(json!(true))),
                ("files.quota_mb".to_string(), Some(json!(1))),
            ]
            .into_iter()
            .collect(),
        )
        .unwrap();

        assert_eq!(
            route(dav("OPTIONS", "/webdav/", b"", &[]), &state)
                .await
                .status,
            200
        );
        assert_eq!(
            route(dav("MKCOL", "/webdav/Reports", b"", &[]), &state)
                .await
                .status,
            201
        );
        assert_eq!(
            route(dav("MKCOL", "/webdav/Reports", b"", &[]), &state)
                .await
                .status,
            405
        );
        assert_eq!(
            route(dav("MKCOL", "/webdav/a/b", b"", &[]), &state)
                .await
                .status,
            409
        );
        let put = route(
            dav("PUT", "/webdav/Reports/Q3%20plan.txt", b"hello", &[]),
            &state,
        )
        .await;
        assert_eq!(put.status, 201);
        assert_eq!(
            route(
                dav("PUT", "/webdav/Reports/Q3%20plan.txt", b"hello again", &[]),
                &state
            )
            .await
            .status,
            204
        );
        assert_eq!(
            route(dav("PUT", "/webdav/missing/x.txt", b"x", &[]), &state)
                .await
                .status,
            409
        );

        let listing = route(
            dav("PROPFIND", "/webdav/Reports/", b"", &[("depth", "1")]),
            &state,
        )
        .await;
        assert_eq!(listing.status, 207);
        let text = String::from_utf8(listing.body).unwrap();
        assert!(
            text.contains("<D:href>/webdav/Reports/Q3%20plan.txt</D:href>")
                && text.contains("<D:getcontentlength>11</D:getcontentlength>"),
            "{text}"
        );
        let root = String::from_utf8(
            route(dav("PROPFIND", "/webdav/", b"", &[("depth", "0")]), &state)
                .await
                .body,
        )
        .unwrap();
        assert!(
            root.contains(&format!(
                "<D:quota-used-bytes>{}</D:quota-used-bytes>",
                11 + 2 * super::ENTRY_BYTES
            )),
            "{root}"
        );

        let got = route(
            dav("GET", "/webdav/Reports/Q3%20plan.txt", b"", &[]),
            &state,
        )
        .await;
        assert_eq!(
            (got.status, got.body.as_slice()),
            (200, &b"hello again"[..])
        );
        let header = |name: &str| {
            got.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(header("content-type"), "application/octet-stream");
        assert!(header("content-disposition").starts_with("attachment"));

        let copy = route(
            dav(
                "COPY",
                "/webdav/Reports/Q3%20plan.txt",
                b"",
                &[("destination", "https://mail.example.test/webdav/copy.txt")],
            ),
            &state,
        )
        .await;
        assert_eq!(copy.status, 201);
        let refused = route(
            dav(
                "MOVE",
                "/webdav/copy.txt",
                b"",
                &[
                    ("destination", "/webdav/Reports/Q3%20plan.txt"),
                    ("overwrite", "F"),
                ],
            ),
            &state,
        )
        .await;
        assert_eq!(refused.status, 412);
        assert_eq!(
            route(
                dav(
                    "MOVE",
                    "/webdav/Reports",
                    b"",
                    &[("destination", "/webdav/Archive")]
                ),
                &state
            )
            .await
            .status,
            201
        );
        assert_eq!(
            route(
                dav("GET", "/webdav/Archive/Q3%20plan.txt", b"", &[]),
                &state
            )
            .await
            .status,
            200
        );
        assert_eq!(
            route(
                dav(
                    "MOVE",
                    "/webdav/Archive",
                    b"",
                    &[("destination", "/webdav/Archive/inside")]
                ),
                &state
            )
            .await
            .status,
            403
        );

        // Properties are kept, listed and carried along by a move.
        let patch = br#"<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32LastModifiedTime>Thu, 22 Oct 2026 10:00:00 GMT</Z:Win32LastModifiedTime></D:prop></D:set></D:propertyupdate>"#;
        assert_eq!(
            route(dav("PROPPATCH", "/webdav/copy.txt", patch, &[]), &state)
                .await
                .status,
            207
        );
        assert_eq!(
            route(
                dav(
                    "MOVE",
                    "/webdav/copy.txt",
                    b"",
                    &[("destination", "/webdav/Archive/copy.txt")]
                ),
                &state
            )
            .await
            .status,
            201
        );
        let listed = String::from_utf8(
            route(
                dav(
                    "PROPFIND",
                    "/webdav/Archive/copy.txt",
                    b"",
                    &[("depth", "0")],
                ),
                &state,
            )
            .await
            .body,
        )
        .unwrap();
        assert!(
            listed.contains("Win32LastModifiedTime")
                && listed.contains("Thu, 22 Oct 2026 10:00:00 GMT"),
            "{listed}"
        );

        // Copying over a folder that holds the source is refused (it would
        // delete the source); an overwriting copy replaces the destination.
        let ancestor = route(
            dav(
                "COPY",
                "/webdav/Archive/copy.txt",
                b"",
                &[("destination", "/webdav/Archive")],
            ),
            &state,
        )
        .await;
        assert_eq!(ancestor.status, 403);
        assert_eq!(
            route(dav("GET", "/webdav/Archive/copy.txt", b"", &[]), &state)
                .await
                .status,
            200
        );
        assert_eq!(
            route(dav("MKCOL", "/webdav/Other", b"", &[]), &state)
                .await
                .status,
            201
        );
        assert_eq!(
            route(
                dav(
                    "COPY",
                    "/webdav/Archive",
                    b"",
                    &[("destination", "/webdav/Other")]
                ),
                &state
            )
            .await
            .status,
            204
        );
        assert_eq!(
            route(dav("GET", "/webdav/Other/Q3%20plan.txt", b"", &[]), &state)
                .await
                .body,
            b"hello again"
        );
        assert_eq!(
            route(dav("DELETE", "/webdav/Other", b"", &[]), &state)
                .await
                .status,
            204
        );
        let cached = route(dav("PROPFIND", "/webdav/", b"", &[("depth", "0")]), &state).await;
        assert!(
            cached
                .headers
                .iter()
                .any(|(k, v)| k == "Cache-Control" && v == "no-store"),
            "security headers apply"
        );

        // The quota (1 MB here) stops an upload part-way.
        let big = vec![0u8; 1_100_000];
        assert_eq!(
            route(dav("PUT", "/webdav/big.bin", &big, &[]), &state)
                .await
                .status,
            507
        );
        assert_eq!(
            route(dav("GET", "/webdav/big.bin", b"", &[]), &state)
                .await
                .status,
            404,
            "nothing half-written stays"
        );

        // Locks are granted (Finder and Windows ask before writing).
        let lock = route(
            dav(
                "LOCK",
                "/webdav/new.docx",
                b"<?xml version=\"1.0\"?><D:lockinfo xmlns:D=\"DAV:\"/>",
                &[],
            ),
            &state,
        )
        .await;
        assert_eq!(lock.status, 201);
        assert!(
            lock.headers
                .iter()
                .any(|(k, v)| k == "Lock-Token" && v.starts_with("<urn:uuid:"))
        );
        assert_eq!(
            route(dav("UNLOCK", "/webdav/new.docx", b"", &[]), &state)
                .await
                .status,
            204
        );

        // No way out of the user's tree, and it is not a mail folder.
        assert_eq!(
            route(dav("GET", "/webdav/..%2F..%2Fsecret", b"", &[]), &state)
                .await
                .status,
            400
        );
        assert_eq!(
            route(dav("GET", "/webdav/a/../b", b"", &[]), &state)
                .await
                .status,
            400
        );
        let folders =
            rmail_common::imap_state::list_folders(&state.mail_root, "example.test", "user")
                .unwrap();
        assert!(!folders.iter().any(|f| f.name.contains("rmail-drive")));
        assert_eq!(
            route(dav("DELETE", "/webdav/Archive", b"", &[]), &state)
                .await
                .status,
            204
        );
        assert_eq!(
            route(dav("DELETE", "/webdav/", b"", &[]), &state)
                .await
                .status,
            403
        );

        // Wrong password: no access.
        let mut wrong = dav("PROPFIND", "/webdav/", b"", &[]);
        let bad = base64::engine::general_purpose::STANDARD.encode("user@example.test:nope");
        wrong
            .headers_mut()
            .insert("authorization", format!("Basic {bad}").parse().unwrap());
        assert_eq!(route(wrong, &state).await.status, 401);
    }

    fn enable(state: &crate::api::AppState) {
        let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
        rmail_common::settings::write_raw(
            &mut settings,
            &[
                ("files.enabled".to_string(), Some(json!(true))),
                ("files.quota_mb".to_string(), Some(json!(1))),
            ]
            .into_iter()
            .collect(),
        )
        .unwrap();
        rmail_common::imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
    }

    #[tokio::test]
    async fn empty_files_folders_and_properties_use_up_the_quota() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        enable(&state);
        let properties = |count: usize, length: usize| {
            let props: String = (0..count)
                .map(|n| format!("<x:p{n}>{}</x:p{n}>", "v".repeat(length)))
                .collect();
            format!(
                r#"<D:propertyupdate xmlns:D="DAV:" xmlns:x="urn:x"><D:set><D:prop>{props}</D:prop></D:set></D:propertyupdate>"#
            )
        };
        let patch = |path: &str, body: String| dav("PROPPATCH", path, body.as_bytes(), &[]);
        assert_eq!(
            route(dav("MKCOL", "/webdav/a", b"", &[]), &state)
                .await
                .status,
            201
        );
        assert_eq!(
            route(patch("/webdav/a", properties(100, 1)), &state)
                .await
                .status,
            207
        );
        // One too many leaves what was there.
        let too_many = route(patch("/webdav/a", properties(101, 2)), &state).await;
        assert_eq!(too_many.status, 507);
        let listed = route(dav("PROPFIND", "/webdav/a", b"", &[("depth", "0")]), &state).await;
        let listed = String::from_utf8(listed.body).unwrap();
        assert_eq!(listed.matches(">v</x:p").count(), 100, "{listed}");
        assert!(!listed.contains(">vv<"), "{listed}");

        // 1 MB is 256 entries of nothing, whichever way they are made.
        let mut made = 1;
        let refused = loop {
            assert!(made < 300, "no limit");
            let (method, path) = match made % 3 {
                0 => ("PUT", format!("/webdav/{made}.txt")),
                1 => ("LOCK", format!("/webdav/{made}.txt")),
                _ => ("MKCOL", format!("/webdav/{made}")),
            };
            let status = route(dav(method, &path, b"", &[]), &state).await.status;
            if status != 201 {
                break status;
            }
            made += 1;
        };
        assert_eq!(refused, 507);
        assert!(made > 200, "{made}");
        for method in ["PUT", "LOCK", "MKCOL"] {
            let more = route(dav(method, "/webdav/more", b"", &[]), &state).await;
            assert_eq!(more.status, 507, "{method}");
        }
        // Replacing a file with one of the same size still works.
        assert_eq!(
            route(dav("PUT", "/webdav/3.txt", b"", &[]), &state)
                .await
                .status,
            204
        );
        let full = route(patch("/webdav/a", properties(15, 4000)), &state).await;
        assert_eq!(full.status, 507);
    }

    #[tokio::test]
    async fn required_two_factor_setup_applies_to_the_session_cookie_here_too() {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td);
        enable(&state);
        let with_cookie = || {
            let token = crate::api::sign_session(&state, "user@example.test");
            let mut request = dav("PROPFIND", "/webdav/", b"", &[("depth", "0")]);
            request.headers_mut().remove("authorization");
            let cookie = format!("{}={token}", crate::api::SESSION_COOKIE);
            request
                .headers_mut()
                .insert("cookie", cookie.parse().unwrap());
            request
        };
        assert_eq!(route(with_cookie(), &state).await.status, 207);
        rmail_common::two_factor::set_required(&state.db_path, "example.test", true).unwrap();
        assert_eq!(route(with_cookie(), &state).await.status, 403);
        // Mail apps and file clients go on until it is set up.
        let app = route(dav("PROPFIND", "/webdav/", b"", &[("depth", "0")]), &state).await;
        assert_eq!(app.status, 207);
    }
}
