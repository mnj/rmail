//! Exchange ActiveSync (MS-ASCMD, protocol 14.1) at
//! `/Microsoft-Server-ActiveSync`, so the mail apps built into phones (iOS
//! Mail, Android, Outlook) can sync without IMAP, when the admin turns it
//! on (`activesync.enabled`).
//!
//! - Mail: folder list, sync with read and flag state, deletes and moves,
//!   whole messages and attachments on request, sending (and replies and
//!   forwards), push (Ping), estimates and settings.
//! - Contacts, calendars (`calendar`), tasks and notes, both ways.
//! - Devices sign in as for JMAP and CalDAV (an app password with 2FA).
//! - Provisioning answers with a policy that asks for nothing, and is not
//!   enforced: rMail does not manage devices.
//! - What each device was sent is kept per account (`state`), so changes
//!   since its sync key can be worked out.

mod calendar;
mod commands;
mod notes;
mod oof;
mod pim;
mod search;
mod smart;
mod state;
pub(crate) mod wbxml;
pub(crate) mod zone;

use std::sync::Arc;
use std::time::Duration;

use crate::message_body;
use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use rmail_common::http::Peer;
use rmail_common::two_factor;

use crate::api::AppState;
use crate::busy;
use crate::jmap::{self, User};

pub(crate) const PATH: &str = "/Microsoft-Server-ActiveSync";
/// The longest a Ping may wait (MS-ASCMD allows up to 59 minutes; phones
/// ask for 8 to 30).
const MAX_HEARTBEAT: u64 = 30 * 60;
/// The largest request that does not carry a message to send (those are
/// limited like any other message): lists of items, contacts with a picture.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const VERSIONS: &str = "14.0,14.1";
/// What `commands::run` answers; a device may use anything named here.
const COMMANDS: &str = "Sync,SendMail,SmartForward,SmartReply,FolderSync,FolderCreate,FolderDelete,FolderUpdate,MoveItems,GetItemEstimate,MeetingResponse,Search,Settings,Ping,ItemOperations,Provision";

pub(crate) fn routes(state: Arc<AppState>) -> Router {
    Router::new()
        .route(PATH, any(handle))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(MAX_HEARTBEAT + 120),
        ))
        .with_state(state)
}

async fn enabled(state: &AppState) -> anyhow::Result<bool> {
    let db_path = state.db_path.clone();
    let config = jmap::blocking(move || {
        let conn = rmail_common::settings::open(&db_path)?;
        rmail_common::settings::activesync(&conn)
    });
    Ok(busy::optional(config.await)?.is_some_and(|config| config.enabled))
}

fn options() -> Response {
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    headers.insert("MS-Server-ActiveSync", HeaderValue::from_static("14.1"));
    headers.insert("MS-ASProtocolVersions", HeaderValue::from_static(VERSIONS));
    headers.insert("MS-ASProtocolCommands", HeaderValue::from_static(COMMANDS));
    headers.insert(header::ALLOW, HeaderValue::from_static("OPTIONS,POST"));
    headers.insert("Public", HeaderValue::from_static("OPTIONS,POST"));
    response
}

/// The request's parameters: `Cmd`, `DeviceId`, `DeviceType` and others,
/// from a plain query or the base64 form (MS-ASHTTP 2.2.1.1.1.1).
pub(crate) struct Params {
    pub command: String,
    pub device: String,
    pub device_type: String,
    /// The protocol version, 141 for 14.1.
    pub version: u8,
    pub extra: Vec<(String, String)>,
}

impl Params {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.extra
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn query_decode(text: &str) -> String {
    decode_query(text, true)
}

/// Percent-decoding, with `+` as a space only in the plain form (a `+` in
/// the base64 form is part of it).
fn decode_query(text: &str, plus_is_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
        match bytes[i] {
            b'+' if plus_is_space => out.push(b' '),
            b'%' if hex(i + 1).is_some() && hex(i + 2).is_some() => {
                out.push((hex(i + 1).unwrap() * 16 + hex(i + 2).unwrap()) as u8);
                i += 2;
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The commands by their number in the base64 form, also those not served.
const BASE64_COMMANDS: &[&str] = &[
    "Sync",
    "SendMail",
    "SmartForward",
    "SmartReply",
    "GetAttachment",
    "GetHierarchy",
    "CreateCollection",
    "DeleteCollection",
    "MoveCollection",
    "FolderSync",
    "FolderCreate",
    "FolderDelete",
    "FolderUpdate",
    "MoveItems",
    "GetItemEstimate",
    "MeetingResponse",
    "Search",
    "Settings",
    "Ping",
    "ItemOperations",
    "Provision",
    "ResolveRecipients",
    "ValidateCert",
];

pub(crate) fn params(query: &str) -> Option<Params> {
    let plain = query.split('&').any(|pair| pair.starts_with("Cmd="));
    if !plain && !query.is_empty() {
        // The base64 form: version, command, locale, device id, policy
        // key, device type, then tagged parameters.
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(decode_query(query, false))
            .ok()?;
        let command = *bytes.get(1)?;
        let mut at = 4;
        let take = |at: &mut usize| -> Option<Vec<u8>> {
            let length = *bytes.get(*at)? as usize;
            let value = bytes.get(*at + 1..*at + 1 + length)?.to_vec();
            *at += 1 + length;
            Some(value)
        };
        let device = take(&mut at)?;
        let _policy = take(&mut at)?;
        let device_type = take(&mut at)?;
        let mut extra = Vec::new();
        const TAGS: &[(u8, &str)] = &[
            (0, "AttachmentName"),
            (1, "CollectionId"),
            (3, "ItemId"),
            (4, "LongId"),
            (6, "Occurrence"),
            (7, "Options"),
            (8, "User"),
        ];
        while at < bytes.len() {
            let tag = bytes[at];
            at += 1;
            let value = take(&mut at)?;
            if let Some((_, name)) = TAGS.iter().find(|(t, _)| *t == tag) {
                let value = if *name == "Options" {
                    match value.first() {
                        Some(flags) if flags & 0x01 != 0 => "SaveInSent".to_string(),
                        _ => String::new(),
                    }
                } else {
                    String::from_utf8_lossy(&value).into_owned()
                };
                extra.push((name.to_string(), value));
            }
        }
        return Some(Params {
            command: BASE64_COMMANDS.get(command as usize)?.to_string(),
            device: String::from_utf8_lossy(&device).into_owned(),
            device_type: String::from_utf8_lossy(&device_type).into_owned(),
            version: *bytes.first()?,
            extra,
        });
    }
    let mut command = None;
    let mut device = None;
    let mut device_type = String::new();
    let mut extra = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = query_decode(value);
        match key {
            "Cmd" => command = Some(value),
            "DeviceId" => device = Some(value),
            "DeviceType" => device_type = value,
            _ => extra.push((query_decode(key), value)),
        }
    }
    Some(Params {
        command: command?,
        device: device?,
        device_type,
        version: 140,
        extra,
    })
}

fn valid_device(device: &str) -> bool {
    !device.is_empty() && device.len() <= 128 && device.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn wbxml_response(root: &wbxml::Element) -> Response {
    let mut response = (StatusCode::OK, wbxml::encode(root)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.ms-sync.wbxml"),
    );
    headers.insert("MS-Server-ActiveSync", HeaderValue::from_static("14.1"));
    response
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
    match enabled(&state).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return jmap::failure(error),
    }
    if method == Method::OPTIONS {
        return options();
    }
    if method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let user: User = match jmap::authenticate(&state, &headers, &peer).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    // Before the request is read, which can take long.
    let (db_path, address) = (state.db_path.clone(), user.address.clone());
    let access =
        tokio::task::spawn_blocking(move || two_factor::access_stamp(&db_path, &address)).await;
    let access = match access {
        Ok(Ok(Some(access))) => access,
        Ok(Ok(None)) => return jmap::unauthorized(),
        Ok(Err(error)) => return jmap::failure(error),
        Err(error) => return jmap::internal_response(error),
    };
    let Some(mut params) = params(uri.query().unwrap_or_default()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !valid_device(&params.device) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if headers
        .get("ms-asprotocolversion")
        .is_some_and(|version| version.as_bytes() == b"14.1")
    {
        params.version = 141;
    }
    let limit = match params.command.as_str() {
        "SendMail" | "SmartReply" | "SmartForward" => message_body::max_body_bytes(),
        _ => MAX_REQUEST_BYTES,
    };
    let body = match message_body::read(body, limit).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let raw_mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("message/rfc822"));
    commands::run(state, user, access, params, body.bytes.clone(), raw_mime).await
}

#[cfg(test)]
mod tests;
