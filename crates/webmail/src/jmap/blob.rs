//! Blobs (RFC 8620 section 6): uploads, and the stored messages and their
//! parts.
//!
//! - A message's blob id is its EMAILID; a part's is `<EMAILID>_<partId>`.
//! - Uploads get ids starting with `U` and live for a day in the uploading
//!   user's own directory, whatever account they were uploaded to, so only
//!   that user can use them. When a user has too many, the oldest go earlier
//!   (RFC 8620 section 6).
//!
//! `blob_methods` has the same blobs as method calls (RFC 9404).

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rmail_common::http::Peer;
use rmail_common::jmap::mime;
use serde_json::json;

use super::email::visible_emails;
use super::{Account, Ctx, MethodError, User, authenticate, blocking, json_response};
use crate::api::AppState;

const UPLOAD_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Uploads kept for one user at once.
const MAX_UPLOADS: usize = 4000;

/// What the uploads kept for one user may add up to: several messages with as
/// many attachments as fit, more than one request can add, and enough for apps
/// that upload hundreds of messages before they import them.
pub(crate) fn max_uploads_bytes() -> u64 {
    (super::max_size_upload() as u64 * 8).max(1024 * 1024 * 1024)
}

fn uploads_dir(mail_root: &std::path::Path, user: &User) -> PathBuf {
    let account =
        rmail_common::imap_state::account_maildir(mail_root, &user.domain, &user.localpart);
    account
        .parent()
        .map(|parent| parent.join("jmap-uploads"))
        .unwrap_or_else(|| account.join("jmap-uploads"))
}

fn valid_upload_id(id: &str) -> bool {
    id.len() == 25 && id.starts_with('U') && id[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `blob_id` names a whole stored message.
pub(crate) fn is_message(blob_id: &str) -> bool {
    !blob_id.starts_with('U') && !blob_id.contains('_')
}

/// The bytes behind `blob_id`, if the user may read them in `account`.
pub(crate) fn blob_bytes(
    ctx: &Ctx,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Vec<u8>>, MethodError> {
    if blob_id.starts_with('U') {
        if !valid_upload_id(blob_id) {
            return Ok(None);
        }
        let path = uploads_dir(&ctx.app.mail_root, &ctx.user).join(blob_id);
        return Ok(std::fs::read(path).ok());
    }
    let (email_id, part_id) = match blob_id.split_once('_') {
        Some((email_id, part_id)) => (email_id, Some(part_id)),
        None => (blob_id, None),
    };
    let Some(row) = visible_emails(ctx, account, &[email_id.to_string()])?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    let Some(data) = row
        .copies
        .iter()
        .find_map(|copy| rmail_common::maildir::read_message_file(&copy.path).ok())
    else {
        return Ok(None);
    };
    Ok(match part_id {
        None => Some(data),
        Some(part_id) => mime::parse(&data)
            .find(part_id)
            .map(|part| part.decoded(&data)),
    })
}

/// The file of one of the user's uploads.
pub(crate) fn open_upload(ctx: &Ctx, blob_id: &str) -> Option<File> {
    if !valid_upload_id(blob_id) {
        return None;
    }
    File::open(uploads_dir(&ctx.app.mail_root, &ctx.user).join(blob_id)).ok()
}

/// An upload being written. Unless it is finished, nothing of it stays.
pub(crate) struct NewUpload {
    dir: PathBuf,
    id: String,
    file: BufWriter<File>,
    finished: bool,
}

impl NewUpload {
    pub fn create(mail_root: &std::path::Path, user: &User) -> std::io::Result<Self> {
        let dir = uploads_dir(mail_root, user);
        std::fs::create_dir_all(&dir)?;
        let id = format!("U{:024x}", rand::random::<u128>() >> 32);
        let file = BufWriter::new(File::create_new(dir.join(&id))?);
        Ok(Self {
            dir,
            id,
            file,
            finished: false,
        })
    }

    /// Keep it as `content_type`; returns the blob id.
    pub fn finish(mut self, content_type: &str) -> std::io::Result<String> {
        self.file.flush()?;
        std::fs::write(self.dir.join(format!("{}.type", self.id)), content_type)?;
        self.finished = true;
        Ok(self.id.clone())
    }
}

impl Write for NewUpload {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Drop for NewUpload {
    fn drop(&mut self) {
        if !self.finished {
            let _ = std::fs::remove_file(self.dir.join(&self.id));
            let _ = std::fs::remove_file(self.dir.join(format!("{}.type", self.id)));
        }
    }
}

/// Forget uploads nobody used within their lifetime, and the oldest ones of a
/// user who has more than is kept, but none of those just `added`. Called
/// before adding some, to have the space, and after it, to keep to the limits.
pub(crate) fn tidy_uploads(mail_root: &std::path::Path, user: &User, added: &[&str]) {
    tidy(
        &uploads_dir(mail_root, user),
        MAX_UPLOADS,
        max_uploads_bytes(),
        added,
    );
}

fn tidy(dir: &std::path::Path, max_count: usize, max_bytes: u64, added: &[&str]) {
    // One at a time: two that count the same uploads would each delete some.
    static TIDYING: Mutex<()> = Mutex::new(());
    let _guard = TIDYING.lock().unwrap_or_else(|error| error.into_inner());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let mut kept = Vec::new();
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        let stale = now
            .duration_since(modified)
            .is_ok_and(|age| age > UPLOAD_LIFETIME);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        } else if let Some(id) = entry.file_name().to_str().filter(|id| valid_upload_id(id)) {
            kept.push((modified, id.to_string(), metadata.len()));
        }
    }
    let mut count = kept.len();
    let mut bytes = kept.iter().map(|(_, _, size)| size).sum::<u64>();
    if count <= max_count && bytes <= max_bytes {
        return;
    }
    kept.sort();
    for (_, id, size) in kept {
        if count <= max_count && bytes <= max_bytes {
            break;
        }
        if added.contains(&id.as_str()) {
            continue;
        }
        let _ = std::fs::remove_file(dir.join(&id));
        let _ = std::fs::remove_file(dir.join(format!("{id}.type")));
        count -= 1;
        bytes -= size;
    }
}

fn upload_type(blob_id: &str, dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join(format!("{blob_id}.type")))
        .unwrap_or_else(|_| UNKNOWN_TYPE.to_string())
}

/// The type of an upload that came without a usable one.
pub(crate) const UNKNOWN_TYPE: &str = "application/octet-stream";

/// Media types are `type/subtype` with token characters only.
pub(crate) fn sane_type(value: &str) -> Option<String> {
    let value = value.split(';').next()?.trim().to_ascii_lowercase();
    let (kind, sub) = value.split_once('/')?;
    let token = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&byte))
    };
    (token(kind) && token(sub)).then_some(value)
}

pub(crate) async fn upload(
    app: State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let state = app.0;
    if super::from_another_site(&headers) {
        return super::cross_site_refusal();
    }
    let user = match authenticate(&state, &headers, &peer).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    let body = match crate::message_body::read(body, super::max_size_upload()).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(sane_type)
        .unwrap_or_else(|| UNKNOWN_TYPE.to_string());
    let task_state = state.clone();
    let outcome = blocking(move || {
        let accounts = super::accounts(&task_state, &user)?;
        if !accounts.iter().any(|account| account.id == account_id) {
            return Ok(None);
        }
        tidy_uploads(&task_state.mail_root, &user, &[]);
        let mut upload = NewUpload::create(&task_state.mail_root, &user)?;
        upload.write_all(&body.bytes)?;
        let blob_id = upload.finish(&content_type)?;
        tidy_uploads(&task_state.mail_root, &user, &[&blob_id]);
        Ok(Some(json!({
            "accountId": account_id,
            "blobId": blob_id,
            "type": content_type,
            "size": body.bytes.len(),
        })))
    })
    .await;
    match outcome {
        Ok(Some(value)) => {
            let mut response = json_response(&value);
            *response.status_mut() = StatusCode::CREATED;
            response
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no such account").into_response(),
        Err(error) => super::failure(error),
    }
}

/// `filename*=` value for Content-Disposition (RFC 6266, RFC 8187).
fn disposition(name: &str) -> String {
    let encoded = name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect::<String>();
    format!("attachment; filename*=UTF-8''{encoded}")
}

pub(crate) async fn download(
    app: State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    Path((account_id, blob_id, name)): Path<(String, String, String)>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let state = app.0;
    let user = match authenticate(&state, &headers, &peer).await {
        Ok(user) => user,
        Err(response) => return *response,
    };
    let task_state = state.clone();
    let task_blob = blob_id.clone();
    let outcome = blocking(move || {
        let accounts = super::accounts(&task_state, &user)?;
        let mut ctx = Ctx::new(task_state.clone(), user.clone(), accounts);
        let account = match ctx.account_by_id(&account_id) {
            Ok(account) => account,
            Err(error) if error.is_busy() => return Err(error.into_error()),
            Err(_) => return Ok(None),
        };
        let data = blob_bytes(&ctx, &account, &task_blob).map_err(MethodError::into_error)?;
        let stored_type = task_blob
            .starts_with('U')
            .then(|| upload_type(&task_blob, &uploads_dir(&task_state.mail_root, &user)));
        Ok(data.map(|data| (data, stored_type)))
    })
    .await;
    match outcome {
        Ok(Some((data, stored_type))) => {
            let content_type = params
                .get("accept")
                .and_then(|accept| sane_type(accept))
                .or(stored_type)
                .unwrap_or_else(|| UNKNOWN_TYPE.to_string());
            let mut response = (StatusCode::OK, data).into_response();
            let headers = response.headers_mut();
            if let Ok(value) = HeaderValue::from_str(&content_type) {
                headers.insert(header::CONTENT_TYPE, value);
            }
            if let Ok(value) = HeaderValue::from_str(&disposition(&name)) {
                headers.insert(header::CONTENT_DISPOSITION, value);
            }
            response
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no such blob").into_response(),
        Err(error) => super::failure(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_uploads_go_first_when_there_are_too_many() {
        let td = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let id = |n: u64| format!("U{n:024x}");
        let add = |n: u64, size: usize, age: Duration| {
            for (name, bytes) in [(id(n), vec![0; size]), (format!("{}.type", id(n)), vec![])] {
                let path = td.path().join(name);
                std::fs::write(&path, bytes).unwrap();
                let file = File::options().write(true).open(path).unwrap();
                file.set_modified(now - age).unwrap();
            }
        };
        let left = || {
            let mut names = std::fs::read_dir(td.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let both = |n: u64| [id(n), format!("{}.type", id(n))];

        add(1, 10, Duration::from_secs(30));
        add(2, 10, Duration::from_secs(20));
        add(3, 10, Duration::from_secs(10));
        add(4, 10, UPLOAD_LIFETIME + Duration::from_secs(60));
        tidy(td.path(), 3, 30, &[]);
        assert_eq!(left(), [both(1), both(2), both(3)].concat());
        tidy(td.path(), 3, 29, &[]);
        assert_eq!(left(), [both(2), both(3)].concat());
        // Not the one just added, though it is the oldest and too large alone.
        tidy(td.path(), 1, 5, &[&id(2)]);
        assert_eq!(left(), both(2));
        add(3, 10, Duration::from_secs(10));
        tidy(td.path(), 1, 30, &[]);
        assert_eq!(left(), both(3));
    }
}
