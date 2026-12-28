//! JMAP Blob management (RFC 9404): `Blob/upload`, `Blob/get` and
//! `Blob/lookup`.
//!
//! - Which blobs there are, and for whom, is decided as for downloads (see
//!   `blob`). Every id that is not a blob the user may read in the account is
//!   answered alike, whether it was made up or is somebody else's.
//! - A few bytes of request can name a large blob many times. So the calls of
//!   one request share an allowance ([`Work`]) for what is read, hashed,
//!   stored and returned.
//! - Blobs that are files are read in pieces, and only the range asked for. A
//!   part of a message has to be decoded, one part at a time.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rmail_common::jmap::mime::{self, BodyPart};
use rmail_common::jmap::store::EmailRow;
use serde_json::{Map, Value, json};
use sha2::Digest;

use super::blob::{self, NewUpload};
use super::email::visible_emails;
use super::set::{self, Outcome, Refused};
use super::{
    Account, Ctx, MAIL, MAX_OBJECTS_IN_SET, MAX_SIZE_REQUEST, MethodError, MethodResult, ids_arg,
    max_size_upload, properties_arg, set_error, set_error_properties, uint_arg,
};

pub(crate) const BLOB: &str = "urn:ietf:params:jmap:blob";

/// Sources of one new blob; the least RFC 9404 section 3.1 allows.
const MAX_DATA_SOURCES: usize = 64;
/// The types with blobs here, for `Blob/lookup`.
const LOOKUP_TYPES: &[&str] = &["Mailbox", "Thread", "Email"];
/// By preference. Names of the HTTP digest algorithm registry in lower case.
const DIGESTS: &[&str] = &["sha-256", "sha"];
const DIGEST_PREFIX: &str = "digest:";

/// What finding a blob counts for, however little of it is read.
const LOOKUP_COST: u64 = 16 * 1024;
/// Blobs one request may create.
const MAX_CREATED: usize = MAX_OBJECTS_IN_SET;
/// Data one request may be answered with, as it is written in JSON. Larger
/// blobs are for the download endpoint.
const MAX_RETURNED: u64 = MAX_SIZE_REQUEST as u64;

/// Octets one request may have read, hashed and stored: enough to put
/// together the largest blob there can be, and then read it once.
fn max_octets() -> u64 {
    max_size_upload() as u64 * 2
}

pub(crate) fn account_capability() -> Value {
    json!({
        "maxSizeBlobSet": max_size_upload(),
        "maxDataSources": MAX_DATA_SOURCES,
        "supportedTypeNames": LOOKUP_TYPES,
        "supportedDigestAlgorithms": DIGESTS,
    })
}

/// What the `Blob/*` calls of one request did so far.
#[derive(Default)]
pub(crate) struct Work {
    octets: u64,
    returned: u64,
    created: usize,
}

const TOO_LARGE: &str = "requestTooLarge";

impl Work {
    /// Count `octets` before they are read, or refuse.
    fn spend(&mut self, octets: u64) -> Result<(), MethodError> {
        let total = self.octets.saturating_add(octets);
        if total > max_octets() {
            return Err(MethodError::with(
                TOO_LARGE,
                "the request reads too much blob data; send several, or use the download URL",
            ));
        }
        self.octets = total;
        Ok(())
    }

    fn check_returned(&self, octets: u64) -> Result<(), MethodError> {
        if self.returned.saturating_add(octets) > MAX_RETURNED {
            return Err(MethodError::with(
                TOO_LARGE,
                "too much blob data for one response; ask for ranges, or use the download URL",
            ));
        }
        Ok(())
    }

    fn return_data(&mut self, octets: u64) -> Result<(), MethodError> {
        self.check_returned(octets)?;
        self.returned += octets;
        Ok(())
    }
}

/// A blob that was found.
enum Found {
    /// A whole message or an upload, and its size.
    File(File, u64),
    /// A decoded part of a message.
    Part(Arc<Vec<u8>>),
}

impl Found {
    fn size(&self) -> u64 {
        match self {
            Self::File(_, size) => *size,
            Self::Part(bytes) => bytes.len() as u64,
        }
    }

    fn range(self, offset: u64, length: u64) -> std::io::Result<Box<dyn Read>> {
        Ok(match self {
            Self::File(mut file, _) => {
                file.seek(SeekFrom::Start(offset))?;
                Box::new(file.take(length))
            }
            Self::Part(bytes) => {
                let mut bytes = Cursor::new(PartBytes(bytes));
                bytes.set_position(offset);
                Box::new(bytes.take(length))
            }
        })
    }
}

struct PartBytes(Arc<Vec<u8>>);

impl AsRef<[u8]> for PartBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// The email that a blob id is or is a part of; none for an upload.
fn email_id(blob_id: &str) -> Option<&str> {
    let email_id = blob_id.split_once('_').map_or(blob_id, |(id, _)| id);
    (!blob_id.starts_with('U')).then_some(email_id)
}

/// Finds the blobs of one call. It remembers the last message and the last
/// part, as calls often name several of one message.
struct Blobs<'a> {
    account: &'a Account,
    /// The emails asked for so far, `None` for those there are not.
    emails: HashMap<String, Option<EmailRow>>,
    message: Option<(String, Vec<u8>, BodyPart)>,
    part: Option<(String, Arc<Vec<u8>>)>,
}

impl<'a> Blobs<'a> {
    fn new(account: &'a Account) -> Self {
        Self {
            account,
            emails: HashMap::new(),
            message: None,
            part: None,
        }
    }

    /// Find the emails of `blob_ids`, all at once.
    fn find_emails(&mut self, ctx: &Ctx, blob_ids: &[String]) -> Result<(), MethodError> {
        let mut new = Vec::new();
        for id in blob_ids.iter().filter_map(|id| email_id(id)) {
            if !self.emails.contains_key(id) {
                self.emails.insert(id.to_string(), None);
                new.push(id.to_string());
            }
        }
        if !new.is_empty() {
            for row in visible_emails(ctx, self.account, &new)? {
                self.emails.insert(row.email_id.clone(), Some(row));
            }
        }
        Ok(())
    }

    fn email(&self, email_id: &str) -> Option<&EmailRow> {
        self.emails.get(email_id)?.as_ref()
    }

    fn message_file(&self, email_id: &str) -> Result<Option<(File, u64)>, MethodError> {
        let mut copies = self.email(email_id).into_iter().flat_map(|row| &row.copies);
        let file =
            copies.find_map(|copy| rmail_common::maildir::open_message_file(&copy.path).ok());
        Ok(match file {
            Some(file) => {
                let size = file.metadata().map_err(anyhow::Error::from)?.len();
                Some((file, size))
            }
            None => None,
        })
    }

    /// Look at a part of a message, without decoding it.
    fn part_of<T>(
        &mut self,
        ctx: &mut Ctx,
        email_id: &str,
        part_id: &str,
        look: impl FnOnce(&mut Ctx, &BodyPart, &[u8]) -> Result<T, MethodError>,
    ) -> Result<Option<T>, MethodError> {
        if self.message.as_ref().is_none_or(|(id, ..)| id != email_id) {
            self.message = None;
            let Some((mut file, size)) = self.message_file(email_id)? else {
                return Ok(None);
            };
            ctx.blob_work.spend(size)?;
            let mut message = Vec::new();
            file.read_to_end(&mut message)
                .map_err(anyhow::Error::from)?;
            let root = mime::parse(&message);
            self.message = Some((email_id.to_string(), message, root));
        }
        let found = self
            .message
            .as_ref()
            .and_then(|(_, message, root)| Some((root.find(part_id)?, message)));
        match found {
            Some((part, message)) => look(ctx, part, message).map(Some),
            None => Ok(None),
        }
    }

    fn find(&mut self, ctx: &mut Ctx, blob_id: &str) -> Result<Option<Found>, MethodError> {
        ctx.blob_work.spend(LOOKUP_COST)?;
        if blob_id.starts_with('U') {
            let Some(file) = blob::open_upload(ctx, blob_id) else {
                return Ok(None);
            };
            let size = file.metadata().map_err(anyhow::Error::from)?.len();
            return Ok(Some(Found::File(file, size)));
        }
        self.find_emails(ctx, &[blob_id.to_string()])?;
        let Some((email_id, part_id)) = blob_id.split_once('_') else {
            let file = self.message_file(blob_id)?;
            return Ok(file.map(|(file, size)| Found::File(file, size)));
        };
        if let Some((id, bytes)) = &self.part
            && id == blob_id
        {
            return Ok(Some(Found::Part(bytes.clone())));
        }
        self.part = None;
        let part = self.part_of(ctx, email_id, part_id, |ctx, part, message| {
            ctx.blob_work.spend(part.body.len() as u64)?;
            Ok(Arc::new(part.decoded(message)))
        })?;
        Ok(part.map(|bytes| {
            self.part = Some((blob_id.to_string(), bytes.clone()));
            Found::Part(bytes)
        }))
    }
}

/// `items` without repetitions, in their order.
fn unique<T: Clone + Eq + std::hash::Hash>(items: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

fn required_ids(ctx: &Ctx, args: &Map<String, Value>) -> Result<Vec<String>, MethodError> {
    let ids = ids_arg(ctx, args, "ids")?
        .ok_or_else(|| MethodError::invalid("ids is required: blobs cannot be listed"))?;
    Ok(unique(ids))
}

// ---------------------------------------------------------------------------
// Blob/upload

/// A `DataSourceObject`.
enum Source<'a> {
    Bytes(&'a [u8]),
    Base64(&'a str),
    Blob {
        id: &'a str,
        offset: u64,
        length: Option<u64>,
    },
}

fn invalid_data(description: &str) -> Refused {
    set_error_properties("invalidProperties", description, &["data"]).into()
}

fn source(value: &Value) -> Result<Source<'_>, Refused> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_data("a data source must be an object"))?;
    // What is not understood may change what is meant, so it is refused.
    let known = ["data:asText", "data:asBase64", "blobId", "offset", "length"];
    if object.keys().any(|key| !known.contains(&key.as_str())) {
        return Err(invalid_data("a data source has an unknown property"));
    }
    let given = |name: &str| object.get(name).filter(|value| !value.is_null());
    let text = |name: &str| {
        given(name)
            .map(|value| value.as_str())
            .map(|text| text.ok_or_else(|| invalid_data("a data source property must be a string")))
            .transpose()
    };
    let number = |name: &str| {
        given(name)
            .map(|value| value.as_u64())
            .map(|number| {
                number.ok_or_else(|| invalid_data("offset and length must be unsigned integers"))
            })
            .transpose()
    };
    let (offset, length) = (number("offset")?, number("length")?);
    match (
        text("data:asText")?,
        text("data:asBase64")?,
        text("blobId")?,
    ) {
        (None, None, Some(id)) => Ok(Source::Blob {
            id,
            offset: offset.unwrap_or(0),
            length,
        }),
        (Some(_), None, None) | (None, Some(_), None) if offset.or(length).is_some() => {
            Err(invalid_data("offset and length are for blobId"))
        }
        (Some(text), None, None) => Ok(Source::Bytes(text.as_bytes())),
        (None, Some(text), None) => Ok(Source::Base64(text)),
        _ => Err(invalid_data(
            "a data source must have one of data:asText, data:asBase64 and blobId",
        )),
    }
}

/// The error for one blob when the allowance of the request is used up.
fn out_of_work(error: MethodError) -> Refused {
    if error.kind == TOO_LARGE {
        return set_error("rateLimit", "the request reads too much blob data").into();
    }
    error.into()
}

fn create(ctx: &mut Ctx, blobs: &mut Blobs, value: &Value) -> Result<Value, Refused> {
    let object = set::object(value)?;
    if let Some(key) = object.keys().find(|key| *key != "data" && *key != "type") {
        let description = "the property cannot be set";
        return Err(set_error_properties("invalidProperties", description, &[key]).into());
    }
    let content_type = match object.get("type") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => blob::sane_type(text),
        Some(_) => {
            let description = "must be a string or null";
            return Err(set_error_properties("invalidProperties", description, &["type"]).into());
        }
    };
    // Reported as it is stored, like an upload's.
    let content_type = content_type.unwrap_or_else(|| blob::UNKNOWN_TYPE.to_string());
    let sources = object
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_data("data must be a list of data sources"))?;
    if sources.len() > MAX_DATA_SOURCES {
        return Err(invalid_data("more data sources than maxDataSources"));
    }
    let sources = sources.iter().map(source).collect::<Result<Vec<_>, _>>()?;

    if ctx.blob_work.created >= MAX_CREATED {
        return Err(set_error("rateLimit", "too many blobs in one request").into());
    }
    ctx.blob_work.created += 1;
    ctx.blob_work.spend(LOOKUP_COST).map_err(out_of_work)?;
    let mut upload =
        NewUpload::create(&ctx.app.mail_root, &ctx.user).map_err(anyhow::Error::from)?;
    let mut size = 0;
    let mut grow = |ctx: &mut Ctx, octets: u64| -> Result<(), Refused> {
        size += octets;
        if size > max_size_upload() as u64 {
            return Err(set_error("tooLarge", "the blob is larger than maxSizeBlobSet").into());
        }
        ctx.blob_work.spend(octets).map_err(out_of_work)
    };
    for source in sources {
        match source {
            Source::Bytes(bytes) => {
                grow(ctx, bytes.len() as u64)?;
                upload.write_all(bytes).map_err(anyhow::Error::from)?;
            }
            Source::Base64(text) => {
                let bytes = STANDARD
                    .decode(text)
                    .map_err(|_| invalid_data("data:asBase64 is not base64"))?;
                grow(ctx, bytes.len() as u64)?;
                upload.write_all(&bytes).map_err(anyhow::Error::from)?;
            }
            Source::Blob { id, offset, length } => {
                let found = match ctx.resolve_id(id) {
                    Some(id) => blobs.find(ctx, &id).map_err(out_of_work)?,
                    None => None,
                };
                let Some(found) = found else {
                    let mut error = set_error("blobNotFound", "no such blob");
                    error["notFound"] = json!([id]);
                    return Err(error.into());
                };
                let rest = found
                    .size()
                    .checked_sub(offset)
                    .filter(|rest| length.is_none_or(|length| length <= *rest))
                    .ok_or_else(|| invalid_data("the range ends after the blob"))?;
                let length = length.unwrap_or(rest);
                grow(ctx, length)?;
                let mut range = found.range(offset, length).map_err(anyhow::Error::from)?;
                let copied = std::io::copy(&mut range, &mut upload).map_err(anyhow::Error::from)?;
                if copied != length {
                    return Err(anyhow::anyhow!("a blob became shorter").into());
                }
            }
        }
    }
    let id = upload.finish(&content_type).map_err(anyhow::Error::from)?;
    Ok(json!({"id": id, "type": content_type, "size": size}))
}

pub(crate) fn upload(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let account = ctx.account(&args)?;
    let creations = args
        .get("create")
        .and_then(Value::as_object)
        .ok_or_else(|| MethodError::invalid("create must be an object"))?;
    if creations.len() > MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(TOO_LARGE));
    }
    blob::tidy_uploads(&ctx.app.mail_root, &ctx.user);
    let mut blobs = Blobs::new(&account);
    let mut outcome = Outcome::default();
    for (creation_id, value) in creations {
        outcome.create(ctx, creation_id.clone(), |ctx| {
            create(ctx, &mut blobs, value)
        });
    }
    Ok(vec![(
        "Blob/upload".to_string(),
        json!({
            "accountId": account.id,
            "created": set::null_if_empty(outcome.created),
            "notCreated": set::null_if_empty(outcome.not_created),
        }),
    )])
}

// ---------------------------------------------------------------------------
// Blob/get

/// The digests one call asks for.
struct Hashes {
    sha: Option<sha1::Sha1>,
    sha256: Option<sha2::Sha256>,
}

impl Hashes {
    fn new(properties: &[String]) -> Self {
        let asked = |name: &str| {
            properties
                .iter()
                .any(|property| property.strip_prefix(DIGEST_PREFIX) == Some(name))
        };
        Self {
            sha: asked("sha").then(sha1::Sha1::new),
            sha256: asked("sha-256").then(sha2::Sha256::new),
        }
    }

    fn count(&self) -> u64 {
        u64::from(self.sha.is_some()) + u64::from(self.sha256.is_some())
    }

    fn update(&mut self, bytes: &[u8]) {
        if let Some(sha) = &mut self.sha {
            sha.update(bytes);
        }
        if let Some(sha256) = &mut self.sha256 {
            sha256.update(bytes);
        }
    }

    fn finish(self, out: &mut Map<String, Value>) {
        let mut add = |name: &str, digest: &[u8]| {
            out.insert(
                format!("{DIGEST_PREFIX}{name}"),
                json!(STANDARD.encode(digest)),
            );
        };
        if let Some(sha) = self.sha {
            add("sha", &sha.finalize());
        }
        if let Some(sha256) = self.sha256 {
            add("sha-256", &sha256.finalize());
        }
    }
}

/// How long `text` gets as a JSON string: control characters take six bytes.
fn json_size(text: &str) -> u64 {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum()
}

/// What of the blob to return, and in which form.
struct Wanted {
    properties: Vec<String>,
    offset: u64,
    length: Option<u64>,
}

impl Wanted {
    fn has(&self, property: &str) -> bool {
        self.properties.iter().any(|wanted| wanted == property)
    }

    fn describe(&self, ctx: &mut Ctx, id: &str, found: Found) -> Result<Value, MethodError> {
        let size = found.size();
        let rest = size.saturating_sub(self.offset);
        let length = self.length.unwrap_or(rest).min(rest);
        let mut out = Map::new();
        out.insert("id".to_string(), json!(id));
        if self.has("size") {
            out.insert("size".to_string(), json!(size));
        }
        if self.offset > size || self.length.is_some_and(|length| length > rest) {
            out.insert("isTruncated".to_string(), json!(true));
        }
        let (either, as_text, as_base64) = (
            self.has("data"),
            self.has("data:asText"),
            self.has("data:asBase64"),
        );
        let data = either || as_text || as_base64;
        let mut hashes = Hashes::new(&self.properties);
        if data {
            ctx.blob_work.check_returned(length)?;
        }
        ctx.blob_work
            .spend(length.saturating_mul(hashes.count() + u64::from(data)))?;
        let mut range = found
            .range(self.offset.min(size), length)
            .map_err(anyhow::Error::from)?;
        if data {
            let mut bytes = Vec::new();
            range.read_to_end(&mut bytes).map_err(anyhow::Error::from)?;
            hashes.update(&bytes);
            let text = match either || as_text {
                true => std::str::from_utf8(&bytes).ok(),
                false => None,
            };
            if (either || as_text) && text.is_none() {
                out.insert("isEncodingProblem".to_string(), json!(true));
            }
            if as_base64 || (either && text.is_none()) {
                let encoded = STANDARD.encode(&bytes);
                ctx.blob_work.return_data(encoded.len() as u64)?;
                out.insert("data:asBase64".to_string(), Value::String(encoded));
            }
            if let Some(text) = text {
                ctx.blob_work.return_data(json_size(text))?;
            }
            if text.is_some() || as_text {
                out.insert("data:asText".to_string(), json!(text));
            }
        } else if hashes.count() > 0 {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match range.read(&mut buffer).map_err(anyhow::Error::from)? {
                    0 => break,
                    read => hashes.update(&buffer[..read]),
                }
            }
        }
        hashes.finish(&mut out);
        Ok(Value::Object(out))
    }
}

pub(crate) fn get(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let account = ctx.account(&args)?;
    let ids = required_ids(ctx, &args)?;
    let known = ["id", "data", "data:asText", "data:asBase64", "size"];
    let wanted = Wanted {
        properties: properties_arg(&args, "properties", &known, &["data", "size"], |name| {
            name.strip_prefix(DIGEST_PREFIX)
                .is_some_and(|algorithm| DIGESTS.contains(&algorithm))
        })?,
        offset: uint_arg(&args, "offset")?.unwrap_or(0),
        length: uint_arg(&args, "length")?,
    };
    let mut blobs = Blobs::new(&account);
    blobs.find_emails(ctx, &ids)?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        match blobs.find(ctx, &id)? {
            Some(found) => list.push(wanted.describe(ctx, &id, found)?),
            None => not_found.push(id),
        }
    }
    Ok(vec![(
        "Blob/get".to_string(),
        json!({"accountId": account.id, "list": list, "notFound": not_found}),
    )])
}

// ---------------------------------------------------------------------------
// Blob/lookup

/// What has the blobs. An id that is no blob is in nothing, and is not told
/// apart from an upload nobody used yet (RFC 9404 section 4.3), so `notFound`,
/// which only the RFC's example has, stays empty.
pub(crate) fn lookup(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let account = ctx.account(&args)?;
    let type_names = args
        .get("typeNames")
        .and_then(Value::as_array)
        .ok_or_else(|| MethodError::invalid("typeNames must be a list"))?
        .iter()
        .map(|name| {
            let name = name
                .as_str()
                .ok_or_else(|| MethodError::invalid("typeNames must hold strings"))?;
            LOOKUP_TYPES
                .iter()
                .find(|known| **known == name && ctx.using.contains(MAIL))
                .copied()
                .ok_or_else(|| MethodError::new("unknownDataType"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let type_names = unique(type_names);
    let ids = required_ids(ctx, &args)?;
    ctx.blob_work.spend(LOOKUP_COST * ids.len() as u64)?;
    let mut blobs = Blobs::new(&account);
    blobs.find_emails(ctx, &ids)?;
    let mut list = Vec::new();
    for id in ids {
        let there = match id.split_once('_').filter(|_| email_id(&id).is_some()) {
            Some((email_id, part_id)) => blobs
                .part_of(ctx, email_id, part_id, |_, _, _| Ok(()))?
                .is_some(),
            None => true,
        };
        let email = email_id(&id)
            .and_then(|email_id| blobs.email(email_id))
            .filter(|_| there);
        let mut matched = Map::new();
        for name in &type_names {
            let mut ids = match (*name, email) {
                (_, None) => Vec::new(),
                ("Mailbox", Some(row)) => row
                    .copies
                    .iter()
                    .map(|copy| copy.mailbox_id.clone())
                    .collect(),
                ("Thread", Some(row)) => vec![row.thread_id.clone()],
                (_, Some(row)) => vec![row.email_id.clone()],
            };
            ids.sort();
            ids.dedup();
            matched.insert(name.to_string(), json!(ids));
        }
        list.push(json!({"id": id, "matchedIds": matched}));
    }
    Ok(vec![(
        "Blob/lookup".to_string(),
        json!({"accountId": account.id, "list": list, "notFound": []}),
    )])
}
