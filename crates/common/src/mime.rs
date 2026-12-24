//! Parsing stored messages: headers (RFC 2047), MIME multipart bodies,
//! transfer encodings, inline images, and sanitizing HTML for the webmail
//! reader. Shared by webmail and the mail classifier.

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use serde::Serialize;

use crate::signed;

/// Nested multipart levels followed; deeper parts are ignored.
const MAX_DEPTH: usize = 12;

/// The largest HTML [`display_html`] builds by putting inline images into
/// it. One image may be referenced any number of times, so the size of the
/// message does not bound the size of the result.
pub const MAX_DISPLAY_HTML_BYTES: usize = 24 * 1024 * 1024;

#[derive(Default)]
pub struct ParsedMessage {
    pub from: String,
    pub to: String,
    pub cc: String,
    /// Only present in copies the sender kept (Sent, Drafts).
    pub bcc: String,
    pub reply_to: String,
    pub subject: String,
    pub date: String,
    pub list_id: String,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: String,
    pub text_body: String,
    /// The HTML as sent: `cid:` references are not resolved. Lists, search
    /// and the classifier parse many messages and need no pictures; what
    /// shows one message uses [`display_html`].
    pub html_body: Option<String>,
    /// Images the HTML refers to with `cid:`, not among `attachments`.
    pub inline_images: Vec<InlineImage>,
    pub attachments: Vec<Attachment>,
}

/// A part of the message offered for download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attachment {
    /// Position among the message's leaf parts; stable for a given message.
    pub index: usize,
    pub filename: String,
    /// Lower-case `type/subtype`.
    pub content_type: String,
    /// Decoded size in bytes.
    pub size: usize,
    /// `Content-Disposition: inline` (shown in the body by some clients).
    pub inline: bool,
}

/// An image part with a `Content-ID`, for use inside the HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineImage {
    /// The `Content-ID` without its angle brackets.
    pub cid: String,
    /// Where it is and what it is, as for an attachment.
    pub part: Attachment,
}

/// A non-multipart part: its headers and still-encoded body.
struct Leaf<'a> {
    /// The headers as they were sent.
    head: &'a [u8],
    headers: HashMap<String, String>,
    body: &'a [u8],
}

impl Leaf<'_> {
    fn content_type(&self) -> String {
        self.headers
            .get("content-type")
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| value.contains('/'))
            .unwrap_or_else(|| "text/plain".to_string())
    }

    fn param(&self, header: &str, name: &str) -> Option<String> {
        self.headers
            .get(header)
            .and_then(|value| header_params(value).remove(name))
    }

    fn disposition(&self) -> String {
        self.headers
            .get("content-disposition")
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default()
    }

    fn filename(&self) -> Option<String> {
        self.param("content-disposition", "filename")
            .or_else(|| self.param("content-type", "name"))
            .map(|name| sanitize_filename(&name))
            .filter(|name| !name.is_empty())
    }

    fn decoded(&self) -> Vec<u8> {
        let encoding = self
            .headers
            .get("content-transfer-encoding")
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default();
        decode_transfer_bytes(self.body, &encoding)
    }

    /// The part as text, with LF line ends.
    fn text(&self) -> String {
        decode_charset(
            &self.decoded(),
            self.param("content-type", "charset").as_deref(),
        )
        .replace("\r\n", "\n")
    }
}

/// How a message is signed or encrypted, judged from its top-level
/// `Content-Type` (or an armored OpenPGP block in a plain-text body):
/// `pgp-encrypted`, `pgp-signed`, `pgp-inline`, `smime-encrypted`,
/// `smime-signed` (detached) or `smime-opaque` (signed-data inside). The
/// webmail reader decrypts and verifies these in the browser, and
/// [`signed::unseal`] finds what is signed.
pub fn protection(bytes: &[u8]) -> Option<&'static str> {
    let (head, body) = split_head(bytes);
    let headers = parse_headers(head);
    let content_type = headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let kind = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let params = header_params(content_type);
    let param = |name: &str| {
        params
            .get(name)
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default()
    };
    match kind.as_str() {
        "multipart/encrypted" if param("protocol") == "application/pgp-encrypted" => {
            Some("pgp-encrypted")
        }
        "multipart/signed" => match param("protocol").as_str() {
            "application/pgp-signature" => Some("pgp-signed"),
            "application/pkcs7-signature" | "application/x-pkcs7-signature" => Some("smime-signed"),
            _ => None,
        },
        "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
            match param("smime-type").as_str() {
                "signed-data" => Some("smime-opaque"),
                "enveloped-data" | "authenveloped-data" => Some("smime-encrypted"),
                "" if signed::is_signed_data(&signed::opaque_data(bytes)) => Some("smime-opaque"),
                "" => Some("smime-encrypted"),
                _ => None,
            }
        }
        "" | "text/plain" => {
            let start = &body[..body.len().min(64 * 1024)];
            let text = String::from_utf8_lossy(start);
            if text.contains("-----BEGIN PGP MESSAGE-----") {
                Some("pgp-inline")
            } else if text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
                Some("pgp-inline-signed")
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn parse_message(bytes: &[u8]) -> ParsedMessage {
    let (head, body) = split_head(bytes);
    let headers = parse_headers(head);
    let mut parsed = ParsedMessage::default();
    let get = |name: &str| headers.get(name).cloned().unwrap_or_default();
    parsed.from = get("from");
    parsed.to = get("to");
    parsed.cc = get("cc");
    parsed.bcc = get("bcc");
    parsed.reply_to = get("reply-to");
    parsed.subject = get("subject");
    parsed.date = get("date");
    parsed.list_id = get("list-id");
    parsed.message_id = get("message-id");
    parsed.in_reply_to = get("in-reply-to");
    parsed.references = get("references");

    let mut parts = Vec::new();
    collect_leaves(head, headers, body, 0, &mut parts);
    let mut text = None;
    let mut html = None;
    for (index, part) in parts.iter().enumerate() {
        let content_type = part.content_type();
        let disposition = part.disposition();
        let filename = part.filename();
        let body_candidate = disposition != "attachment" && filename.is_none();
        if body_candidate && content_type == "text/plain" && text.is_none() {
            text = Some(part.text());
        } else if body_candidate && content_type == "text/html" && html.is_none() {
            html = Some(part.text());
        } else if content_type.starts_with("image/")
            && disposition != "attachment"
            && let Some(cid) = part.headers.get("content-id")
        {
            let cid = cid.trim().trim_matches(['<', '>']).to_string();
            parsed.inline_images.push(InlineImage {
                cid,
                part: Attachment {
                    index,
                    filename: filename.unwrap_or_else(|| default_filename(&content_type, index)),
                    size: part.decoded().len(),
                    content_type,
                    inline: true,
                },
            });
        } else {
            let decoded_len = part.decoded().len();
            if decoded_len == 0 && filename.is_none() {
                continue;
            }
            parsed.attachments.push(Attachment {
                index,
                filename: filename.unwrap_or_else(|| default_filename(&content_type, index)),
                content_type,
                size: decoded_len,
                inline: disposition == "inline",
            });
        }
    }
    parsed.text_body = text
        .unwrap_or_else(|| html.as_deref().map(strip_html).unwrap_or_default())
        .trim()
        .to_string();
    parsed.html_body = html.map(|html| html.trim().to_string());
    parsed
}

/// The HTML of one message for showing it, with its inline images put in as
/// `data:` URLs. `bytes` is the message `parsed` came from. Images that
/// would take the result past [`MAX_DISPLAY_HTML_BYTES`] keep their `cid:`
/// reference and show as missing.
pub fn display_html(bytes: &[u8], parsed: &ParsedMessage) -> Option<String> {
    display_html_within(bytes, parsed, MAX_DISPLAY_HTML_BYTES)
}

fn display_html_within(bytes: &[u8], parsed: &ParsedMessage, max: usize) -> Option<String> {
    let html = parsed.html_body.as_deref()?;
    if parsed.inline_images.is_empty() || !html.contains("cid:") {
        return Some(html.to_string());
    }
    let (head, body) = split_head(bytes);
    let mut parts = Vec::new();
    collect_leaves(head, parse_headers(head), body, 0, &mut parts);
    // Of parts sharing a Content-ID, the last one counts.
    let by_cid: HashMap<&str, &Attachment> = parsed
        .inline_images
        .iter()
        .map(|image| (image.cid.as_str(), &image.part))
        .collect();
    let mut data_urls: HashMap<usize, String> = HashMap::new();
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("cid:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let (reference, length) = cid_reference(after);
        let image = by_cid.get(reference).copied().or_else(|| {
            let decoded = String::from_utf8(percent_decode(reference)).ok()?;
            by_cid.get(decoded.as_str()).copied()
        });
        // What is left of the page is still to come, so it counts too.
        let room = max.saturating_sub(out.len() + after.len());
        let fits = |image: &&Attachment| {
            image.size.div_ceil(3) * 4 + image.content_type.len() + 16 <= room
        };
        match image.filter(fits) {
            Some(image) => {
                let url = data_urls.entry(image.index).or_insert_with(|| {
                    let data = parts.get(image.index).map(Leaf::decoded);
                    format!(
                        "data:{};base64,{}",
                        safe_image_type(&image.content_type),
                        base64::engine::general_purpose::STANDARD.encode(data.unwrap_or_default())
                    )
                });
                out.push_str(url);
            }
            None => out.push_str(&rest[start..start + 4 + length]),
        }
        rest = &after[length..];
    }
    out.push_str(rest);
    Some(out)
}

/// The Content-ID at the start of `text` (what follows `cid:`), and how many
/// bytes it takes there, angle brackets included.
fn cid_reference(text: &str) -> (&str, usize) {
    let ends = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')');
    if let Some(inner) = text.strip_prefix('<')
        && let Some(end) = inner.find(ends)
        && inner[end..].starts_with('>')
    {
        return (&inner[..end], end + 2);
    }
    let end = text.find(ends).unwrap_or(text.len());
    (&text[..end], end)
}

/// `content_type` if it is made of media type characters only (RFC 6838),
/// so it cannot end the attribute it is put in.
fn safe_image_type(content_type: &str) -> &str {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/!#$&-^_.+".contains(c);
    if content_type.chars().all(plain) {
        content_type
    } else {
        "image/png"
    }
}

/// The decoded bytes of attachment or inline image `index` (see
/// [`Attachment::index`]).
pub fn attachment_data(bytes: &[u8], index: usize) -> Option<(Attachment, Vec<u8>)> {
    let parsed = parse_message(bytes);
    let images = parsed.inline_images.into_iter().map(|image| image.part);
    parsed
        .attachments
        .into_iter()
        .chain(images)
        .find(|attachment| attachment.index == index)
        .and_then(|attachment| {
            let (head, body) = split_head(bytes);
            let mut parts = Vec::new();
            collect_leaves(head, parse_headers(head), body, 0, &mut parts);
            parts.get(index).map(|part| (attachment, part.decoded()))
        })
}

/// The parts of a message besides the text [`parse_message`] shows, pictures
/// and files, each as it was sent and ready to be a part of another message.
pub fn parts_besides_text(bytes: &[u8]) -> Vec<Vec<u8>> {
    let (head, body) = split_head(bytes);
    let mut parts = Vec::new();
    collect_leaves(head, parse_headers(head), body, 0, &mut parts);
    let (mut text, mut html) = (false, false);
    let mut others = Vec::new();
    for part in parts {
        let content_type = part.content_type();
        if part.disposition() != "attachment" && part.filename().is_none() {
            // One after the HTML is not another form of it, but more text.
            if content_type == "text/plain" && !html && !std::mem::replace(&mut text, true) {
                continue;
            }
            if content_type == "text/html" && !std::mem::replace(&mut html, true) {
                continue;
            }
        }
        let mut raw = Vec::with_capacity(part.head.len() + part.body.len());
        // The only part of a message shares its headers.
        for field in crate::mime_section::header_fields(part.head) {
            if (field.name.to_ascii_lowercase()).starts_with(b"content-") {
                raw.extend_from_slice(field.raw);
                if !raw.ends_with(b"\n") {
                    raw.extend_from_slice(b"\r\n");
                }
            }
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(part.body);
        others.push(raw);
    }
    others
}

/// The first `text/calendar` part of a message (iMIP, RFC 6047).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarPart {
    Missing,
    /// Larger than the limit given; not decoded.
    TooLarge,
    /// The part as text, with LF line ends.
    Found(String),
}

/// The first `text/calendar` part of a message, as text when its decoded
/// size is at most `max` bytes. Attached messages are not looked into.
pub fn calendar_part(bytes: &[u8], max: usize) -> CalendarPart {
    let (head, body) = split_head(bytes);
    let mut parts = Vec::new();
    collect_leaves(head, parse_headers(head), body, 0, &mut parts);
    let Some(part) = parts
        .iter()
        .find(|part| part.content_type() == "text/calendar")
    else {
        return CalendarPart::Missing;
    };
    // No transfer encoding more than triples the size: skip decoding what
    // cannot fit.
    if part.body.len() / 3 > max {
        return CalendarPart::TooLarge;
    }
    let decoded = part.decoded();
    if decoded.len() > max {
        return CalendarPart::TooLarge;
    }
    let charset = part.param("content-type", "charset");
    CalendarPart::Found(decode_charset(&decoded, charset.as_deref()).replace("\r\n", "\n"))
}

/// A file name safe to offer for download: no directories or control
/// characters, at most 200 characters.
pub(crate) fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    base.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .trim_start_matches('.')
        .chars()
        .take(200)
        .collect()
}

fn default_filename(content_type: &str, index: usize) -> String {
    let extension = match content_type {
        "message/rfc822" => "eml",
        "text/calendar" => "ics",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        "text/html" => "html",
        other => other.rsplit('/').next().unwrap_or("bin"),
    };
    format!("attachment-{}.{extension}", index + 1)
}

/// The header and the body, without the empty line between them and the line
/// break before it.
pub(crate) fn split_head(bytes: &[u8]) -> (&[u8], &[u8]) {
    let Some(end) = crate::mime_section::header_end(bytes) else {
        return (bytes, &[]);
    };
    let without_break = |data| {
        let data = <[u8]>::strip_suffix(data, b"\n").unwrap_or(data);
        data.strip_suffix(b"\r").unwrap_or(data)
    };
    (without_break(without_break(&bytes[..end])), &bytes[end..])
}

fn collect_leaves<'a>(
    head: &'a [u8],
    headers: HashMap<String, String>,
    body: &'a [u8],
    depth: usize,
    out: &mut Vec<Leaf<'a>>,
) {
    let content_type = headers.get("content-type").cloned().unwrap_or_default();
    if content_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("multipart/")
        && depth < MAX_DEPTH
        && let Some(boundary) = header_params(&content_type).remove("boundary")
    {
        for part in split_multipart(body, boundary.as_bytes()) {
            let (head, body) = split_head(part);
            collect_leaves(head, parse_headers(head), body, depth + 1, out);
        }
        return;
    }
    out.push(Leaf {
        head,
        headers,
        body,
    });
}

/// The parts between `--boundary` delimiter lines, up to `--boundary--`.
pub(crate) fn split_multipart<'a>(body: &'a [u8], boundary: &[u8]) -> Vec<&'a [u8]> {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let mut parts = Vec::new();
    let mut part_start: Option<usize> = None;
    let mut line_start = 0;
    while line_start < body.len() {
        let line_end = body[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(body.len(), |i| line_start + i + 1);
        let line = &body[line_start..line_end];
        if line.starts_with(&delimiter) {
            if let Some(start) = part_start {
                let mut end = line_start;
                if end > start && body[end - 1] == b'\n' {
                    end -= 1;
                }
                if end > start && body[end - 1] == b'\r' {
                    end -= 1;
                }
                parts.push(&body[start..end.max(start)]);
            }
            if line[delimiter.len()..].starts_with(b"--") {
                return parts;
            }
            part_start = Some(line_end);
        }
        line_start = line_end;
    }
    // A missing closing delimiter still yields the last part.
    if let Some(start) = part_start
        && start < body.len()
    {
        parts.push(&body[start..]);
    }
    parts
}

/// The fields by name in lower case, the last of each name as in
/// [`crate::mime_section::header_bytes`].
pub(crate) fn parse_headers(head: &[u8]) -> HashMap<String, String> {
    let last: HashMap<String, &[u8]> = crate::mime_section::header_fields(head)
        .map(|field| {
            let name = String::from_utf8_lossy(field.name).to_ascii_lowercase();
            (name, field.value)
        })
        .collect();
    last.into_iter()
        .map(|(name, value)| {
            let value = unfolded(&String::from_utf8_lossy(value));
            let value = if ADDRESS_HEADERS.contains(&name.as_str()) {
                decode_addresses(&value)
            } else {
                decode_rfc2047_words(&value)
            };
            (name, value)
        })
        .collect()
}

const ADDRESS_HEADERS: &[&str] = &["from", "sender", "reply-to", "to", "cc", "bcc"];

/// A folded value on one line.
pub(crate) fn unfolded(value: &str) -> String {
    let mut lines = value.lines().map(str::trim).filter(|line| !line.is_empty());
    let mut out = lines.next().unwrap_or_default().to_string();
    for line in lines {
        out.push(' ');
        out.push_str(line);
    }
    out
}

/// Decode the encoded words of an unfolded address list. They stand for text
/// (RFC 2047 section 5), so what they decode to is quoted where it could be
/// read as an address or as the end of one. A header without any address is
/// decoded as it is: some mailers encode the address as well.
pub(crate) fn decode_addresses(value: &str) -> String {
    use crate::address_list::{self, Entry};
    if !value.contains("=?") {
        return value.to_string();
    }
    let has_address = address_list::parse(value.as_bytes())
        .iter()
        .any(|entry| matches!(entry, Entry::Mailbox(mailbox) if !mailbox.host.is_empty()));
    if !has_address {
        return decode_rfc2047_words(value);
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut words = EncodedWords::new(value);
    let mut position = 0;
    while position < bytes.len() {
        let end = match bytes[position] {
            b'"' => {
                let end = crate::mime_section::quoted_string(bytes, position).1;
                push_decoded(&mut out, &value[position..end], ['"', '\\', '"']);
                end
            }
            b'(' => {
                let end = crate::mime_section::skip_comment(bytes, position);
                push_decoded(&mut out, &value[position..end], ['(', '\\', ')']);
                end
            }
            b'<' => {
                let end = address_list::angle_end(bytes, position);
                out.push_str(&value[position..end]);
                end
            }
            b'=' if let Some(end) = words.run_end(position) => {
                let text = decode_rfc2047_words(&value[position..end]);
                if text.contains(|c: char| "()<>[]:;@\\,\"".contains(c)) {
                    out.push('"');
                    push_escaped(&mut out, &text, ['"', '\\', '"']);
                    out.push('"');
                } else {
                    out.push_str(&text);
                }
                end
            }
            _ => {
                let end = bytes[position + 1..]
                    .iter()
                    .position(|byte| matches!(byte, b'"' | b'(' | b'<' | b'='))
                    .map_or(bytes.len(), |length| position + 1 + length);
                out.push_str(&value[position..end]);
                end
            }
        };
        position = end;
    }
    out
}

/// A quoted string or a comment with the words in it decoded, which some
/// mailers put there. `special` are its first and last character and the
/// backslash.
fn push_decoded(out: &mut String, quoted: &str, special: [char; 3]) {
    let inner = quoted
        .strip_prefix(special[0])
        .and_then(|inner| inner.strip_suffix(special[2]));
    match inner {
        Some(inner) if inner.contains("=?") => {
            out.push(special[0]);
            push_escaped(out, &decode_rfc2047_words(&unescaped(inner)), special);
            out.push(special[2]);
        }
        _ => out.push_str(quoted),
    }
}

fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.extend(if c == '\\' { chars.next() } else { Some(c) });
    }
    out
}

fn push_escaped(out: &mut String, text: &str, special: [char; 3]) {
    for c in text.chars() {
        if special.contains(&c) {
            out.push('\\');
        }
        out.push(c);
    }
}

/// Finds encoded words in one pass, however many of them never end.
struct EncodedWords<'a> {
    value: &'a str,
    /// The first `?=` at or after the last place asked about.
    next_end: Option<usize>,
}

impl<'a> EncodedWords<'a> {
    fn new(value: &'a str) -> Self {
        Self {
            value,
            next_end: value.find("?="),
        }
    }

    /// The end of the encoded word at `start` and of those that follow it
    /// after white space only.
    fn run_end(&mut self, start: usize) -> Option<usize> {
        let mut end = self.word_end(start)?;
        loop {
            let rest = &self.value[end..];
            let next = end + rest.len() - rest.trim_start().len();
            match self.word_end(next) {
                Some(word) => end = word,
                None => return Some(end),
            }
        }
    }

    fn word_end(&mut self, start: usize) -> Option<usize> {
        let inner = self.value[start..].strip_prefix("=?")?;
        let charset = inner.find('?')?;
        let encoding = inner[charset + 1..].find('?')?;
        let data = start + 2 + charset + 1 + encoding + 1;
        if self.next_end.is_some_and(|end| end < data) {
            self.next_end = self.value[data..].find("?=").map(|length| data + length);
        }
        self.next_end.map(|end| end + 2)
    }
}

/// Parameters of a structured header (`type/sub; a=1; b="x;y"`), with names
/// lower-cased, quotes removed, and RFC 2231 extended and continued values
/// (`name*=utf-8''..`, `name*0*=..`) decoded.
pub(crate) fn header_params(value: &str) -> HashMap<String, String> {
    let mut raw: Vec<(String, String)> = Vec::new();
    let mut rest = match value.find(';') {
        Some(i) => &value[i + 1..],
        None => return HashMap::new(),
    };
    while !rest.trim().is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        let name = rest[..eq]
            .trim()
            .trim_start_matches(';')
            .trim()
            .to_ascii_lowercase();
        let after = rest[eq + 1..].trim_start();
        let (val, next) = if let Some(quoted) = after.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = quoted.char_indices();
            let mut end = quoted.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, escaped)) = chars.next() {
                            out.push(escaped);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    _ => out.push(c),
                }
            }
            let remainder = &quoted[end.min(quoted.len())..];
            (out, remainder.find(';').map_or("", |i| &remainder[i + 1..]))
        } else {
            match after.find(';') {
                Some(i) => (after[..i].trim().to_string(), &after[i + 1..]),
                None => (after.trim().to_string(), ""),
            }
        };
        if !name.is_empty() {
            raw.push((name, val));
        }
        rest = next;
    }

    let mut params = HashMap::new();
    let mut continued: BTreeMap<String, BTreeMap<u32, (bool, String)>> = BTreeMap::new();
    for (name, value) in raw {
        let (base, extended) = match name.strip_suffix('*') {
            Some(base) => (base.to_string(), true),
            None => (name.clone(), false),
        };
        if let Some((stem, n)) = base.rsplit_once('*')
            && let Ok(n) = n.parse::<u32>()
        {
            continued
                .entry(stem.to_string())
                .or_default()
                .insert(n, (extended, value));
            continue;
        }
        let value = if extended {
            decode_rfc2231(&value, None)
        } else {
            value
        };
        params.insert(base, value);
    }
    for (name, pieces) in continued {
        // The charset is given on the first extended piece only.
        let mut charset = None;
        let mut bytes = Vec::new();
        for (n, (extended, value)) in pieces {
            if extended {
                let encoded = if n == 0 {
                    let mut fields = value.splitn(3, '\'');
                    match (fields.next(), fields.next(), fields.next()) {
                        (Some(cs), Some(_), Some(text)) => {
                            charset = Some(cs.to_string());
                            text.to_string()
                        }
                        _ => value,
                    }
                } else {
                    value
                };
                bytes.extend(percent_decode(&encoded));
            } else {
                bytes.extend(value.into_bytes());
            }
        }
        params
            .entry(name)
            .or_insert_with(|| decode_charset(&bytes, charset.as_deref()));
    }
    params
}

/// `charset'lang'percent-encoded` (RFC 2231).
fn decode_rfc2231(value: &str, charset: Option<&str>) -> String {
    let mut fields = value.splitn(3, '\'');
    match (fields.next(), fields.next(), fields.next()) {
        (Some(cs), Some(_), Some(text)) => decode_charset(&percent_decode(text), Some(cs)),
        _ => decode_charset(&percent_decode(value), charset),
    }
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len() + 1
            && let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|b| hex_val(*b)),
                bytes.get(i + 2).and_then(|b| hex_val(*b)),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Text in `charset` (any label encoding_rs knows; UTF-8 when absent or
/// unknown), with malformed sequences replaced.
pub(crate) fn decode_charset(bytes: &[u8], charset: Option<&str>) -> String {
    let encoding = charset
        .and_then(|label| encoding_rs::Encoding::for_label(label.trim().as_bytes()))
        .unwrap_or(encoding_rs::UTF_8);
    encoding.decode(bytes).0.into_owned()
}

pub(crate) fn decode_transfer_bytes(input: &[u8], encoding: &str) -> Vec<u8> {
    if encoding.contains("quoted-printable") {
        decode_quoted_printable(input)
    } else if encoding.contains("base64") {
        let compact: Vec<u8> = input
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
            .unwrap_or_else(|_| input.to_vec())
    } else {
        input.to_vec()
    }
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            if input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if input.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if i + 2 < input.len()
                && let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// RFC 2047 encoded words in any charset. Whitespace between adjacent
/// encoded words is dropped, as the RFC requires.
pub fn decode_rfc2047_words(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    let mut last_was_word = false;
    while let Some(start) = rest.find("=?") {
        let gap = &rest[..start];
        if !(last_was_word && gap.trim().is_empty()) {
            out.push_str(gap);
        }
        let after_start = &rest[start + 2..];
        let Some(charset_end) = after_start.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let charset = after_start[..charset_end]
            .split('*')
            .next()
            .unwrap_or_default();
        let after_charset = &after_start[charset_end + 1..];
        let Some(enc_end) = after_charset.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let encoding = &after_charset[..enc_end];
        let after_encoding = &after_charset[enc_end + 1..];
        let Some(data_end) = after_encoding.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let data = &after_encoding[..data_end];
        let bytes = if encoding.eq_ignore_ascii_case("q") {
            Some(decode_quoted_printable(data.replace('_', " ").as_bytes()))
        } else if encoding.eq_ignore_ascii_case("b") {
            base64::engine::general_purpose::STANDARD.decode(data).ok()
        } else {
            None
        };
        match bytes {
            Some(bytes) => out.push_str(&decode_charset(&bytes, Some(charset))),
            None => out.push_str(data),
        }
        last_was_word = true;
        rest = &after_encoding[data_end + 2..];
    }
    out.push_str(rest);
    out
}

/// `input` without the elements whose content is not shown as text.
pub fn remove_unshown_html(input: &str) -> String {
    ["head", "style", "script", "noscript"]
        .into_iter()
        .fold(input.to_string(), |html, tag| remove_html_block(&html, tag))
}

pub(crate) fn strip_html(input: &str) -> String {
    let input = remove_unshown_html(input);
    let input = remove_html_comments(&input);
    let mut out = String::new();
    let mut in_tag = false;
    let mut last_was_space = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                if !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
            }
            _ if !in_tag => {
                if ch.is_whitespace() {
                    if !last_was_space {
                        out.push(' ');
                        last_was_space = true;
                    }
                } else {
                    out.push(ch);
                    last_was_space = false;
                }
            }
            _ => {}
        }
    }
    html_unescape(&out).trim().to_string()
}

/// `input` without its `<tag ...>...</tag>` blocks, in one pass over it.
fn remove_html_block(input: &str, tag: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    // Lower-cased once: ASCII case does not move byte offsets.
    let lower = input.to_ascii_lowercase();
    let mut at = 0;
    while let Some(start) = lower[at..].find(&open).map(|i| at + i) {
        out.push_str(&input[at..start]);
        match lower[start..].find(&close) {
            Some(end) => at = start + end + close.len(),
            // Never closed: the rest of the page belongs to it.
            None => return out,
        }
    }
    out.push_str(&input[at..]);
    out
}

fn remove_html_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(start) = rest.find("<!--") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            break;
        }
    }
    out
}

pub fn has_remote_content(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    [
        "src=\"http",
        "src='http",
        "src=http",
        "src=\"//",
        "src='//",
        "url(http",
        "url('http",
        "url(\"http",
        "url(//",
        "background=\"http",
        "srcset=\"http",
        "@import",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Content policy for a rendered message. Remote images, fonts and styles are
/// blocked by default so opening a message cannot be tracked.
fn message_csp(allow_remote_content: bool) -> &'static str {
    if allow_remote_content {
        "default-src 'none'; img-src data: cid: https: http:; style-src 'unsafe-inline' https: http:; font-src data: https: http:"
    } else {
        "default-src 'none'; img-src data: cid:; style-src 'unsafe-inline'; font-src data:"
    }
}

pub fn sanitize_email_html(input: &str, allow_remote_content: bool) -> String {
    let input = remove_html_block(input, "script");
    let input = remove_html_block(&input, "iframe");
    let input = remove_html_block(&input, "object");
    let input = remove_html_block(&input, "embed");
    let input = remove_html_comments(&input);
    let mut out = String::with_capacity(input.len() + 128);
    let mut rest = input.as_str();
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find('>') else {
            break;
        };
        let tag = &after[..=end];
        out.push_str(&sanitize_html_tag(tag));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    format!(
        r#"<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="{}"><base target="_blank"><style>html,body{{margin:0;padding:0;background:#fff;color:#222831;font:14px/1.5 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow-wrap:anywhere}}img{{max-width:100%;height:auto}}table{{max-width:100%;border-collapse:collapse}}a{{color:#276ef1}}</style></head><body>{}</body></html>"#,
        message_csp(allow_remote_content),
        out
    )
}

fn sanitize_html_tag(tag: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    if lower.starts_with("<script")
        || lower.starts_with("</script")
        || lower.starts_with("<iframe")
        || lower.starts_with("</iframe")
        || lower.starts_with("<object")
        || lower.starts_with("</object")
        || lower.starts_with("<embed")
        || lower.starts_with("</embed")
        || lower.starts_with("<meta")
        || lower.starts_with("<link")
    {
        return String::new();
    }

    let mut cleaned = String::with_capacity(tag.len());
    let bytes = tag.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let attr_start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let name_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b':')
            {
                i += 1;
            }
            let name = tag[name_start..i].to_ascii_lowercase();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                }
            }
            if name.starts_with("on") || name == "srcdoc" {
                continue;
            }
            cleaned.push_str(&tag[attr_start..i]);
        } else {
            cleaned.push(bytes[i] as char);
            i += 1;
        }
    }
    cleaned
}

pub fn snippet(input: &str) -> String {
    let compact = input.split_whitespace().collect::<Vec<_>>().join(" ");
    compact.chars().take(160).collect()
}

/// Text with the entities that turn up in mail replaced by what they stand
/// for. Each is looked at once: what comes out is not an entity again.
pub(crate) fn html_unescape(input: &str) -> String {
    // Longer than any character needs, so that nobody makes this look far
    // ahead: `&#x0010FFFF;` with room for some more zeros.
    const LONGEST: usize = 16;
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.bytes().take(LONGEST).position(|byte| byte == b';');
        match end.and_then(|end| Some((entity(&rest[1..end])?, end))) {
            Some((character, end)) => {
                out.push(character);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The character an entity stands for, given without `&` and `;`.
fn entity(name: &str) -> Option<char> {
    let code = match name {
        "lt" => return Some('<'),
        "gt" => return Some('>'),
        "quot" => return Some('"'),
        "amp" => return Some('&'),
        _ => name.strip_prefix('#')?,
    };
    let (digits, radix) = match code.strip_prefix(['x', 'X']) {
        Some(digits) => (digits, 16),
        None => (code, 10),
    };
    // `from_str_radix` would also take a sign.
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    // As browsers show them: what is no character is a replacement mark, and
    // the numbers old programs took from Windows are what they meant there.
    let code = u32::from_str_radix(digits, radix).unwrap_or(u32::MAX);
    Some(match code {
        0 => char::REPLACEMENT_CHARACTER,
        0x80..=0x9f => encoding_rs::WINDOWS_1252
            .decode_without_bom_handling(&[code as u8])
            .0
            .chars()
            .next()
            .filter(|character| !character.is_control())
            .unwrap_or(char::REPLACEMENT_CHARACTER),
        // Line breaks and tabs, and controls that mean nothing in a text.
        1..=0x1f | 0x7f => ' ',
        code => char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entities_in_text_are_characters() {
        for (html, text) in [
            (
                "a &lt;b&gt; &quot;c&quot; &amp;amp; d",
                "a <b> \"c\" &amp; d",
            ),
            (
                "&#128737; &#x1F6E1; &#X1f6e1;",
                "\u{1f6e1} \u{1f6e1} \u{1f6e1}",
            ),
            ("it&#39;s &#8211; caf&#233;", "it's \u{2013} caf\u{e9}"),
            // Windows' numbers, and one it has no character for.
            (
                "&#147;quoted&#x94; &#129;",
                "\u{201c}quoted\u{201d} \u{fffd}",
            ),
            ("a&#13;&#10;b&#9;c&#27;d", "a  b c d"),
            // Not an entity after all, or an entity of what is no entity.
            (
                "&amp;#39; &#; &#x; &#+5; &#-5; &#12a; &unknown; & &",
                "&#39; &#; &#x; &#+5; &#-5; &#12a; &unknown; & &",
            ),
            ("&#39 &é; &#é;", "&#39 &é; &#é;"),
            // No characters: nothing, half of one, too far, far too far.
            (
                "&#0;&#xD800;&#x110000;&#9999999999999;",
                "\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
            ),
            (
                "&#00000000000000000000000039;",
                "&#00000000000000000000000039;",
            ),
        ] {
            assert_eq!(html_unescape(html), text, "{html}");
        }
        assert_eq!(
            strip_html("<p>&#128737; Safe &#60;b&#62;</p>"),
            "\u{1f6e1} Safe <b>"
        );
    }

    #[test]
    fn many_half_entities_take_linear_time() {
        let started = std::time::Instant::now();
        for html in ["&", "&#", "&#1", "&#99999999999999999999", "&#1;"] {
            let html = html.repeat(1_000_000);
            assert!(html_unescape(&html).len() <= html.len());
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn removing_html_blocks_takes_linear_time() {
        let started = std::time::Instant::now();
        let html = "<style></style><script></script>".repeat(200_000) + "shown";
        assert_eq!(strip_html(&html), "shown");
        assert!(sanitize_email_html(&html, false).contains("shown"));
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
        assert_eq!(remove_unshown_html("a<STYLE>x</Style>b<script>c"), "ab");
    }

    #[test]
    fn parse_message_decodes_quoted_printable_html() {
        let parsed = parse_message(
            b"From: =?UTF-8?Q?Glassdoor_Jobs?= <noreply@example.test>\r\nSubject: =?UTF-8?Q?Apply_Now_=E2=80=93_Aarhus?=\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>Vestas Wind Systems =E2=80=93 apply now.</p>",
        );

        assert_eq!(parsed.from, "Glassdoor Jobs <noreply@example.test>");
        assert_eq!(parsed.subject, "Apply Now – Aarhus");
        assert_eq!(parsed.text_body, "Vestas Wind Systems – apply now.");
    }

    #[test]
    fn parse_message_drops_html_styles_from_visible_text() {
        let parsed = parse_message(
            b"From: jobs@example.test\r\nSubject: styled\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<html><head><style>@font-face { font-family: 'Glassdoor Sans'; src: url(font.woff2); } body { color: red; }</style></head><body><h1>Apply Now</h1><p>Vestas Wind Systems =E2=80=93 Aarhus</p></body></html>",
        );

        assert_eq!(parsed.text_body, "Apply Now Vestas Wind Systems – Aarhus");
        assert!(!parsed.text_body.contains("@font-face"));
        assert!(!parsed.text_body.contains("font-family"));
    }

    #[test]
    fn parse_message_prefers_plain_part_from_multipart() {
        let parsed = parse_message(
            b"From: a@example.test\r\nSubject: multipart\r\nContent-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPlain =E2=80=93 text\r\n--b1\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>HTML =E2=80=93 text</p>\r\n--b1--\r\n",
        );

        assert_eq!(parsed.text_body, "Plain – text");
        assert_eq!(parsed.html_body.as_deref(), Some("<p>HTML – text</p>"));
    }

    #[test]
    fn inline_cid_images_are_put_in_for_display() {
        let raw: &[u8] = b"From: a@example.test\r\nSubject: image\r\nContent-Type: multipart/related; boundary=\"rel\"\r\n\r\n--rel\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>Logo <img src=\"cid:logo@example.test\"></p>\r\n--rel\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <logo@example.test>\r\n\r\naGVsbG8=\r\n--rel--\r\n";
        let parsed = parse_message(raw);
        // Parsing alone leaves the reference; only showing the message
        // puts the picture in.
        let sent = parsed.html_body.as_deref().unwrap();
        assert!(sent.contains("src=\"cid:logo@example.test\""), "{sent}");
        let html = display_html(raw, &parsed).unwrap();
        assert!(html.contains("Logo"));
        assert!(html.contains("src=\"data:image/png;base64,aGVsbG8=\""));

        let index = parsed.inline_images[0].part.index;
        let (meta, data) = attachment_data(raw, index).unwrap();
        assert_eq!(meta.content_type, "image/png");
        assert_eq!(data, b"hello");
    }

    #[test]
    fn inline_images_do_not_multiply_the_size_of_a_message() {
        let image = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 3_000]);
        let raw = format!(
            "From: a@example.test\r\nContent-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n{}\r\n--b\r\nContent-Type: image/png\r\nContent-ID: <a>\r\nContent-Transfer-Encoding: base64\r\n\r\n{image}\r\n--b--\r\n",
            "<img src=\"cid:a\">".repeat(200)
        )
        .into_bytes();
        let parsed = parse_message(&raw);
        assert!(parsed.html_body.as_deref().unwrap().len() < raw.len());

        let limit = 50_000;
        let html = display_html_within(&raw, &parsed, limit).unwrap();
        assert!(html.len() <= limit, "{} bytes", html.len());
        assert!(html.contains("data:image/png;base64,AAAA"));
        assert!(html.ends_with("<img src=\"cid:a\">"), "past the limit");
    }

    #[test]
    fn content_id_references_in_every_form() {
        let raw = b"Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<img src=cid:a@x><img src='cid:<a@x>'><p style=\"background:url(cid:a%40x)\"><img src=\"cid:a@x.other\">\r\n--b\r\nContent-Type: image/png\r\nContent-ID: <a@x>\r\n\r\nabc\r\n--b--\r\n";
        let html = display_html(raw, &parse_message(raw)).unwrap();
        assert_eq!(html.matches("data:image/png;base64,YWJj").count(), 3);
        assert!(html.contains("\"cid:a@x.other\""), "another part's id");
    }

    #[test]
    fn html_blocks_are_removed_in_one_pass() {
        assert_eq!(
            remove_html_block("a<STYLE x>1</style>b<style>2</Style>c", "style"),
            "abc"
        );
        assert_eq!(remove_html_block("a<style>never closed", "style"), "a");
        // Going over the rest again for every block takes minutes here.
        let many = "<style></style>".repeat(200_000);
        let started = std::time::Instant::now();
        assert_eq!(strip_html(&many), "");
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    fn mixed_message() -> Vec<u8> {
        let mut raw = b"From: =?ISO-8859-1?Q?S=F8ren?= <soren@example.test>\r\n\
To: a@example.test\r\nCc: b@example.test, c@example.test\r\n\
Subject: =?UTF-8?B?UmVwb3J0?= =?UTF-8?B?IOKAkyBRMw==?=\r\n\
Message-ID: <m1@example.test>\r\nReferences: <m0@example.test>\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n\
preamble\r\n--outer\r\n\
Content-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n\
--alt\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
Hej, se vedh=E6ftet rapport.\r\n--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hej</p>\r\n--alt--\r\n\
--outer\r\nContent-Type: application/pdf; name=\"ignored.pdf\"\r\n\
Content-Disposition: attachment; filename*=UTF-8''Q3%20rapport%20%E2%80%93%20final.pdf\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n\
--outer\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"../../etc/passwd\"\r\n\r\n"
            .to_vec();
        // An unencoded binary part (8bit): bytes must survive untouched.
        raw.extend_from_slice(&[0x00, 0xff, 0xfe, 0x80, b'\r', b'\n']);
        raw.extend_from_slice(b"--outer\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\nhi\r\n--outer--\r\n");
        raw
    }

    #[test]
    fn attachments_charsets_and_headers_are_parsed() {
        let raw = mixed_message();
        let parsed = parse_message(&raw);
        assert_eq!(parsed.from, "Søren <soren@example.test>");
        assert_eq!(parsed.subject, "Report – Q3", "adjacent encoded words join");
        assert_eq!(parsed.cc, "b@example.test, c@example.test");
        assert_eq!(parsed.message_id, "<m1@example.test>");
        assert_eq!(parsed.references, "<m0@example.test>");
        assert_eq!(parsed.text_body, "Hej, se vedhæftet rapport.");
        assert_eq!(parsed.html_body.as_deref(), Some("<p>Hej</p>"));

        let names: Vec<&str> = parsed
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["Q3 rapport – final.pdf", "passwd", "attachment-5.eml"]
        );
        let pdf = &parsed.attachments[0];
        assert_eq!(
            (pdf.content_type.as_str(), pdf.size),
            ("application/pdf", 9)
        );

        let (_, bytes) = attachment_data(&raw, pdf.index).unwrap();
        assert_eq!(bytes, b"%PDF-1.4\n");
        let (_, binary) = attachment_data(&raw, parsed.attachments[1].index).unwrap();
        assert_eq!(binary, [0x00, 0xff, 0xfe, 0x80]);
        assert!(attachment_data(&raw, 99).is_none());
        assert!(
            attachment_data(&raw, 0).is_none(),
            "the text body is not an attachment"
        );
    }

    #[test]
    fn rfc2231_continuations_and_quoted_params() {
        let params = header_params(
            "attachment; filename*0*=utf-8''%C3%85rs; filename*1=\"rapport.pdf\"; note=\"a;b\"",
        );
        assert_eq!(params["filename"], "Årsrapport.pdf");
        assert_eq!(params["note"], "a;b");
        assert!(header_params("text/plain").is_empty());
        assert_eq!(sanitize_filename("..\\..\\boot.ini"), "boot.ini");
        assert_eq!(sanitize_filename(".hidden"), "hidden");
    }

    #[test]
    fn remote_content_is_blocked_unless_requested() {
        let html = r#"<p>Hi</p><img src="https://tracker.example/pixel.gif">"#;
        assert!(has_remote_content(html));
        assert!(!has_remote_content(
            "<p>plain</p><img src=\"data:image/png;base64,AA\">"
        ));
        let blocked = sanitize_email_html(html, false);
        assert!(blocked.contains("img-src data: cid:;"), "{blocked}");
        let allowed = sanitize_email_html(html, true);
        assert!(
            allowed.contains("img-src data: cid: https: http:"),
            "{allowed}"
        );
    }

    #[test]
    fn protection_is_read_from_the_top_level_type() {
        let message = |content_type: &str, body: &str| {
            format!("From: a@x.test\r\nContent-Type: {content_type}\r\n\r\n{body}").into_bytes()
        };
        assert_eq!(
            protection(&message(
                "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b",
                ""
            )),
            Some("pgp-encrypted")
        );
        assert_eq!(
            protection(&message(
                "multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=b",
                ""
            )),
            Some("pgp-signed")
        );
        assert_eq!(
            protection(&message(
                "multipart/signed; protocol=\"application/x-pkcs7-signature\"; boundary=b",
                ""
            )),
            Some("smime-signed")
        );
        assert_eq!(
            protection(&message(
                "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m",
                ""
            )),
            Some("smime-encrypted")
        );
        assert_eq!(
            protection(&message("text/plain", "-----BEGIN PGP MESSAGE-----\r\n...")),
            Some("pgp-inline")
        );
        assert_eq!(protection(&message("text/plain", "hello")), None);
        assert_eq!(
            protection(&message("multipart/mixed; boundary=b", "")),
            None
        );
    }

    #[test]
    fn the_header_ends_at_the_first_empty_line_however_it_is_written() {
        for (data, head, body) in [
            ("A: b\r\n\r\nc\r\n\r\nd", "A: b", "c\r\n\r\nd"),
            ("A: b\n\nc\r\n\r\nd", "A: b", "c\r\n\r\nd"),
            ("A: b\n\r\nc\r\n\r\nd", "A: b", "c\r\n\r\nd"),
            ("A: b\r\n\nc\r\n\r\nd", "A: b", "c\r\n\r\nd"),
            ("\r\nc", "", "c"),
            ("\nc\n\nd", "", "c\n\nd"),
            ("A: b\r\n", "A: b\r\n", ""),
        ] {
            let split = split_head(data.as_bytes());
            assert_eq!(split, (head.as_bytes(), body.as_bytes()), "{data:?}");
        }
    }

    #[test]
    fn decoded_words_stay_text_in_an_address_list() {
        for (value, decoded) in [
            (
                "=?utf-8?q?J=C3=B8rgen?= <j@x.test>",
                "J\u{f8}rgen <j@x.test>",
            ),
            ("=?utf-8?q?Doe=2C_J?= <j@x.test>", "\"Doe, J\" <j@x.test>"),
            (
                "=?utf-8?q?A?= =?utf-8?q?=22B=22?= <j@x.test>",
                "\"A\\\"B\\\"\" <j@x.test>",
            ),
            (
                "\"=?utf-8?q?Doe=2C_J?=\" <j@x.test>",
                "\"Doe, J\" <j@x.test>",
            ),
            (
                "\"a \\\"b\\\" =?utf-8?q?c?=\" <j@x.test>",
                "\"a \\\"b\\\" c\" <j@x.test>",
            ),
            ("j@x.test (=?utf-8?q?J=29?=)", "j@x.test (J\\))"),
            ("=?utf-8?q?J_=3Cj=40x.test=3E?=", "J <j@x.test>"),
            (
                "a =?utf-8?q?never ends <j@x.test>",
                "a =?utf-8?q?never ends <j@x.test>",
            ),
            ("J\u{f8}rgen =?u <j@x.test>", "J\u{f8}rgen =?u <j@x.test>"),
        ] {
            assert_eq!(decode_addresses(value), decoded, "{value}");
        }
    }

    #[test]
    fn what_continues_no_field_belongs_to_none() {
        let data = b"To: a@x.test\r\nnot a field\r\n b@y.test,\r\nFrom: c@z.test\r\n\r\n";
        let parsed = parse_message(data);
        assert_eq!(
            (parsed.to.as_str(), parsed.from.as_str()),
            ("a@x.test", "c@z.test")
        );
        let fields = crate::jmap::mime::parse_header_fields(split_head(data).0);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].value, " a@x.test");
    }
}
