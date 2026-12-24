//! Header fields and the MIME part tree of a stored message, as bytes, and
//! IMAP body sections (RFC 3501 section 6.4.5, RFC 9051 section 6.4.5):
//! `1.2`, `HEADER`, `TEXT`, `1.MIME`, `2.HEADER`, ... IMAP FETCH, SEARCH and
//! CATENATE use it, and so does URLAUTH resolution, which the submission
//! server shares for BURL.
//!
//! Nothing here changes an octet: parts are slices of the message, so a
//! section is exactly what was stored, whatever its charset. Mail is hostile
//! input, so nesting ([`MAX_DEPTH`]) and the number of parts ([`MAX_PARTS`])
//! are bounded, and what lies beyond stays inside the part that holds it.
//! How much of a header is interpreted ([`MAX_PARSED_HEADER`],
//! [`MAX_PARAMS`]) is bounded too; the excess is ignored.

use memchr::{memchr_iter, memmem};

/// Levels of multipart and message/rfc822 parts that are taken apart, as in
/// the JMAP view of a message. A deeper container is a single leaf part.
pub const MAX_DEPTH: usize = 20;
/// Parts of one message that are told apart; the last holds the remainder.
pub const MAX_PARTS: usize = 10_000;
/// Bytes of a header, or of one field, that are interpreted. Sections hold
/// all of it all the same.
pub const MAX_PARSED_HEADER: usize = 256 * 1024;
/// Parameters of one structured value that are kept.
pub const MAX_PARAMS: usize = 100;
/// Content-Type parameters kept for all parts of a message together: the
/// tree holds them, and each takes many times the memory of its text.
const MAX_TREE_PARAMS: usize = 50_000;
/// The longest type or subtype name (RFC 6838 section 4.2).
const MAX_TYPE_NAME: usize = 127;

// ---------------------------------------------------------------------------
// Header fields

/// Split after the first empty line, which ends the header block (CRLF or
/// LF) and belongs to it. Without one, everything is header.
pub fn split_header_body(data: &[u8]) -> (&[u8], &[u8]) {
    data.split_at(header_end(data).unwrap_or(data.len()))
}

/// The offset just after the empty line that ends the header block.
pub fn header_end(data: &[u8]) -> Option<usize> {
    header_end_from(data, 0)
}

/// [`header_end`] when the first `searched` bytes were already found to hold
/// no complete empty line, so a header read in pieces is scanned only once.
pub fn header_end_from(data: &[u8], searched: usize) -> Option<usize> {
    // The line break before the empty line may lie up to two bytes back.
    let from = searched.saturating_sub(2);
    if from == 0
        && let Some(length) = line_break(data)
    {
        return Some(length);
    }
    memchr_iter(b'\n', &data[from..])
        .map(|index| from + index + 1)
        .find_map(|next| line_break(&data[next..]).map(|length| next + length))
}

/// The length of the line break `data` starts with.
fn line_break(data: &[u8]) -> Option<usize> {
    if data.starts_with(b"\r\n") {
        Some(2)
    } else if data.starts_with(b"\n") {
        Some(1)
    } else {
        None
    }
}

/// One header field, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderField<'a> {
    pub name: &'a [u8],
    /// Everything after the colon, folding included, without the final line
    /// break.
    pub value: &'a [u8],
    /// The complete field with its line breaks.
    pub raw: &'a [u8],
}

impl HeaderField<'_> {
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    /// The value as people read it: unfolded, each fold a single space, and
    /// with RFC 2047 encoded words decoded.
    pub fn text(&self) -> String {
        decode_words(&unfold_with(self.value, true))
    }
}

/// The fields of the header block `data` starts with, in order. Lines that
/// are not header fields are skipped.
pub fn header_fields(data: &[u8]) -> impl Iterator<Item = HeaderField<'_>> {
    let mut rest = data;
    std::iter::from_fn(move || {
        while !rest.is_empty() && line_break(rest).is_none() {
            let first_line = line_length(rest);
            let mut end = first_line;
            while matches!(rest.get(end), Some(b' ' | b'\t')) {
                end += line_length(&rest[end..]);
            }
            let raw = &rest[..end];
            rest = &rest[end..];
            let Some(colon) = memchr::memchr(b':', &raw[..first_line]) else {
                continue;
            };
            let name = raw[..colon].trim_ascii();
            if name.is_empty() {
                continue;
            }
            let mut value = &raw[colon + 1..];
            value = value.strip_suffix(b"\n").unwrap_or(value);
            value = value.strip_suffix(b"\r").unwrap_or(value);
            return Some(HeaderField { name, value, raw });
        }
        None
    })
}

fn line_length(data: &[u8]) -> usize {
    memchr::memchr(b'\n', data).map_or(data.len(), |index| index + 1)
}

/// Remove folding (RFC 5322 section 2.2.3): the line breaks go, the white
/// space after them stays. White space around the value is dropped.
pub fn unfold(value: &[u8]) -> Vec<u8> {
    unfold_with(value, false)
}

fn unfold_with(value: &[u8], collapse: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut lines = value.split(|byte| *byte == b'\n').peekable();
    let mut first = true;
    while let Some(mut line) = lines.next() {
        if lines.peek().is_some() {
            line = line.strip_suffix(b"\r").unwrap_or(line);
        }
        if collapse && !first {
            line = line.trim_ascii_start();
            out.push(b' ');
        }
        first = false;
        out.extend_from_slice(line);
    }
    let end = out.trim_ascii_end().len();
    out.truncate(end);
    let start = out.len() - out.trim_ascii_start().len();
    out.drain(..start);
    out
}

/// As much of `data`, a header or a field value, as is interpreted: all of
/// it, or the whole lines within [`MAX_PARSED_HEADER`].
pub fn parsed_header(data: &[u8]) -> &[u8] {
    if data.len() <= MAX_PARSED_HEADER {
        return data;
    }
    let data = &data[..MAX_PARSED_HEADER];
    &data[..memchr::memrchr(b'\n', data).map_or(data.len(), |index| index + 1)]
}

/// The unfolded value of the field called `name` in the header block `data`
/// starts with, byte for byte up to [`MAX_PARSED_HEADER`].
///
/// A field that is there more than once, against the rules, counts as its
/// last one, here and in all other readers: signatures cover fields from the
/// last one up (RFC 6376 section 5.4.2), and JMAP takes the last one too
/// (RFC 8621 section 4.1.3).
pub fn header_bytes(data: &[u8], name: &str) -> Option<Vec<u8>> {
    header_fields(data)
        .filter(|field| field.is(name))
        .last()
        .map(|field| unfold(parsed_header(field.value)))
}

/// [`header_bytes`] as text. Quotes, comments and encoded words are kept.
pub fn header_value(data: &[u8], name: &str) -> Option<String> {
    header_bytes(data, name).map(|value| String::from_utf8_lossy(&value).into_owned())
}

/// [`header_bytes`] as people read it ([`HeaderField::text`]).
pub fn header_text(data: &[u8], name: &str) -> Option<String> {
    header_fields(data)
        .filter(|field| field.is(name))
        .last()
        .map(|field| field.text())
}

/// The fields whose readable form differs from the bytes stored, because
/// they are folded or hold encoded words, one per line. Text searches look
/// at these as well as at the raw header.
pub fn decoded_header_lines(data: &[u8]) -> String {
    let mut out = String::new();
    for field in header_fields(data) {
        if memchr::memchr(b'\n', field.value).is_none()
            && memmem::find(field.value, b"=?").is_none()
        {
            continue;
        }
        out.push_str(&String::from_utf8_lossy(field.name));
        out.push_str(": ");
        out.push_str(&field.text().replace('\0', " "));
        out.push('\n');
    }
    out
}

/// Decode the RFC 2047 encoded words in an unfolded value.
pub fn decode_words(value: &[u8]) -> String {
    crate::mime::decode_rfc2047_words(&String::from_utf8_lossy(value))
}

/// `bytes` as text in `charset` (UTF-8 when absent or unknown).
pub fn decode_charset(bytes: &[u8], charset: Option<&str>) -> String {
    crate::mime::decode_charset(bytes, charset)
}

// ---------------------------------------------------------------------------
// Structured values: `value; name=value; name="value"`

/// A structured header value (RFC 2045 section 5.1, RFC 2183): what comes
/// before the first semicolon, and the parameters in order, unquoted.
/// RFC 2231 names (`filename*0*`) are left as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Structured {
    pub value: Vec<u8>,
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Structured {
    /// Parse an unfolded value, with at most [`MAX_PARAMS`] parameters.
    pub fn parse(input: &[u8]) -> Self {
        Self::parse_up_to(input, MAX_PARAMS)
    }

    fn parse_up_to(input: &[u8], max_params: usize) -> Self {
        let mut value = Vec::new();
        let mut position = 0;
        while let Some(&byte) = input.get(position) {
            match byte {
                b';' => break,
                b'(' => {
                    position = skip_comment(input, position);
                    value.push(b' ');
                }
                _ => {
                    value.push(byte);
                    position += 1;
                }
            }
        }
        let mut params = Vec::new();
        while position < input.len() && params.len() < max_params {
            // At the semicolon before a parameter.
            position = skip_space(input, position + 1);
            let start = position;
            while !matches!(input.get(position), None | Some(b'=' | b';')) {
                position += 1;
            }
            if input.get(position) != Some(&b'=') {
                continue;
            }
            let name = input[start..position].trim_ascii();
            position = skip_space(input, position + 1);
            let value = if input.get(position) == Some(&b'"') {
                let (value, next) = quoted_string(input, position);
                position = next;
                while !matches!(input.get(position), None | Some(b';')) {
                    position += 1;
                }
                value
            } else {
                let start = position;
                while !matches!(input.get(position), None | Some(b';')) {
                    position += 1;
                }
                unquoted_value(name, &input[start..position]).to_vec()
            };
            if !name.is_empty() {
                params.push((name.to_vec(), value));
            }
        }
        Self {
            value: value.trim_ascii().to_vec(),
            params,
        }
    }

    pub fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, value)| value.as_slice())
    }
}

/// A value that should have been quoted may hold spaces. A comment after it
/// is dropped, except in file names, where `report (1).pdf` is common.
fn unquoted_value<'a>(name: &[u8], value: &'a [u8]) -> &'a [u8] {
    let is_file_name = [b"filename".as_slice(), b"name"]
        .iter()
        .any(|file| name.eq_ignore_ascii_case(file));
    let end = if is_file_name {
        None
    } else {
        value
            .windows(2)
            .position(|pair| matches!(pair, [b' ' | b'\t', b'(']))
    };
    value[..end.unwrap_or(value.len())].trim_ascii()
}

/// Skip white space and comments.
fn skip_space(input: &[u8], mut position: usize) -> usize {
    loop {
        match input.get(position) {
            Some(b' ' | b'\t' | b'\r' | b'\n') => position += 1,
            Some(b'(') => position = skip_comment(input, position),
            _ => return position,
        }
    }
}

/// The offset after the comment that starts at `position`; comments nest.
pub(crate) fn skip_comment(input: &[u8], mut position: usize) -> usize {
    let mut depth = 0usize;
    while let Some(&byte) = input.get(position) {
        position += 1;
        match byte {
            b'\\' => position += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    position.min(input.len())
}

/// The content of the quoted string that starts at `position`, and the
/// offset after it. An unterminated one runs to the end.
pub(crate) fn quoted_string(input: &[u8], position: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut bytes = input.iter().enumerate().skip(position + 1);
    while let Some((index, &byte)) = bytes.next() {
        match byte {
            b'\\' => out.extend(bytes.next().map(|(_, escaped)| *escaped)),
            b'"' => return (out, index + 1),
            _ => out.push(byte),
        }
    }
    (out, input.len())
}

// ---------------------------------------------------------------------------
// The part tree

/// A part's media type, upper case, and its parameters as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType {
    pub media: String,
    pub subtype: String,
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
}

impl ContentType {
    fn plain(media: &str, subtype: &str) -> Self {
        Self {
            media: media.to_string(),
            subtype: subtype.to_string(),
            params: Vec::new(),
        }
    }

    pub fn is(&self, media: &str, subtype: &str) -> bool {
        self.media == media && self.subtype == subtype
    }

    pub fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, value)| value.as_slice())
    }

    /// The type in a part header. A missing or malformed one is `default`
    /// (RFC 2045 section 5.2).
    fn of(header: &[u8], default: (&str, &str), budget: &mut Budget) -> Self {
        let Some(raw) = header_bytes(header, "Content-Type") else {
            return Self::plain(default.0, default.1);
        };
        let parsed = Structured::parse_up_to(&raw, MAX_PARAMS.min(budget.params));
        budget.params -= parsed.params.len();
        let token = |bytes: &[u8]| {
            let bytes = bytes.trim_ascii();
            let end = bytes
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(bytes.len());
            let bytes = &bytes[..end];
            ((1..=MAX_TYPE_NAME).contains(&bytes.len())
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'/')))
            .then(|| String::from_utf8_lossy(bytes).to_ascii_uppercase())
        };
        let named = memchr::memchr(b'/', &parsed.value).and_then(|slash| {
            Some((
                token(&parsed.value[..slash])?,
                token(&parsed.value[slash + 1..])?,
            ))
        });
        match named {
            Some((media, subtype)) => Self {
                media,
                subtype,
                params: parsed.params,
            },
            None => Self {
                params: parsed.params,
                ..Self::plain("TEXT", "PLAIN")
            },
        }
    }

    /// The multipart delimiter. RFC 2231 forms are joined and decoded.
    fn boundary(&self, header: &[u8]) -> Option<Vec<u8>> {
        let mut boundary = match self.param("boundary") {
            Some(boundary) => boundary.to_vec(),
            None if self
                .params
                .iter()
                .any(|(name, _)| name.to_ascii_lowercase().starts_with(b"boundary*")) =>
            {
                crate::mime::header_params(&header_value(header, "Content-Type")?)
                    .remove("boundary")?
                    .into_bytes()
            }
            None => return None,
        };
        // Lines may gain or lose trailing white space on the way.
        boundary.truncate(boundary.trim_ascii_end().len());
        (!boundary.is_empty()).then_some(boundary)
    }
}

/// A message or body part. `content` is the type the part is served as: a
/// container that could not be taken apart (no boundary, no parts, too
/// deep) is a leaf, never a multipart without children.
#[derive(Debug, Clone)]
pub struct MimeNode<'a> {
    /// The header block with the empty line that ends it.
    pub header: &'a [u8],
    pub body: &'a [u8],
    pub content: ContentType,
    /// The parts of a multipart.
    pub children: Vec<MimeNode<'a>>,
    /// The message inside a message/rfc822 part.
    pub embedded: Option<Box<MimeNode<'a>>>,
}

/// What the rest of a message may still add to the tree.
struct Budget {
    parts: usize,
    params: usize,
}

/// Take a message apart.
pub fn parse_mime_tree(data: &[u8]) -> MimeNode<'_> {
    let mut budget = Budget {
        parts: MAX_PARTS,
        params: MAX_TREE_PARAMS,
    };
    parse_node(data, ("TEXT", "PLAIN"), 0, &mut budget)
}

fn parse_node<'a>(
    data: &'a [u8],
    default: (&str, &str),
    depth: usize,
    budget: &mut Budget,
) -> MimeNode<'a> {
    let (header, body) = split_header_body(data);
    let mut node = MimeNode {
        header,
        body,
        content: ContentType::of(header, default, budget),
        children: Vec::new(),
        embedded: None,
    };
    if node.content.media == "MULTIPART" {
        if depth < MAX_DEPTH
            && let Some(boundary) = node.content.boundary(header)
        {
            let parts = split_multipart_parts(body, &boundary, budget.parts);
            budget.parts -= parts.len();
            let default = if node.content.subtype == "DIGEST" {
                ("MESSAGE", "RFC822")
            } else {
                ("TEXT", "PLAIN")
            };
            node.children = parts
                .into_iter()
                .map(|part| parse_node(part, default, depth + 1, budget))
                .collect();
        }
        if node.children.is_empty() {
            node.content = ContentType::plain("TEXT", "PLAIN");
        }
    } else if node.content.is("MESSAGE", "RFC822") {
        if depth < MAX_DEPTH {
            let message = parse_node(body, ("TEXT", "PLAIN"), depth + 1, budget);
            node.embedded = Some(Box::new(message));
        } else {
            node.content = ContentType::plain("APPLICATION", "OCTET-STREAM");
        }
    }
    node
}

/// The parts between `--boundary` lines, up to `--boundary--` or the end of
/// a truncated message. The line break before a delimiter belongs to the
/// delimiter (RFC 2046 section 5.1.1). At most `max` parts are returned.
fn split_multipart_parts<'a>(body: &'a [u8], boundary: &[u8], max: usize) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    if max == 0 {
        return parts;
    }
    let needle = [b"\n--", boundary].concat();
    let finder = memmem::Finder::new(&needle);
    let mut start: Option<usize> = None;
    let mut position = 0;
    let mut at_start = body.starts_with(&needle[1..]);
    loop {
        let line = if std::mem::take(&mut at_start) {
            0
        } else {
            match finder.find(&body[position..]) {
                Some(index) => position + index + 1,
                None => break,
            }
        };
        let after = line + needle.len() - 1;
        position = after;
        let Some((closing, length)) = delimiter_end(&body[after..]) else {
            continue;
        };
        if let Some(start) = start {
            if !closing && parts.len() + 1 >= max {
                continue;
            }
            let part = &body[start..line.max(start)];
            let part = part.strip_suffix(b"\n").unwrap_or(part);
            parts.push(part.strip_suffix(b"\r").unwrap_or(part));
        }
        if closing {
            return parts;
        }
        start = Some(after + length);
        // The line break that ends this line may start the next delimiter.
        position = after + length.saturating_sub(1);
    }
    if let Some(start) = start.filter(|start| *start < body.len()) {
        parts.push(&body[start..]);
    }
    parts
}

/// What follows the boundary on a delimiter line: whether it closes the
/// multipart, and the length up to the next line. `None` when the line goes
/// on, as when the boundary is only the start of another part's.
fn delimiter_end(rest: &[u8]) -> Option<(bool, usize)> {
    let dashes = if rest.starts_with(b"--") { 2 } else { 0 };
    let padding = rest[dashes..]
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t' | b'\r'))
        .unwrap_or(rest.len() - dashes);
    let end = dashes + padding;
    match rest.get(end) {
        None => Some((dashes != 0, end)),
        Some(b'\n') => Some((dashes != 0, end + 1)),
        Some(_) => None,
    }
}

pub fn locate_mime_part<'t, 'a>(
    root: &'t MimeNode<'a>,
    path: &[usize],
) -> Option<&'t MimeNode<'a>> {
    let mut current = root;
    for (position, idx) in path.iter().enumerate() {
        if *idx == 0 {
            return None;
        }
        if current.children.is_empty() {
            if position == 0 && *idx == 1 {
                continue;
            }
            current = current.embedded.as_deref()?;
            if current.children.is_empty() {
                if *idx != 1 {
                    return None;
                }
            } else {
                current = current.children.get(idx - 1)?;
            }
        } else {
            current = current.children.get(idx - 1)?;
        }
    }
    Some(current)
}

impl<'a> MimeNode<'a> {
    /// The bytes of `section` (without the brackets, not empty) of the
    /// message this is the root of, or `None` when it has no such part.
    pub fn section(&self, section: &str) -> Option<&'a [u8]> {
        let section = section.trim().to_ascii_uppercase();
        if section == "TEXT" {
            return Some(self.body);
        }
        if section == "HEADER" || section == "MIME" {
            return Some(self.header);
        }
        let mut path = Vec::new();
        let mut suffix = None;
        for segment in section.split('.') {
            if let Ok(idx) = segment.parse::<usize>() {
                path.push(idx);
            } else {
                suffix = Some(segment);
                break;
            }
        }
        let part = locate_mime_part(self, &path)?;
        let message = part.embedded.as_deref().unwrap_or(part);
        match suffix {
            Some("MIME") => Some(part.header),
            Some("HEADER") => Some(message.header),
            Some("TEXT") => Some(message.body),
            Some(_) => None,
            None => Some(part.body),
        }
    }
}

/// The bytes of body `section` (an IMAP section without the brackets, empty
/// for the whole message), or `None` when the message has no such part.
pub fn extract_section(data: &[u8], section: &str) -> Option<Vec<u8>> {
    if section.trim().is_empty() {
        return Some(data.to_vec());
    }
    parse_mime_tree(data).section(section).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(data: &[u8], name: &str) -> Option<Vec<u8>> {
        extract_section(data, name)
    }

    /// Run on the stack a server task has.
    fn on_a_small_stack(test: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(test)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn the_first_empty_line_ends_the_header() {
        for (data, end) in [
            (&b"A: b\r\n\r\nbody"[..], Some(8)),
            (b"A: b\n\nbody\r\n\r\n", Some(6)),
            (b"A: b\r\n\nbody", Some(7)),
            (b"\r\nbody", Some(2)),
            (b"\nbody", Some(1)),
            (b"A: b\r\n", None),
            (b"A: b", None),
            (b"", None),
        ] {
            assert_eq!(header_end(data), end, "{data:?}");
            // However much was searched before the rest arrived.
            for split in 0..=data.len() {
                let found = header_end(&data[..split]).or_else(|| header_end_from(data, split));
                assert_eq!(found, end, "{data:?} at {split}");
            }
        }
    }

    #[test]
    fn only_so_much_of_a_header_is_interpreted() {
        let fold = "\r\n ".to_string() + &"x".repeat(997);
        let header = format!("Subject:{}\r\nX: y\r\n\r\n", fold.repeat(1_000));
        let subject = header_bytes(header.as_bytes(), "Subject").unwrap();
        assert!(subject.len() <= MAX_PARSED_HEADER);
        // It ends with a whole line, and later fields are still found.
        assert_eq!(subject.len() % 998, 997);
        assert_eq!(header_bytes(header.as_bytes(), "X").unwrap(), b"y");
        assert_eq!(
            section(header.as_bytes(), "HEADER").unwrap(),
            header.as_bytes()
        );
        assert_eq!(parsed_header(b"Subject: x"), b"Subject: x");
        let line = vec![b'x'; MAX_PARSED_HEADER + 1];
        assert_eq!(parsed_header(&line).len(), MAX_PARSED_HEADER);
    }

    #[test]
    fn parameters_are_limited_per_value_and_per_message() {
        let params = |count: usize| "; a=b".repeat(count);
        let parsed = Structured::parse(format!("x/y{}", params(MAX_PARAMS + 1)).as_bytes());
        assert_eq!(parsed.value, b"x/y");
        assert_eq!(parsed.params.len(), MAX_PARAMS);

        let part = format!(
            "--b\r\nContent-Type: image/png{}\r\n\r\nx\r\n",
            params(MAX_PARAMS + 1)
        );
        let message = format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
            part.repeat(1_000)
        );
        let tree = parse_mime_tree(message.as_bytes());
        assert_eq!(tree.children.len(), 1_000);
        assert!(
            tree.children
                .iter()
                .all(|part| part.content.is("IMAGE", "PNG"))
        );
        let kept: usize = tree
            .children
            .iter()
            .map(|part| part.content.params.len())
            .sum();
        assert_eq!(kept, MAX_TREE_PARAMS - 1);
        assert_eq!(tree.children[0].content.params.len(), MAX_PARAMS);

        let long = format!(
            "Content-Type: text/{}\r\n\r\n",
            "x".repeat(MAX_TYPE_NAME + 1)
        );
        assert!(parse_mime_tree(long.as_bytes()).content.is("TEXT", "PLAIN"));
    }

    #[test]
    fn values_are_unfolded_and_otherwise_untouched() {
        let header = b"Subject: one\r\n two\r\n\tthree \"q\" \\ \r\nX:\r\n y\r\nbroken line\r\n more\r\n: none\r\nL1: \xe9\r\n\r\nSubject: body\r\n";
        assert_eq!(
            header_bytes(header, "SUBJECT").unwrap(),
            b"one two\tthree \"q\" \\"
        );
        assert_eq!(header_value(header, "x").unwrap(), "y");
        assert_eq!(header_bytes(header, "L1").unwrap(), b"\xe9");
        assert_eq!(header_value(header, "broken line"), None);
        assert_eq!(header_fields(header).count(), 3);
    }

    #[test]
    fn every_reader_takes_the_last_of_repeated_fields() {
        use crate::jmap::mime::{HeaderForm, header_property, parse_header_fields};
        let message = b"From: a@x.test\r\nSubject: one\r\nContent-Type: text/html\r\n\
            Message-ID: <1@x.test>\r\nFrom: b@x.test\r\nsubject : two\r\n\
            Content-Type: text/plain\r\nMessage-ID: <2@x.test>\r\n\r\nSubject: three\r\n";
        for (name, last) in [
            ("From", "b@x.test"),
            ("Subject", "two"),
            ("Message-ID", "<2@x.test>"),
        ] {
            assert_eq!(header_text(message, name).unwrap(), last);
            assert_eq!(header_value(message, name).unwrap(), last);
            let fields = parse_header_fields(split_header_body(message).0);
            assert_eq!(
                header_property(&fields, name, HeaderForm::Text, false),
                last
            );
        }
        let parsed = crate::mime::parse_message(message);
        assert_eq!(
            (&*parsed.from, &*parsed.subject, &*parsed.message_id),
            ("b@x.test", "two", "<2@x.test>")
        );
        assert_eq!(
            crate::message_trace::header_id(message).unwrap(),
            "<2@x.test>"
        );
        assert!(parse_mime_tree(message).content.is("TEXT", "PLAIN"));
        assert_eq!(crate::jmap::mime::parse(message).content_type, "text/plain");
    }

    #[test]
    fn text_is_decoded_and_folds_are_single_spaces() {
        let header =
            b"Subject: =?utf-8?Q?bl=C3=A5b=C3=A6r?=\r\n =?iso-8859-1?Q?gr=F8d?=\r\nX: a\r\n\t  b\r\nY: plain\r\n\r\n";
        assert_eq!(header_text(header, "Subject").unwrap(), "blåbærgrød");
        assert_eq!(
            decoded_header_lines(header),
            "Subject: blåbærgrød\nX: a b\n"
        );
    }

    #[test]
    fn structured_values_understand_quotes_comments_and_semicolons() {
        let parsed = Structured::parse(
            br#"text/plain (c;d); charset = "a;\"b" (x) ; flag; format=flowed (y); filename=report (1).pdf; name*0*=utf-8''a%20b; ="#,
        );
        assert_eq!(parsed.value, b"text/plain");
        let params = parsed
            .params
            .iter()
            .map(|(name, value)| {
                (
                    std::str::from_utf8(name).unwrap(),
                    std::str::from_utf8(value).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            params,
            [
                ("charset", "a;\"b"),
                ("format", "flowed"),
                ("filename", "report (1).pdf"),
                ("name*0*", "utf-8''a%20b"),
            ]
        );
        for input in [
            "", ";", "a;b", "a;b=", "a;b=\"", "a;b=\"\\", "(", "a;(", "a;b=(", "\\",
        ] {
            Structured::parse(input.as_bytes());
        }
    }

    #[test]
    fn parts_are_exact_octets_without_the_delimiters_line_break() {
        let message = b"Content-Type: multipart/mixed;\r\n\tboundary=\"b\"\r\n\r\npreamble\r\n\
--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nk\xf8d\r\n\r\n\
--bb\r\nnot a delimiter\r\n--b \t\r\n\r\n--b\r\n--b--\r\nepilogue\r\n--b\r\n\r\nno part";
        assert_eq!(
            section(message, "1").unwrap(),
            b"k\xf8d\r\n\r\n--bb\r\nnot a delimiter"
        );
        assert_eq!(
            section(message, "1.mime").unwrap(),
            b"Content-Type: text/plain; charset=iso-8859-1\r\n\r\n"
        );
        assert_eq!(section(message, "2").unwrap(), b"");
        assert_eq!(section(message, "3").unwrap(), b"");
        assert_eq!(section(message, "4"), None);
        assert_eq!(section(message, "0"), None);
        assert_eq!(section(message, "").unwrap(), message);
        let (header, body) = split_header_body(message);
        assert_eq!(section(message, "HEADER").unwrap(), header);
        assert_eq!(section(message, "TEXT").unwrap(), body);
        assert_eq!([header, body].concat(), message);
    }

    #[test]
    fn line_feed_only_and_truncated_messages_have_their_parts() {
        let message = b"Content-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b\nContent-Type: text/html\n\ntwo";
        assert_eq!(section(message, "1").unwrap(), b"one");
        assert_eq!(section(message, "2").unwrap(), b"two");
        for end in 0..message.len() {
            parse_mime_tree(&message[..end]);
        }
    }

    #[test]
    fn a_multipart_that_cannot_be_split_is_a_text_part() {
        for message in [
            &b"Content-Type: multipart/mixed\r\n\r\nbody"[..],
            b"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\nbody",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\nbody",
        ] {
            let root = parse_mime_tree(message);
            assert!(root.content.is("TEXT", "PLAIN"));
            assert!(root.children.is_empty());
            assert_eq!(section(message, "1").unwrap(), b"body");
        }
        // A missing or nonsensical type is text too (RFC 2045 section 5.2).
        for message in [
            &b"\r\nx"[..],
            b"Content-Type: nonsense\r\n\r\nx",
            b"Content-Type: a b\"/\r\n\r\nx",
        ] {
            assert!(parse_mime_tree(message).content.is("TEXT", "PLAIN"));
        }
    }

    #[test]
    fn a_boundary_may_be_split_over_rfc2231_parameters() {
        let message =
            b"Content-Type: multipart/mixed; boundary*0=\"ab\";\r\n boundary*1=cd\r\n\r\n--abcd\r\n\r\nx\r\n--abcd--";
        assert_eq!(section(message, "1").unwrap(), b"x");
    }

    #[test]
    fn digests_hold_messages() {
        let message = b"Content-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n\r\nSubject: inner\r\n\r\ntext\r\n--b--";
        let root = parse_mime_tree(message);
        assert!(root.children[0].content.is("MESSAGE", "RFC822"));
        assert_eq!(section(message, "1.TEXT").unwrap(), b"text");
        assert_eq!(section(message, "1.1").unwrap(), b"text");
    }

    #[test]
    fn nesting_stops_at_the_limit() {
        on_a_small_stack(|| {
            let mut message = b"Content-Type: message/rfc822\r\n\r\n".repeat(20_000);
            message.extend_from_slice(b"Subject: innermost\r\n\r\nbody");
            let root = parse_mime_tree(&message);
            let mut node = &root;
            let mut depth = 0;
            while let Some(inner) = node.embedded.as_deref() {
                node = inner;
                depth += 1;
            }
            assert_eq!(depth, MAX_DEPTH);
            assert!(node.content.is("APPLICATION", "OCTET-STREAM"));
            assert!(node.body.ends_with(b"body"));
            extract_section(&message, &["1"; 10_000].join("."));

            let mut message = String::new();
            for level in 0..5_000 {
                message.push_str(&format!(
                    "Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n--b{level}\r\n"
                ));
            }
            let root = parse_mime_tree(message.as_bytes());
            let mut node = &root;
            let mut depth = 0;
            while let Some(inner) = node.children.first() {
                node = inner;
                depth += 1;
            }
            assert_eq!(depth, MAX_DEPTH);
            assert!(node.content.is("TEXT", "PLAIN"));
        });
    }

    #[test]
    fn the_number_of_parts_is_bounded_and_nothing_is_lost() {
        let message = [
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n".to_vec(),
            b"--b\r\n\r\nx\r\n".repeat(MAX_PARTS + 500),
            b"--b\r\n\r\nlast\r\n--b--\r\n".to_vec(),
        ]
        .concat();
        let root = parse_mime_tree(&message);
        assert_eq!(root.children.len(), MAX_PARTS);
        assert!(root.children.last().unwrap().body.ends_with(b"last"));
    }

    #[test]
    fn hostile_input_takes_linear_time() {
        let started = std::time::Instant::now();
        for piece in [
            &b"\r\n--b"[..],
            b"\n--b x",
            b"\n--",
            b"\n--b\n",
            b"a: (\r\n (",
            b"a:\r\n ",
            b"=?",
            b";a=\"",
        ] {
            for header in [
                &b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"[..],
                b"Content-Type: multipart/mixed; ",
                b"",
            ] {
                let data = [header, &piece.repeat(1_000_000 / piece.len())].concat();
                parse_mime_tree(&data);
                decoded_header_lines(&data);
            }
        }
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }
}
