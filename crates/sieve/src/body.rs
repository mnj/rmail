//! What the `body` test looks at (RFC 5173): the message's parts with their
//! transfer encoding undone and their text converted to UTF-8.

use std::collections::HashSet;
use std::sync::OnceLock;

use rmail_common::jmap::mime::{self, BodyPart};

/// Attached messages followed into one another.
const MAX_NESTED: usize = 5;
/// Bytes of attached messages held at once. Each level is a copy, so a large
/// message would otherwise be there [`MAX_NESTED`] times; what is over the
/// limit counts as a part without parts of its own.
const MAX_ATTACHED_BYTES: usize = 64 << 20;
/// Parts looked at, and bytes of their header fields; a message with more has
/// the rest left out.
const MAX_PARTS: usize = 1000;
const MAX_PART_HEADER_BYTES: usize = 4 << 20;

/// One thing `:content` can match.
struct Part {
    /// Lower-cased `type/subtype`.
    content_type: String,
    source: Source,
    texts: OnceLock<Vec<String>>,
    /// HTML as a reader sees it.
    visible: OnceLock<String>,
}

enum Source {
    /// A leaf of the message (0) or of an attached one (from 1).
    Leaf(usize, Box<BodyPart>),
    /// Already text: around the parts of a multipart, or the header of an
    /// attached message.
    Text(Vec<String>),
}

pub(crate) struct Body<'a> {
    raw: Option<&'a [u8]>,
    message: &'a [u8],
    /// Attached messages, decoded.
    attached: Vec<Vec<u8>>,
    parts: Vec<Part>,
    raw_text: OnceLock<String>,
}

impl<'a> Body<'a> {
    pub(crate) fn new(message: &'a [u8], raw: Option<&'a [u8]>) -> Self {
        let mut body = Self {
            raw,
            message,
            attached: Vec::new(),
            parts: Vec::new(),
            raw_text: OnceLock::new(),
        };
        if raw.is_some() {
            body.collect(parse(message), 0, 0);
        }
        body
    }

    fn bytes(&self, source: usize) -> &[u8] {
        match source.checked_sub(1) {
            None => self.message,
            Some(index) => &self.attached[index],
        }
    }

    fn push(&mut self, content_type: &str, source: Source) {
        self.parts.push(Part {
            content_type: content_type.to_string(),
            source,
            texts: OnceLock::new(),
            visible: OnceLock::new(),
        });
    }

    /// Add `part` of message `source` and everything in it. The recursion is
    /// bounded: the MIME parser stops at a fixed depth, and so does this one
    /// for attached messages.
    fn collect(&mut self, mut part: BodyPart, source: usize, nested: usize) {
        if self.parts.len() >= MAX_PARTS {
            return;
        }
        if !part.sub_parts.is_empty() {
            let (before, after) = part.surroundings(self.bytes(source));
            let around = [before, after]
                .map(|text| String::from_utf8_lossy(text).into_owned())
                .to_vec();
            self.push(&part.content_type, Source::Text(around));
            for child in std::mem::take(&mut part.sub_parts) {
                self.collect(child, source, nested);
            }
            return;
        }
        let is_message = matches!(
            part.content_type.as_str(),
            "message/rfc822" | "message/global"
        );
        // Decoding never makes a part longer.
        let held = self.attached.iter().map(Vec::len).sum::<usize>() + part.body.len();
        if is_message && nested < MAX_NESTED && held <= MAX_ATTACHED_BYTES {
            let message = part.decoded(self.bytes(source));
            let (head, _) = split_message(&message);
            let head = String::from_utf8_lossy(head).into_owned();
            self.push(&part.content_type, Source::Text(vec![head]));
            let root = parse(&message);
            self.attached.push(message);
            self.collect(root, self.attached.len(), nested + 1);
            return;
        }
        let content_type = part.content_type.clone();
        self.push(&content_type, Source::Leaf(source, Box::new(part)));
    }

    fn texts(&self, index: usize) -> &[String] {
        let part = &self.parts[index];
        match &part.source {
            Source::Text(texts) => texts,
            Source::Leaf(source, leaf) => part
                .texts
                .get_or_init(|| vec![leaf.text_as_sent(self.bytes(*source))]),
        }
    }

    /// `:raw`: the body as it was sent, multipart boundaries, part headers
    /// and transfer encodings included.
    pub(crate) fn raw(&self) -> Vec<&str> {
        self.raw
            .map(|raw| {
                self.raw_text
                    .get_or_init(|| String::from_utf8_lossy(raw).into_owned())
                    .as_str()
            })
            .into_iter()
            .collect()
    }

    /// `:content`: the parts whose type is one of `types`, each on its own
    /// (RFC 5173 section 5.2). An empty string is any type, `type` any
    /// subtype, `type/subtype` exactly that one, and anything else nothing.
    pub(crate) fn content(&self, types: &[String]) -> Vec<&str> {
        // Looked up, since a script can name far more types than there are.
        let types: HashSet<String> = types.iter().map(|t| t.to_ascii_lowercase()).collect();
        let wanted = |content_type: &str| {
            types.contains("")
                || match content_type.split_once('/') {
                    None => types.contains(content_type),
                    Some((main, sub)) => {
                        (!main.is_empty() && types.contains(main))
                            || (!main.is_empty()
                                && !sub.is_empty()
                                && !sub.contains('/')
                                && types.contains(content_type))
                    }
                }
        };
        (0..self.parts.len())
            .filter(|index| wanted(&self.parts[*index].content_type))
            .flat_map(|index| self.texts(index))
            .map(String::as_str)
            .collect()
    }

    /// `:text`: every text part. HTML is there twice, as its markup and as
    /// what a reader sees, so a test for a link and one for a phrase that
    /// tags interrupt both work.
    pub(crate) fn text(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for index in 0..self.parts.len() {
            let content_type = self.parts[index].content_type.as_str();
            if !content_type.starts_with("text/") {
                continue;
            }
            for text in self.texts(index) {
                out.push(text.as_str());
                if content_type == "text/html" {
                    let visible = &self.parts[index].visible;
                    out.push(visible.get_or_init(|| visible_text(text)));
                }
            }
        }
        out
    }

    pub(crate) fn part_count(&self) -> usize {
        self.parts.len()
    }

    /// Bytes to decode, convert and strip of markup, at most.
    pub(crate) fn size(&self) -> usize {
        self.raw.map_or(0, <[u8]>::len)
            + self.attached.iter().map(Vec::len).sum::<usize>()
            + self.parts.len()
    }
}

fn parse(message: &[u8]) -> BodyPart {
    mime::parse_within(message, MAX_PARTS, MAX_PART_HEADER_BYTES)
}

fn split_message(message: &[u8]) -> (&[u8], &[u8]) {
    match crate::message::find_header_end(message) {
        Some((end, body)) => (&message[..end], &message[body..]),
        None => (message, &[]),
    }
}

/// The text of an HTML part as displayed: no tags, comments, scripts or
/// style sheets, the common entities decoded. One pass over the input,
/// whatever it holds.
fn visible_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut rest = html;
    while let Some(index) = rest.find(['<', '&']) {
        out.push_str(&rest[..index]);
        rest = &rest[index..];
        if let Some(after) = rest.strip_prefix('&') {
            // The longest entity decoded here is short; look no further.
            let name = after
                .char_indices()
                .take(10)
                .find(|(_, c)| *c == ';')
                .map(|(end, _)| &after[..end]);
            match name.and_then(|name| Some((name.len(), entity(name)?))) {
                Some((length, c)) => {
                    out.push(c);
                    rest = &after[length + 1..];
                }
                None => {
                    out.push('&');
                    rest = after;
                }
            }
            continue;
        }
        if let Some(comment) = rest.strip_prefix("<!--") {
            rest = comment.find("-->").map_or("", |end| &comment[end + 3..]);
            continue;
        }
        let name: String = rest[1..]
            .chars()
            .take(11)
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '/')
            .collect::<String>()
            .to_ascii_lowercase();
        let after = rest.find('>').map_or("", |end| &rest[end + 1..]);
        rest = match name.as_str() {
            "script" | "style" => skip_element(after, &name),
            _ => after,
        };
        // Tags that only change how text looks do not separate words.
        let inline = matches!(
            name.trim_start_matches('/').trim_end_matches('/'),
            "a" | "b"
                | "i"
                | "u"
                | "s"
                | "em"
                | "strong"
                | "span"
                | "font"
                | "small"
                | "sub"
                | "sup"
                | "wbr"
                | "code"
        );
        if !inline && !out.ends_with(char::is_whitespace) {
            out.push(' ');
        }
    }
    out.push_str(rest);
    out
}

/// What follows the end tag of a `script` or `style` element.
fn skip_element<'a>(mut rest: &'a str, name: &str) -> &'a str {
    while let Some(start) = rest.find("</") {
        rest = &rest[start + 2..];
        let ends = rest
            .get(..name.len())
            .is_some_and(|tag| tag.eq_ignore_ascii_case(name));
        if ends {
            return rest.find('>').map_or("", |end| &rest[end + 1..]);
        }
    }
    ""
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ => {
            let digits = name.strip_prefix('#')?;
            let code = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => digits.parse().ok()?,
            };
            char::from_u32(code)?
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each attached message is a copy of all that is in it.
    #[test]
    fn copies_of_attached_messages_are_limited() {
        let mut message = "Content-Type: message/rfc822\r\n\r\n"
            .repeat(MAX_NESTED)
            .into_bytes();
        message.extend_from_slice(b"Subject: x\r\n\r\n");
        message.resize(message.len() + (24 << 20), b'a');
        let raw = split_message(&message).1;
        let body = Body::new(&message, Some(raw));
        let held: usize = body.attached.iter().map(Vec::len).sum();
        assert_eq!(body.attached.len(), 2);
        assert!(held <= MAX_ATTACHED_BYTES);
        // The rest is still there, as a part that was not opened.
        assert_eq!(body.content(&["message/rfc822".to_string()]).len(), 3);
    }

    #[test]
    fn html_as_displayed() {
        assert_eq!(
            visible_text(
                "<style>p { x: y }</style><p>MAKE <b>MO</b>NEY &amp; f&#97;st</p><!-- no --><script>if (a </b) {}</script >now &unknown; &"
            ),
            " MAKE MONEY & fast now &unknown; &"
        );
        // Input that never closes anything is read once.
        for piece in ["<", "&", "<!--", "<style>", "</", "<style></styl"] {
            visible_text(&piece.repeat(200_000));
        }
    }

    #[test]
    fn content_types_wanted() {
        let message = b"Subject: x\r\n\r\nbody";
        let body = Body::new(message, Some(b"body"));
        let found = |types: &[&str]| {
            let types: Vec<String> = types.iter().map(|t| t.to_string()).collect();
            body.content(&types).len()
        };
        for wanted in ["", "Text", "text/PLAIN"] {
            assert_eq!(found(&[wanted]), 1, "{wanted}");
            assert_eq!(found(&["image", wanted, "text", wanted]), 1, "{wanted}");
        }
        for wanted in ["tex", "text/", "/plain", "text/html", "text/plain/x", "/"] {
            assert_eq!(found(&[wanted]), 0, "{wanted}");
        }
    }
}
