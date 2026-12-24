//! The message a script runs against: parsed headers, body and envelope.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use chrono::{DateTime, FixedOffset};
use rmail_common::jmap::{address, mime};
use rmail_common::mime_section;

use crate::body::Body;
use crate::date::header_date;

/// Header read, in bytes and fields. Mail that people send stays far below
/// it; fields cost much more memory and time than their size.
const MAX_HEADER_BYTES: usize = 1 << 20;
const MAX_HEADER_FIELDS: usize = 10_000;

/// One header field. A script may ask for it thousands of times, so what is
/// made of it is kept.
pub(crate) struct Field {
    /// Lower-cased.
    name: String,
    /// Unfolded, encoded words left as sent.
    value: String,
    text: OnceLock<String>,
    addresses: OnceLock<Vec<String>>,
    date: OnceLock<Option<DateTime<FixedOffset>>>,
}

impl Field {
    pub(crate) fn text(&self) -> &str {
        self.text.get_or_init(|| header_text(&self.value))
    }

    pub(crate) fn addresses(&self) -> &[String] {
        self.addresses.get_or_init(|| parse_addresses(&self.value))
    }

    pub(crate) fn date(&self) -> Option<DateTime<FixedOffset>> {
        *self.date.get_or_init(|| header_date(&self.value))
    }
}

/// A message plus its SMTP envelope.
pub struct Message<'a> {
    raw: &'a [u8],
    headers: Vec<Field>,
    /// Where the fields of each name are in `headers`.
    by_name: HashMap<String, Vec<usize>>,
    /// The header is over the limits, and `headers` only its start.
    header_cut: bool,
    /// What follows the first empty line; `None` when there is none.
    body: Option<&'a [u8]>,
    /// The body's parts, read when a script first asks for them.
    parts: OnceLock<Body<'a>>,
    pub envelope_from: String,
    /// The account the message is delivered to.
    pub envelope_to: String,
    /// The recipient addresses as the client gave them, before aliases, which
    /// is what `envelope "to"` looks at (RFC 5228 section 5.4).
    pub(crate) given_to: Vec<String>,
}

impl<'a> Message<'a> {
    /// `envelope_from` is empty for the null sender.
    pub fn new(raw: &'a [u8], envelope_from: &str, envelope_to: &str) -> Self {
        let (head, body) = split_header(raw);
        let mut header_cut = head.len() > MAX_HEADER_BYTES;
        let head = &head[..head.len().min(MAX_HEADER_BYTES)];
        let mut headers: Vec<Field> = Vec::new();
        for field in mime_section::header_fields(head) {
            if headers.len() >= MAX_HEADER_FIELDS {
                header_cut = true;
                break;
            }
            let mut value = String::new();
            for (index, line) in String::from_utf8_lossy(field.value).lines().enumerate() {
                if index > 0 {
                    value.push(' ');
                }
                value.push_str(line.trim());
            }
            headers.push(Field {
                name: String::from_utf8_lossy(field.name).to_ascii_lowercase(),
                value,
                text: OnceLock::new(),
                addresses: OnceLock::new(),
                date: OnceLock::new(),
            });
        }
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, field) in headers.iter().enumerate() {
            by_name.entry(field.name.clone()).or_default().push(index);
        }
        Self {
            raw,
            headers,
            by_name,
            header_cut,
            body,
            parts: OnceLock::new(),
            envelope_from: envelope_from.to_string(),
            envelope_to: envelope_to.to_string(),
            given_to: vec![envelope_to.to_string()],
        }
    }

    /// The RCPT addresses that led to this account, when they are not its own.
    pub fn with_given_recipients(mut self, given: Vec<String>) -> Self {
        if !given.is_empty() {
            self.given_to = given;
        }
        self
    }

    pub fn size(&self) -> u64 {
        self.raw.len() as u64
    }

    /// Values of every header called `name` (case-insensitive), in order,
    /// as they were sent.
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.fields(name)
            .map(|field| field.value.as_str())
            .collect()
    }

    fn fields(&self, name: &str) -> impl Iterator<Item = &Field> {
        self.by_name
            .get(&name.to_ascii_lowercase())
            .into_iter()
            .flatten()
            .map(|index| &self.headers[*index])
    }

    /// Every header called one of `names`, in the order of the names, each
    /// once; or with `nth`, the one at that place among them in the order of
    /// the message, counted from the end if so asked. Costs the length of the
    /// names and a little for each header found.
    pub(crate) fn select(&self, names: &[String], nth: Option<(usize, bool)>) -> Vec<&Field> {
        let mut asked = HashSet::new();
        let mut found: Vec<usize> = Vec::new();
        for name in names {
            let name = name.to_ascii_lowercase();
            if let Some(indexes) = self.by_name.get(&name)
                && asked.insert(name)
            {
                found.extend(indexes);
            }
        }
        if let Some((index, from_end)) = nth {
            found.sort_unstable();
            let index = match from_end {
                false => Some(index),
                true => found.len().checked_sub(index.saturating_add(1)),
            };
            found = index
                .and_then(|index| found.get(index).copied())
                .into_iter()
                .collect();
        }
        found.iter().map(|index| &self.headers[*index]).collect()
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.first_header(name).is_some()
    }

    pub fn first_header(&self, name: &str) -> Option<&str> {
        self.fields(name).next().map(|field| field.value.as_str())
    }

    /// The one that mail readers show, should there be more than one
    /// ([`mime_section::header_bytes`]). Tests go by their own rules: RFC 5260
    /// and RFC 7352 name the first.
    pub fn shown_header(&self, name: &str) -> Option<&str> {
        self.fields(name).last().map(|field| field.value.as_str())
    }

    /// The body's parts, and whether this call was the one that read them.
    pub(crate) fn parts(&self) -> (&Body<'a>, bool) {
        let known = self.parts.get().is_some();
        let parts = self.parts.get_or_init(|| Body::new(self.raw, self.body));
        (parts, !known)
    }

    pub(crate) fn field_count(&self) -> usize {
        self.headers.len()
    }

    /// The header is too large to be looked at in full.
    pub(crate) fn header_cut(&self) -> bool {
        self.header_cut
    }
}

/// A header value as a reader sees it: RFC 2047 encoded words decoded into
/// UTF-8, whitespace around it removed (RFC 5228 section 2.7.2). An encoded
/// word can hold line breaks; they become spaces, since variables carry the
/// value into other headers, folder names and addresses.
pub(crate) fn header_text(value: &str) -> String {
    mime::as_text(value)
        .replace(|c: char| c.is_control() && c != '\t', " ")
        .trim()
        .to_string()
}

/// The header block, and the body when there is an empty line before it. The
/// rule is the one the size limits on a header use, so that a message cannot
/// pass those and still be too much for a script.
pub(crate) fn split_header(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match mime_section::header_end(raw) {
        Some(end) => (&raw[..end], Some(&raw[end..])),
        None => (raw, None),
    }
}

/// The address of each mailbox in an address-list header value, the members
/// of groups included. Display names and comments are left out, as are source
/// routes and quotes a local part does not need.
pub fn parse_addresses(value: &str) -> Vec<String> {
    address::parse(value)
        .into_iter()
        .map(|parsed| plain_address(&parsed.email).replace(char::is_control, ""))
        .filter(|address| !address.is_empty())
        .collect()
}

fn plain_address(email: &str) -> String {
    let email = match email.split_once(':') {
        Some((route, rest)) if route.starts_with('@') => rest,
        _ => email,
    };
    let (local, domain) = match email.rsplit_once('@') {
        Some((local, domain)) => (local, Some(domain)),
        None => (email, None),
    };
    let quoted = local
        .strip_prefix('"')
        .and_then(|local| local.strip_suffix('"'));
    let local = match quoted {
        Some(inner)
            if !inner.is_empty()
                && !inner.contains(|c: char| {
                    c.is_whitespace() || c.is_control() || "()<>[]:;@\\,\"".contains(c)
                }) =>
        {
            inner
        }
        _ => local,
    };
    match domain {
        Some(domain) => format!("{local}@{domain}"),
        None => local.to_string(),
    }
}

/// `local@domain` split at the last `@`; no `@` means all local part.
pub fn split_address(address: &str) -> (&str, &str) {
    address.rsplit_once('@').unwrap_or((address, ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers_with_folding_and_body() {
        let raw = b"Subject: hello\r\n world\r\nTo: a@x.test\r\nTO: b@x.test\r\n\r\nbody text\r\n";
        let m = Message::new(raw, "s@y.test", "a@x.test");
        assert_eq!(m.first_header("subject"), Some("hello world"));
        assert_eq!(m.header_values("To"), vec!["a@x.test", "b@x.test"]);
        assert_eq!(m.body, Some(&b"body text\r\n"[..]));
        assert!(!m.has_header("cc"));
        assert_eq!(m.size(), raw.len() as u64);
    }

    #[test]
    fn handles_lf_only_and_headerless_messages() {
        let m = Message::new(b"A: 1\n\nbody", "", "x@y.test");
        assert_eq!(m.first_header("a"), Some("1"));
        assert_eq!(m.body, Some(&b"body"[..]));
        let m = Message::new(b"\nbody only", "", "x@y.test");
        assert_eq!(m.body, Some(&b"body only"[..]));
        let m = Message::new(b"A: 1", "", "x@y.test");
        assert_eq!(m.first_header("a"), Some("1"));
        assert_eq!(m.body, None);
    }

    #[test]
    fn extracts_addr_specs_from_lists() {
        assert_eq!(
            parse_addresses("\"Doe, John\" <john@x.test>, plain@y.test, Bob (boss) <bob@z.test>"),
            vec!["john@x.test", "plain@y.test", "bob@z.test"]
        );
        assert_eq!(
            parse_addresses(
                r#""A \"B, C\" <no@x.test>" <a@x.test>, Team: b@x.test, "c, d" <c@x.test>;, (f, g) e@x.test"#
            ),
            vec!["a@x.test", "b@x.test", "c@x.test", "e@x.test"]
        );
        assert_eq!(
            parse_addresses(
                r#"undisclosed-recipients:;, <@relay.test:f@x.test>, "g"@x.test, "h i"@x.test"#
            ),
            vec!["f@x.test", "g@x.test", "\"h i\"@x.test"]
        );
        assert_eq!(parse_addresses(""), Vec::<String>::new());
        assert_eq!(split_address("a@b@c.test"), ("a@b", "c.test"));
        assert_eq!(split_address("local"), ("local", ""));
    }
}
