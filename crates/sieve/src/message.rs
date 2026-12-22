//! The message a script runs against: parsed headers, body and envelope.

use std::sync::OnceLock;

use rmail_common::jmap::{address, mime};

use crate::body::Body;

/// A message plus its SMTP envelope.
pub struct Message<'a> {
    raw: &'a [u8],
    /// Lower-cased names and unfolded values, encoded words left as sent.
    headers: Vec<(String, String)>,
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
        let (head, body) = match find_header_end(raw) {
            Some((end, body_start)) => (&raw[..end], Some(&raw[body_start..])),
            None => (raw, None),
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in String::from_utf8_lossy(head).lines() {
            if line.starts_with([' ', '\t']) {
                if let Some((_, value)) = headers.last_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            } else if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        Self {
            raw,
            headers,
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
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Values of every header called one of `names`, in the order of the
    /// message.
    pub(crate) fn header_values_of(&self, names: &[String]) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| names.iter().any(|name| n.eq_ignore_ascii_case(name)))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.first_header(name).is_some()
    }

    pub fn first_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn parts(&self) -> &Body<'a> {
        self.parts.get_or_init(|| Body::new(self.raw, self.body))
    }

    /// Roughly what a look through all the headers costs.
    pub(crate) fn header_count(&self) -> usize {
        self.headers.len()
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

/// Offsets of the end of the header block and the start of the body.
pub(crate) fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if raw.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if raw.starts_with(b"\n") {
        return Some((0, 1));
    }
    (0..raw.len()).find_map(|i| {
        if raw[i..].starts_with(b"\r\n\r\n") {
            Some((i + 2, i + 4))
        } else if raw[i..].starts_with(b"\n\n") {
            Some((i + 1, i + 2))
        } else {
            None
        }
    })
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
