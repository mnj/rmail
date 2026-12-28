//! The trace headers around a message: counting `Received` hops, the
//! loop marker on forwarded copies, the `Return-Path` and `Authentication-Results`
//! written at final delivery, and removing forged copies of those two from
//! mail that arrives (RFC 5321 section 4.4, RFC 8601 section 5).
//!
//! Everything here reads hostile input: a header section that is malformed,
//! or never ends, only costs one pass over it.

/// More `Received` headers than this and the message is going round in a
/// circle (RFC 5321 section 6.3 asks for a threshold of at least 100).
pub const MAX_RECEIVED_HOPS: usize = 100;

/// The line starting at `start`, its line end included. Bare LF ends a line
/// too: BINARYMIME content may hold one, and readers treat it as a line end.
fn line_at(data: &[u8], start: usize) -> &[u8] {
    let rest = &data[start..];
    let len = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(rest.len(), |end| end + 1);
    &rest[..len]
}

/// Bytes in the header section, the empty line that ends it included. All of
/// `data` when there is no empty line.
pub fn header_len(data: &[u8]) -> usize {
    crate::mime_section::header_end(data).unwrap_or(data.len())
}

/// The header fields, each with its continuation lines and line ends.
pub fn fields(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut position = 0;
    std::iter::from_fn(move || {
        let start = position;
        if start >= data.len() {
            return None;
        }
        let first = line_at(data, start);
        if matches!(first, b"\r\n" | b"\n") {
            return None;
        }
        position += first.len();
        while matches!(data.get(position), Some(b' ' | b'\t')) {
            position += line_at(data, position).len();
        }
        Some(&data[start..position])
    })
}

/// The value of `field` when it is a `name` header.
fn value_of<'a>(field: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let colon = field.iter().position(|byte| *byte == b':')?;
    let found = field[..colon].trim_ascii();
    found
        .eq_ignore_ascii_case(name.as_bytes())
        .then(|| &field[colon + 1..])
}

pub fn has_header(data: &[u8], name: &str) -> bool {
    fields(data).any(|field| value_of(field, name).is_some())
}

/// How many `name` headers there are.
pub fn count(data: &[u8], name: &str) -> usize {
    fields(data)
        .filter(|field| value_of(field, name).is_some())
        .count()
}

/// The values of the header's `name` fields.
pub(crate) fn values<'a>(data: &'a [u8], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    fields(data).filter_map(move |field| value_of(field, name))
}

/// A field that some reader, here or elsewhere, may find.
pub(crate) struct Readable<'a> {
    /// See [`plain_name`].
    pub name: String,
    pub value: &'a [u8],
    /// It follows a CR alone, which only some take for the end of a line.
    pub after_cr: bool,
}

/// Every field any reader may find, so there may be more than each one shows.
///
/// They differ on whether anything may stand before the colon, whether a name
/// may be folded, whether a line without a colon ends the header, and whether
/// a CR alone ends a line.
pub(crate) fn readable(data: &[u8]) -> impl Iterator<Item = Readable<'_>> {
    fn read(line: &[u8], after_cr: bool) -> Option<Readable<'_>> {
        let colon = memchr::memchr(b':', line)?;
        Some(Readable {
            name: plain_name(&line[..colon]),
            value: &line[colon + 1..],
            after_cr,
        })
    }
    fields(data).flat_map(|field| {
        let more = field
            .split(|byte| *byte == b'\r')
            .skip(1)
            .filter(|line| !line.starts_with(b"\n"));
        std::iter::once(read(field, false))
            .chain(more.map(|line| read(line, true)))
            .flatten()
    })
}

/// A name of a field in lower case and with only what can be seen in ASCII:
/// no white space of any kind, no control characters and nothing invisible.
fn plain_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        // Some letters outside ASCII have a capital in it.
        .flat_map(char::to_uppercase)
        .filter(char::is_ascii_graphic)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The values of the fields that a reader may take for `From`.
pub(crate) fn from_values(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    readable(data)
        .filter(|field| field.name == "from")
        .map(|field| field.value)
}

/// How many `From` headers a reader may see.
pub fn from_count(data: &[u8]) -> usize {
    from_values(data).count()
}

/// How many servers say they relayed the message.
pub fn received_hops(data: &[u8]) -> usize {
    count(data, "Received")
}

/// How much of the header section a report returns.
const MAX_RETURNED_HEADERS: usize = 32 * 1024;

/// The headers of a message for a report that does not return the content.
/// They end at the first line that is not a header, so that no text passes
/// for headers in a message without the empty line, and are cut to a size
/// that is of no use for sending someone else's mail.
pub fn returned_headers(data: &[u8]) -> &[u8] {
    excerpt(data, MAX_RETURNED_HEADERS)
}

/// The whole headers in the first `max` bytes.
fn excerpt(data: &[u8], max: usize) -> &[u8] {
    let mut len = 0;
    for field in fields(data) {
        let named = field
            .iter()
            .position(|byte| *byte == b':')
            .is_some_and(|colon| {
                let name = field[..colon].trim_ascii_end();
                !name.is_empty() && name.iter().all(u8::is_ascii_graphic)
            });
        if !named || len + field.len() > max {
            break;
        }
        len += field.len();
    }
    &data[..len]
}

const FORWARDED: &str = "X-RMail-Forwarded";

/// What marks a copy of this message as forwarded on behalf of `address`. It
/// is keyed, so that a sender cannot write one and have the forward skipped,
/// and made for one Message-ID, so that one seen on another message is of no
/// use. The Message-ID is what servers a loop leads through leave alone; when
/// one of them has to add it, the next round is caught.
fn forwarded_token(data: &[u8], address: &str, key: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let id = fields(data)
        .find_map(|field| value_of(field, "Message-ID"))
        .unwrap_or_default();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    // The key also signs SRS addresses; nothing hashed there starts so.
    mac.update(b"\0forwarded\0");
    mac.update(address.to_ascii_lowercase().as_bytes());
    mac.update(b"\0");
    mac.update(
        &id.iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<_>>(),
    );
    mac.finalize().into_bytes()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// This server already forwarded the message on behalf of `address`: seeing
/// it here again means the forward leads back.
pub fn forwarded_before(data: &[u8], address: &str, key: &[u8]) -> bool {
    let mut markers = fields(data)
        .filter_map(|field| value_of(field, FORWARDED))
        .peekable();
    if markers.peek().is_none() {
        return false;
    }
    let token = forwarded_token(data, address, key);
    markers.any(|value| value.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

/// The loop marker for a copy of `data` forwarded on behalf of `address`.
pub fn forwarded_marker(data: &[u8], address: &str, key: &[u8]) -> String {
    format!("{FORWARDED}: {}\r\n", forwarded_token(data, address, key))
}

/// An rMail server, this one or another, forwarded the message. Senders can
/// claim it as well, so it may only make a rule stricter.
pub fn was_forwarded(data: &[u8]) -> bool {
    fields(data).any(|field| value_of(field, FORWARDED).is_some())
}

/// The envelope sender as final delivery records it; `<>` for the null one.
pub fn return_path(mail_from: Option<&str>) -> String {
    format!("Return-Path: <{}>\r\n", one_line(mail_from.unwrap_or("")))
}

fn one_line(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

/// Remove what only this server may say about a message it receives: any
/// `Return-Path` (written at final delivery, RFC 5321 section 4.4) and any
/// `Authentication-Results` under our own name (RFC 8601 section 5). Results
/// from other servers stay; nobody mistakes them for ours. One whose server
/// name cannot be read is removed: a reader might take it for ours.
pub fn strip_forged(data: Vec<u8>, authserv_id: &str) -> Vec<u8> {
    let forged = |field: &[u8]| {
        value_of(field, "Return-Path").is_some()
            || value_of(field, "Authentication-Results").is_some_and(|value| {
                authserv_id_of(value).is_none_or(|id| {
                    id.trim_end_matches('.')
                        .eq_ignore_ascii_case(authserv_id.trim_end_matches('.'))
                })
            })
    };
    drop_fields(data, forged)
}

/// The message without its `name` fields.
pub(crate) fn without(data: Vec<u8>, name: &str) -> Vec<u8> {
    drop_fields(data, |field| value_of(field, name).is_some())
}

fn drop_fields(data: Vec<u8>, unwanted: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    if !fields(&data).any(&unwanted) {
        return data;
    }
    let mut kept = Vec::with_capacity(data.len());
    let mut headers = 0;
    for field in fields(&data) {
        headers += field.len();
        if !unwanted(field) {
            kept.extend_from_slice(field);
        }
    }
    kept.extend_from_slice(&data[headers..]);
    kept
}

/// The authserv-id an `Authentication-Results` value starts with: a token or
/// quoted string after optional comments and folding.
fn authserv_id_of(value: &[u8]) -> Option<String> {
    let mut rest = value;
    let mut depth = 0usize;
    loop {
        match (depth, rest.first()?) {
            (_, b'(') => depth += 1,
            (0, byte) if byte.is_ascii_whitespace() => {}
            (0, _) => break,
            (_, b')') => depth -= 1,
            (_, b'\\') => {
                rest = rest.get(1..)?;
            }
            _ => {}
        }
        rest = rest.get(1..)?;
    }
    let id = if rest[0] == b'"' {
        let mut id = Vec::new();
        let mut bytes = rest[1..].iter();
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => id.push(*bytes.next()?),
                byte => id.push(*byte),
            }
        }
        id
    } else {
        rest.iter()
            .copied()
            .take_while(|byte| !byte.is_ascii_whitespace() && !matches!(byte, b';' | b'('))
            .collect()
    };
    let id = String::from_utf8(id).ok()?.trim().to_string();
    (!id.is_empty()).then_some(id)
}

/// The `Date` and `Message-ID` a submitted message lacks (RFC 6409 section
/// 8), ready to put above it; empty when it has both.
pub fn missing_origin_headers(data: &[u8], host: &str) -> String {
    let mut headers = String::new();
    if !has_header(data, "Date") {
        headers.push_str(&format!("Date: {}\r\n", chrono::Utc::now().to_rfc2822()));
    }
    if !has_header(data, "Message-ID") {
        let id = crate::outbound::new_message_id(&one_line(host));
        headers.push_str(&format!("Message-ID: {id}\r\n"));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_from_header_is_counted_when_any_reader_takes_it_for_one() {
        for (head, from) in [
            ("From: a", 1),
            ("FROM \t: a", 1),
            ("Fr om: a", 1),
            ("Fr om: a\r\nno field\r\nFrom: b", 2),
            ("From: a\r\n From: b", 1),
            ("X-From: a\r\nFrom-Us: b\r\n: c\r\nFrom", 0),
            // What no parser here takes for it, but others may.
            ("From\0: a", 1),
            ("From\u{a0}\u{b}: a", 1),
            ("Fr\u{200b}om\r\n : a", 1),
            ("X: a\rFrom: b\r\nY: c\r\r\n", 1),
            ("X: a\r\n From: b\r", 0),
        ] {
            let data = format!("{head}\r\n\r\nFrom: in the body\r\n");
            assert_eq!(from_count(data.as_bytes()), from, "{head:?}");
        }
    }

    #[test]
    fn hops_are_counted_in_the_header_section_only() {
        let message = b"Received: from a\r\n by b\r\nreceived : from c\r\nX-Received: no\r\nSubject: hi\r\n\r\nReceived: in the body\r\n";
        assert_eq!(received_hops(message), 2);
        assert_eq!(received_hops(b"\r\nReceived: body\r\n"), 0);
        assert_eq!(received_hops(b""), 0);
    }

    #[test]
    fn the_header_section_ends_at_the_first_empty_line() {
        assert_eq!(header_len(b"A: b\r\n\r\nbody\r\n\r\nmore"), 8);
        assert_eq!(header_len(b"\r\nbody"), 2);
        assert_eq!(header_len(b"A: b\n\nbody"), 6);
        assert_eq!(header_len(b"no end"), 6);
        assert_eq!(header_len(b"A: b\n\r\nbody\r\n\r\n"), 7);
    }

    #[test]
    fn a_forward_is_recognised_by_its_marker() {
        let message = b"Message-ID: <1@them.test>\r\nSubject: hi\r\n\r\nbody\r\n";
        let marker = forwarded_marker(message, "A@us.test", b"key");
        let marked = [marker.as_bytes(), message].concat();
        assert!(forwarded_before(&marked, "a@us.test", b"key"));
        // It survives refolding, and headers added above it.
        let refolded = String::from_utf8(marked.clone())
            .unwrap()
            .replace(": ", ":\r\n\t");
        assert!(forwarded_before(
            format!("Received: from x\r\n{refolded}").as_bytes(),
            "a@us.test",
            b"key"
        ));
        assert!(!forwarded_before(message, "a@us.test", b"key"));
        assert!(!forwarded_before(&marked, "b@us.test", b"key"));
        // Neither guessed nor taken from another message.
        assert!(!forwarded_before(&marked, "a@us.test", b"other"));
        let other = String::from_utf8(marked).unwrap().replace("<1@", "<2@");
        assert!(!forwarded_before(other.as_bytes(), "a@us.test", b"key"));
        assert!(!forwarded_before(
            format!("Subject: x\r\n\r\n{marker}").as_bytes(),
            "a@us.test",
            b"key"
        ));
    }

    #[test]
    fn an_excerpt_holds_headers_only() {
        let headers = "Received: from a\r\n by b\r\nSubject: hi\r\n";
        for rest in [
            "\r\nbody: x\r\n",
            "body\r\nX: y\r\n",
            "buy now: x\r\n",
            ": x\r\n",
            "",
        ] {
            let message = format!("{headers}{rest}");
            assert_eq!(
                excerpt(message.as_bytes(), 1000),
                headers.as_bytes(),
                "{rest:?}"
            );
        }
        assert_eq!(
            excerpt(headers.as_bytes(), 30),
            b"Received: from a\r\n by b\r\n"
        );
        assert_eq!(excerpt(b"no header at all", 1000), b"");
    }

    #[test]
    fn forged_results_and_return_paths_are_removed() {
        let ours = [
            "Authentication-Results: mx.us.test; dmarc=pass",
            "authentication-results : MX.US.test.; spf=pass",
            "Authentication-Results:\r\n\tmx.us.test 1; dkim=pass\r\n header.d=bank.test",
            "Authentication-Results: (a (nested) \\) comment) \"mx.us.test\"; dkim=pass",
            // No readable name: a reader might take it for ours.
            "Authentication-Results: ; dkim=pass",
            "Authentication-Results: (never closed",
            "Return-Path: <forged@bank.test>",
        ];
        for header in ours {
            let message = format!("X-First: 1\r\n{header}\r\nSubject: hi\r\n\r\nbody\r\n");
            assert_eq!(
                String::from_utf8(strip_forged(message.into_bytes(), "mx.us.test")).unwrap(),
                "X-First: 1\r\nSubject: hi\r\n\r\nbody\r\n",
                "{header:?}"
            );
        }
        for header in [
            "Authentication-Results: mx.other.test; dmarc=pass",
            "Authentication-Results: mx.us.test.evil.test; dmarc=pass",
            "ARC-Authentication-Results: i=1; mx.us.test; dmarc=pass",
            "X-Note: Authentication-Results: mx.us.test; dmarc=pass",
        ] {
            let message = format!("{header}\r\nSubject: hi\r\n\r\nReturn-Path: <in@the.body>\r\n");
            assert_eq!(
                strip_forged(message.clone().into_bytes(), "mx.us.test"),
                message.into_bytes(),
                "{header:?}"
            );
        }
        // Bare LF, possible in BINARYMIME content, hides nothing.
        assert_eq!(
            strip_forged(
                b"X: 1\nAuthentication-Results: mx.us.test; dmarc=pass\nY: 2\n\nb".to_vec(),
                "mx.us.test"
            ),
            b"X: 1\nY: 2\n\nb"
        );
    }

    #[test]
    fn only_missing_origin_headers_are_made() {
        assert_eq!(
            missing_origin_headers(b"date: x\r\nMessage-Id: <a@b>\r\n\r\n", "mx.us.test"),
            ""
        );
        let made = missing_origin_headers(b"Subject: x\r\n\r\nDate: body\r\n", "mx.us.test");
        assert!(made.starts_with("Date: "), "{made}");
        assert!(made.contains("\r\nMessage-ID: <"), "{made}");
        assert!(made.ends_with("@mx.us.test>\r\n"), "{made}");
    }

    #[test]
    fn return_paths_cannot_carry_a_header() {
        assert_eq!(return_path(None), "Return-Path: <>\r\n");
        assert_eq!(
            return_path(Some("a@b.test\r\nX: y")),
            "Return-Path: <a@b.testX: y>\r\n"
        );
    }
}
