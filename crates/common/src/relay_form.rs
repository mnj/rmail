//! Making mail that arrived in a tolerated but invalid form fit to relay.
//!
//! The inbound service accepts lines longer than 1000 bytes and raw 8-bit
//! headers, because other servers do and refusing them loses mail. Stored in
//! a mailbox they do no harm, but the next hop of a forward may refuse them.
//! Forwarded copies are therefore rewritten:
//!
//! - 8-bit text in headers becomes RFC 2047 encoded words (RFC 2231 for the
//!   parameters of MIME headers), unless the client used SMTPUTF8;
//! - long lines are broken: at white space in headers, which is ordinary
//!   folding, and elsewhere with a line break and a space, as Postfix does.
//!
//! Either change breaks a signature that covered the original bytes. The ARC
//! set records how the message authenticated before it.
//!
//! An 8-bit body needs no change: the outbound worker asks the next hop for
//! 8BITMIME and reports a failure when it does not have it.

use std::borrow::Cow;

use base64::Engine;

use crate::trace_headers::{fields, header_len};

/// RFC 5322 section 2.1.1: characters in a line, CRLF excluded.
const MAX_LINE: usize = 998;

/// `data` as a next hop accepts it. Content that is not lines of text
/// (BINARYMIME) is left alone; it can only be relayed as such.
pub fn for_next_hop(data: &[u8], smtp_utf8: bool) -> Cow<'_, [u8]> {
    let Some(longest) = longest_line(data) else {
        return Cow::Borrowed(data);
    };
    let (head, body) = data.split_at(header_len(data));
    let encode = !smtp_utf8 && !head.is_ascii();
    if !encode && longest <= MAX_LINE {
        return Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / 64 + 256);
    let mut position = 0;
    for field in fields(head) {
        position += field.len();
        let field = if encode && !field.is_ascii() {
            Cow::Owned(encode_field(field))
        } else {
            Cow::Borrowed(field)
        };
        break_lines(&field, true, &mut out);
    }
    out.extend_from_slice(&head[position..]);
    break_lines(body, false, &mut out);
    Cow::Owned(out)
}

/// `data` without blanks between the name of a header field and its colon.
/// They are an old form that no program should write (RFC 5322 section 4.5),
/// and programs differ on whether it is the same field. A name whose colon is
/// on another line stays: the line would become longer.
///
/// Only for mail that nobody signed yet. In simple form a signature is of the
/// blanks too.
pub(crate) fn with_usual_names(data: &[u8]) -> Cow<'_, [u8]> {
    let name = |field: &[u8]| {
        let colon = memchr::memchr(b':', field)?;
        let end = field[..colon].iter().rposition(|byte| !is_blank(*byte))? + 1;
        let is_name = field[..end].iter().all(u8::is_ascii_graphic);
        (is_name && end < colon).then_some((end, colon))
    };
    if fields(data).all(|field| name(field).is_none()) {
        return Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut position = 0;
    for field in fields(data) {
        position += field.len();
        match name(field) {
            Some((end, colon)) => {
                out.extend_from_slice(&field[..end]);
                out.extend_from_slice(&field[colon..]);
            }
            None => out.extend_from_slice(field),
        }
    }
    out.extend_from_slice(&data[position..]);
    Cow::Owned(out)
}

/// The length of the longest line, or `None` when the content is not lines
/// ending with CRLF.
fn longest_line(data: &[u8]) -> Option<usize> {
    let mut longest = 0;
    for line in data.split_inclusive(|byte| *byte == b'\n') {
        let content = match line.strip_suffix(b"\n") {
            Some(ended) => ended.strip_suffix(b"\r")?,
            None => line,
        };
        if content.iter().any(|byte| matches!(byte, b'\r' | 0)) {
            return None;
        }
        longest = longest.max(content.len());
    }
    Some(longest)
}

fn break_lines(text: &[u8], header: bool, out: &mut Vec<u8>) {
    for line in text.split_inclusive(|byte| *byte == b'\n') {
        let ended = line.strip_suffix(b"\r\n");
        let mut rest = ended.unwrap_or(line);
        let mut room = MAX_LINE;
        while rest.len() > room {
            let fold = header
                .then(|| {
                    let first = rest.iter().position(|byte| !is_blank(*byte))?;
                    let last = rest[..=room].iter().rposition(|byte| is_blank(*byte))?;
                    (last > first).then_some(last)
                })
                .flatten();
            if let Some(at) = fold {
                out.extend_from_slice(&rest[..at]);
                out.extend_from_slice(b"\r\n");
                rest = &rest[at..];
                room = MAX_LINE;
            } else {
                // Not inside a UTF-8 character.
                let mut at = room;
                while at > room - 3 && rest[at] & 0xc0 == 0x80 {
                    at -= 1;
                }
                out.extend_from_slice(&rest[..at]);
                out.extend_from_slice(b"\r\n ");
                rest = &rest[at..];
                room = MAX_LINE - 1;
            }
        }
        out.extend_from_slice(rest);
        if ended.is_some() {
            out.extend_from_slice(b"\r\n");
        }
    }
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// One piece of a header value.
enum Piece {
    Raw(Vec<u8>),
    Blank(Vec<u8>),
    /// Text to write as encoded words.
    Text(Vec<u8>),
}

const ADDRESS_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "sender",
    "resent-from",
    "resent-to",
    "resent-cc",
    "resent-bcc",
    "resent-sender",
    "resent-reply-to",
    "disposition-notification-to",
    "mail-followup-to",
];
/// Headers read by programs, where an encoded word would not be decoded.
const MACHINE_HEADERS: &[&str] = &[
    "received",
    "return-path",
    "delivered-to",
    "message-id",
    "in-reply-to",
    "references",
    "date",
    "mime-version",
    "content-transfer-encoding",
    "content-id",
    "dkim-signature",
    "authentication-results",
    "arc-seal",
    "arc-message-signature",
    "arc-authentication-results",
];

fn encode_field(field: &[u8]) -> Vec<u8> {
    let Some(colon) = field.iter().position(|byte| *byte == b':') else {
        return ascii_only(field);
    };
    let name = String::from_utf8_lossy(&field[..colon])
        .trim()
        .to_ascii_lowercase();
    let value = &field[colon + 1..];
    let (value, line_end) = value
        .strip_suffix(b"\r\n")
        .map_or((value, &b""[..]), |value| (value, &b"\r\n"[..]));
    let charset = if std::str::from_utf8(value).is_ok() {
        "UTF-8"
    } else {
        "windows-1252"
    };
    let mut out = ascii_only(&field[..=colon]);
    if MACHINE_HEADERS.contains(&name.as_str()) {
        out.extend(ascii_only(value));
    } else if matches!(name.as_str(), "content-type" | "content-disposition") {
        encode_parameters(value, charset, &mut out);
    } else if ADDRESS_HEADERS.contains(&name.as_str()) {
        write_pieces(address_pieces(value), charset, &mut out);
    } else {
        write_pieces(text_pieces(value), charset, &mut out);
    }
    out.extend_from_slice(line_end);
    out
}

fn ascii_only(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| if byte.is_ascii() { *byte } else { b'?' })
        .collect()
}

/// Up to the first byte `stop` matches.
fn take(bytes: &[u8], stop: impl Fn(u8) -> bool) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| stop(*byte))
        .unwrap_or(bytes.len());
    &bytes[..end]
}

fn text_pieces(value: &[u8]) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut rest = value;
    while let Some(first) = rest.first() {
        let blank = first.is_ascii_whitespace();
        let run = take(rest, |byte| byte.is_ascii_whitespace() != blank);
        rest = &rest[run.len()..];
        pieces.push(if blank {
            Piece::Blank(run.to_vec())
        } else if run.is_ascii() {
            Piece::Raw(run.to_vec())
        } else {
            Piece::Text(run.to_vec())
        });
    }
    pieces
}

/// Display names and comments are text; addresses stay as they are (one with
/// 8-bit characters needs SMTPUTF8 whatever the headers look like).
fn address_pieces(value: &[u8]) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut rest = value;
    while let Some(first) = rest.first() {
        let used = match first {
            b'"' => {
                let (text, used) = delimited(rest);
                let raw = &rest[..used];
                pieces.push(if raw.is_ascii() || rest.get(used) == Some(&b'@') {
                    Piece::Raw(raw.to_vec())
                } else {
                    Piece::Text(text)
                });
                used
            }
            b'(' => {
                let (text, used) = delimited(rest);
                if rest[..used].is_ascii() {
                    pieces.push(Piece::Raw(rest[..used].to_vec()));
                } else {
                    pieces.push(Piece::Raw(b"(".to_vec()));
                    pieces.push(Piece::Text(text));
                    pieces.push(Piece::Raw(b")".to_vec()));
                }
                used
            }
            b'<' => {
                let used = take(rest, |byte| byte == b'>').len() + 1;
                let used = used.min(rest.len());
                pieces.push(Piece::Raw(rest[..used].to_vec()));
                used
            }
            byte if byte.is_ascii_whitespace() => {
                let run = take(rest, |byte| !byte.is_ascii_whitespace());
                pieces.push(Piece::Blank(run.to_vec()));
                run.len()
            }
            b',' | b';' | b':' => {
                pieces.push(Piece::Raw(vec![*first]));
                1
            }
            _ => {
                let run = take(rest, |byte| {
                    byte.is_ascii_whitespace()
                        || matches!(byte, b'"' | b'(' | b'<' | b',' | b';' | b':')
                });
                pieces.push(if run.is_ascii() || run.contains(&b'@') {
                    Piece::Raw(run.to_vec())
                } else {
                    Piece::Text(run.to_vec())
                });
                run.len()
            }
        };
        rest = &rest[used..];
    }
    pieces
}

/// The text of the quoted string or (nested) comment `bytes` starts with,
/// and how many bytes it takes up.
fn delimited(bytes: &[u8]) -> (Vec<u8>, usize) {
    let comment = bytes[0] == b'(';
    let mut text = Vec::new();
    let mut depth = 1;
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if index + 1 < bytes.len() => {
                index += 1;
                text.push(bytes[index]);
            }
            b'"' if !comment => return (text, index + 1),
            b')' if comment && depth == 1 => return (text, index + 1),
            byte => {
                match byte {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                text.push(byte);
            }
        }
        index += 1;
    }
    (text, bytes.len())
}

fn write_pieces(pieces: Vec<Piece>, charset: &str, out: &mut Vec<u8>) {
    // White space between two encoded words is dropped when they are
    // decoded, so what separates two texts is encoded with them.
    let mut pending: Option<Vec<u8>> = None;
    let mut blank: Option<Vec<u8>> = None;
    for piece in pieces {
        match piece {
            Piece::Text(text) => {
                let mut joined = match pending.take() {
                    Some(mut before) => {
                        if blank.take().is_some() {
                            before.push(b' ');
                        }
                        before
                    }
                    None => {
                        out.extend(blank.take().unwrap_or_default());
                        Vec::new()
                    }
                };
                joined.extend(text);
                pending = Some(joined);
            }
            Piece::Blank(run) => blank = Some(run),
            Piece::Raw(raw) => {
                if let Some(text) = pending.take() {
                    write_words(&text, charset, out);
                    // `"Name"<address>` needs the space an encoded word asks for.
                    if blank.is_none() && raw.first() == Some(&b'<') {
                        out.push(b' ');
                    }
                }
                out.extend(blank.take().unwrap_or_default());
                out.extend(raw);
            }
        }
    }
    if let Some(text) = pending {
        write_words(&text, charset, out);
    }
    out.extend(blank.unwrap_or_default());
}

/// RFC 2047 encoded words of at most 75 characters, folded between.
fn write_words(text: &[u8], charset: &str, out: &mut Vec<u8>) {
    let text: Vec<u8> = text
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    let mut rest = text.as_slice();
    let mut first = true;
    while !rest.is_empty() {
        let mut at = rest.len().min(39);
        while charset == "UTF-8" && at < rest.len() && at > 36 && rest[at] & 0xc0 == 0x80 {
            at -= 1;
        }
        if !first {
            out.extend_from_slice(b"\r\n ");
        }
        first = false;
        let word = base64::engine::general_purpose::STANDARD.encode(&rest[..at]);
        out.extend_from_slice(format!("=?{charset}?B?{word}?=").as_bytes());
        rest = &rest[at..];
    }
}

/// `name="é"` in a MIME header becomes `name*=UTF-8''%C3%A9` (RFC 2231).
fn encode_parameters(value: &[u8], charset: &str, out: &mut Vec<u8>) {
    let mut rest = value;
    while !rest.is_empty() {
        let mut quoted = false;
        let mut escaped = false;
        let end = rest
            .iter()
            .position(|byte| {
                if escaped {
                    escaped = false;
                } else if quoted && *byte == b'\\' {
                    escaped = true;
                } else if *byte == b'"' {
                    quoted = !quoted;
                }
                !quoted && *byte == b';'
            })
            .map_or(rest.len(), |at| at + 1);
        let (parameter, after) = rest.split_at(end);
        rest = after;
        let separator = parameter.ends_with(b";");
        let body = parameter.strip_suffix(b";").unwrap_or(parameter);
        let equals = body.iter().position(|byte| *byte == b'=');
        match equals {
            Some(equals)
                if !body.is_ascii()
                    && body[..equals].is_ascii()
                    && !body[..equals].trim_ascii_end().ends_with(b"*") =>
            {
                let text = body[equals + 1..].trim_ascii();
                let text = if text.first() == Some(&b'"') {
                    delimited(text).0
                } else {
                    text.to_vec()
                };
                out.extend_from_slice(body[..equals].trim_ascii_end());
                out.extend_from_slice(format!("*={charset}''").as_bytes());
                for byte in text {
                    if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
                        out.push(byte);
                    } else {
                        out.extend_from_slice(format!("%{byte:02X}").as_bytes());
                    }
                }
            }
            _ => out.extend(ascii_only(body)),
        }
        if separator {
            out.push(b';');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime;

    fn relayed(message: &[u8]) -> String {
        let out = for_next_hop(message, false).into_owned();
        let longest = longest_line(&out).expect("CRLF lines");
        assert!(longest <= MAX_LINE, "a line of {longest}");
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn names_of_fields_end_at_the_colon() {
        for (message, usual) in [
            (
                "A : b\r\nC \t:d\r\n e : f\r\n\r\nG : h\r\n",
                "A: b\r\nC:d\r\n e : f\r\n\r\nG : h\r\n",
            ),
            ("A : b", "A: b"),
        ] {
            let out = with_usual_names(message.as_bytes());
            assert_eq!(String::from_utf8_lossy(&out), usual);
        }
        for message in [
            "",
            "\r\nA : b\r\n",
            "A: b : c\r\n",
            "no field\r\n",
            // Not names.
            " : b\r\n",
            "a b : c\r\n",
            "\u{e9} : c\r\n",
            " A : c\r\n",
            "a\rb : c\r\n",
            "A\r\n : b\r\n",
            "A \r\n\t: b\r\n",
        ] {
            let out = with_usual_names(message.as_bytes());
            assert!(matches!(out, Cow::Borrowed(_)), "{message:?}");
        }
    }

    #[test]
    fn valid_mail_is_not_touched() {
        for message in [
            &b"Subject: hi\r\n\r\nbody\r\n"[..],
            "Subject: hi\r\n\r\n8-bit body: \u{e9}\r\n".as_bytes(),
            // BINARYMIME: not lines, so there is nothing to break.
            &[b"A: b\r\n\r\n\0".as_slice(), &[b'x'; 3000]].concat(),
            b"",
        ] {
            assert!(matches!(for_next_hop(message, false), Cow::Borrowed(_)));
        }
        let utf8 = "Subject: \u{e9}\r\n\r\n".as_bytes();
        assert!(matches!(for_next_hop(utf8, true), Cow::Borrowed(_)));
    }

    #[test]
    fn eight_bit_headers_become_encoded_words_that_read_the_same() {
        let message = "Subject: R\u{e9}sum\u{e9} \u{e9}t\u{e9} for you\r\n\
             From: \"Jos\u{e9} \\\"P\\\" L\u{f3}pez\"<jose@a.test>, plain@b.test, S\u{f8}ren \u{c5}s <s@c.test> (\u{e6} x)\r\n\
             Received: from h\u{e9} by x\r\n\
             Content-Disposition: attachment; filename=\"\u{e9}; 1.pdf\"; size=3\r\n\r\nbody\r\n";
        let out = relayed(message.as_bytes());
        assert!(out.is_ascii(), "{out}");
        let decoded = mime::decode_rfc2047_words(&out);
        assert!(
            decoded.contains("Subject: R\u{e9}sum\u{e9} \u{e9}t\u{e9} for you\r\n"),
            "{decoded}"
        );
        assert!(
            decoded.contains(
                "From: Jos\u{e9} \"P\" L\u{f3}pez <jose@a.test>, plain@b.test, S\u{f8}ren \u{c5}s <s@c.test> (\u{e6} x)\r\n"
            ),
            "{decoded}"
        );
        assert!(
            out.contains("filename*=UTF-8''%C3%A9%3B%201.pdf; size=3\r\n"),
            "{out}"
        );
        assert!(out.ends_with("\r\n\r\nbody\r\n"));
    }

    #[test]
    fn headers_that_are_not_utf8_are_labelled_windows_1252() {
        let out = relayed(b"Subject: caf\xe9\r\n\r\nbody\r\n");
        assert_eq!(
            mime::decode_rfc2047_words(&out),
            "Subject: caf\u{e9}\r\n\r\nbody\r\n"
        );
        assert!(out.contains("=?windows-1252?B?"), "{out}");
    }

    #[test]
    fn long_encoded_text_is_split_into_short_words() {
        let subject = "\u{e6}\u{f8}\u{e5}".repeat(100);
        let out = relayed(format!("Subject: {subject}\r\n\r\n").as_bytes());
        assert!(out.split("\r\n").all(|line| line.len() <= 84), "{out}");
        assert_eq!(
            mime::decode_rfc2047_words(&out).trim_end(),
            format!("Subject: {subject}")
        );
    }

    #[test]
    fn long_lines_are_broken() {
        // Headers fold at white space; nothing is added.
        let words = "word ".repeat(500);
        let out = relayed(format!("X-Long: {words}end\r\n\r\nbody\r\n").as_bytes());
        assert_eq!(
            out.replace("\r\n ", " "),
            format!("X-Long: {words}end\r\n\r\nbody\r\n")
        );
        // Without white space, and in the body, a break and a space go in.
        let run = "\u{e9}".repeat(1500);
        let out = relayed(format!("X: {}\r\n\r\n{run}\r\nlast", "x".repeat(2500)).as_bytes());
        assert!(out.starts_with("X:"), "{out}");
        assert!(out.ends_with("\r\nlast"));
        let body = &out[header_len(out.as_bytes())..];
        assert_eq!(body.replace("\r\n ", ""), format!("{run}\r\nlast"));
    }

    #[test]
    fn malformed_headers_never_panic() {
        for value in [
            "\"\u{e9}",
            "(\u{e9}",
            "<\u{e9}",
            "\\\u{e9}\\",
            "\u{e9}@x",
            "=\u{e9};",
            ";;\u{e9}=\"",
        ] {
            for name in ["From", "Content-Type", "Subject", "Received"] {
                relayed(format!("{name}:{value}\r\n\r\n").as_bytes());
                relayed(format!("{name}:{value}").as_bytes());
            }
        }
        relayed("no colon \u{e9}\r\n\r\n".as_bytes());
    }
}
