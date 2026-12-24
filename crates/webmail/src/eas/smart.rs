//! SmartReply and SmartForward (MS-ASCMD 2.2.1.19 and 2.2.1.18): a device
//! sends what the user wrote and names the original, which the server adds
//! unless the device already did (ReplaceMime).
//!
//! A reply gets the original quoted below the new text, in the text and
//! HTML bodies it has. A forward gets the original attached whole, so that
//! its attachments, layout and headers all go along. Both edit the bytes of
//! the device's message in place: headers and parts that have nothing to do
//! with it stay as the device wrote them.

use base64::Engine;
use rmail_common::compose::quoted_printable;
use rmail_common::compose_html::{self, DataImages};
use rmail_common::jmap::mime::{self as parts, BodyPart};
use rmail_common::mime;

use super::oof::html_of;
use crate::outgoing::{fields, is_field, with_crlf, without_private};

/// The most of an original that is quoted; the rest is cut off, as the
/// message it is in has a size limit too.
const MAX_QUOTE_BYTES: usize = 512 * 1024;

/// How many messages within messages are looked into.
const MAX_NESTED: usize = 8;

/// What is quoted of a message.
struct Quote {
    intro: String,
    text: String,
    html: String,
}

impl Quote {
    fn of(original: &[u8]) -> Quote {
        let parsed = mime::parse_message(original);
        let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let intro = match (one_line(&parsed.date), one_line(&parsed.from)) {
            (date, from) if date.is_empty() => format!("{from} wrote:"),
            (date, from) => format!("On {date}, {from} wrote:"),
        };
        let mut text = parsed.text_body.replace("\r\n", "\n");
        if text.len() > MAX_QUOTE_BYTES {
            let end = (0..=MAX_QUOTE_BYTES)
                .rev()
                .find(|end| text.is_char_boundary(*end))
                .unwrap_or(0);
            text.truncate(end);
            text.push_str("\n[...]");
        }
        let html = parsed
            .html_body
            .filter(|html| html.len() <= MAX_QUOTE_BYTES)
            .map(|html| {
                compose_html::clean(
                    &html,
                    compose_html::Options {
                        // As the original has them: the user saw it with them.
                        remote_images: true,
                        data_images: DataImages::Drop,
                    },
                )
                .html
            })
            .unwrap_or_else(|| html_of(&text));
        Quote { intro, text, html }
    }

    fn below_text(&self, written: &str) -> String {
        let mut out = written.trim_end().to_string();
        out.push_str("\n\n");
        out.push_str(&self.intro);
        for line in self.text.trim_end().split('\n') {
            out.push('\n');
            out.push_str(if line.starts_with('>') { ">" } else { "> " });
            out.push_str(line);
        }
        out.push('\n');
        out
    }

    fn below_html(&self, written: &str) -> String {
        let quote = format!(
            "<br>\n<div>{}</div>\n<blockquote type=\"cite\">{}</blockquote>\n",
            html_of(&self.intro),
            self.html
        );
        // Inside the body of a whole document.
        let lower = written.to_ascii_lowercase();
        let at = lower
            .rfind("</body")
            .or_else(|| lower.rfind("</html"))
            .unwrap_or(written.len());
        format!("{}{quote}{}", &written[..at], &written[at..])
    }
}

/// A part without parts of its own, and where its header is.
struct Leaf<'a> {
    header: std::ops::Range<usize>,
    part: &'a BodyPart,
}

/// The leaves of `part` in order. `enter` says whether to look at a
/// multipart's child of that index.
fn leaves<'a>(
    message: &[u8],
    part: &'a BodyPart,
    header_at: usize,
    enter: &dyn Fn(&BodyPart, usize) -> bool,
    out: &mut Vec<Leaf<'a>>,
) {
    if !part.is_multipart() {
        out.push(Leaf {
            header: header_at..part.body.start,
            part,
        });
        return;
    }
    let mut from = part.body.start;
    for (index, child) in part.sub_parts.iter().enumerate() {
        // Its header begins after the boundary line above it.
        let Some(gap) = message.get(from..child.body.start) else {
            return;
        };
        let mut at = from;
        let mut begins = None;
        for line in gap.split_inclusive(|byte| *byte == b'\n') {
            at += line.len();
            if line.starts_with(b"--") {
                begins = Some(at);
            }
        }
        from = child.body.end;
        if let Some(begins) = begins.filter(|_| enter(part, index)) {
            leaves(message, child, begins, enter, out);
        }
    }
}

/// `message` with new content for some of its parts: `write` gives header
/// lines and a body, and header fields named in `drop` go.
fn rewrite(
    message: &[u8],
    leaves: &[Leaf<'_>],
    drop: &[&str],
    write: &dyn Fn(&BodyPart) -> (String, Vec<u8>),
) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len());
    let mut at = 0;
    for Leaf { header, part } in leaves {
        if header.start < at || header.end > part.body.end || part.body.end > message.len() {
            continue;
        }
        out.extend_from_slice(&message[at..header.start]);
        for field in fields(&message[header.clone()]).0 {
            if !drop.iter().any(|name| is_field(field, name)) {
                push_field(&mut out, field);
            }
        }
        let (lines, body) = write(part);
        out.extend_from_slice(lines.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body);
        at = part.body.end;
    }
    out.extend_from_slice(&message[at..]);
    out
}

/// A header field with a line end, which the last one may lack.
fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(field);
    if !field.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
}

/// The device's reply with the original quoted below it, or attached when
/// there is no text to put it below (a signed reply, say).
pub(super) fn reply(message: &[u8], original: &[u8]) -> Vec<u8> {
    let root = parts::parse(message);
    // What the user wrote is the message itself, each version of an
    // alternative, or the first part of a message with attachments. The
    // text of a signed or encrypted message is not to be edited.
    let mut found = Vec::new();
    let enter = |parent: &BodyPart, index: usize| match parent.content_type.as_str() {
        "multipart/alternative" => true,
        "multipart/mixed" | "multipart/related" => index == 0,
        _ => false,
    };
    leaves(message, &root, 0, &enter, &mut found);
    found.retain(|leaf| {
        matches!(leaf.part.content_type.as_str(), "text/plain" | "text/html")
            && leaf.part.disposition.as_deref() != Some("attachment")
    });
    if found.is_empty() {
        return forward(message, original);
    }
    let quote = Quote::of(original);
    let single = !root.is_multipart();
    let mut drop = vec!["Content-Type", "Content-Transfer-Encoding"];
    if single {
        drop.push("MIME-Version");
    }
    with_crlf(&rewrite(message, &found, &drop, &|part| {
        let written = part.text(message);
        let text = if part.content_type == "text/html" {
            quote.below_html(&written)
        } else {
            quote.below_text(&written)
        };
        (
            format!(
                "{}Content-Type: {}; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n",
                if single { "MIME-Version: 1.0\r\n" } else { "" },
                part.content_type
            ),
            quoted_printable(&text).into_bytes(),
        )
    }))
}

/// A stored message as text, for a device that asks for the message
/// itself. ActiveSync sends it as a string, so parts that hold other bytes
/// than UTF-8 text are written in base64.
pub(super) fn as_text(message: &[u8]) -> String {
    as_text_at(message, 0)
}

fn as_text_at(message: &[u8], depth: usize) -> String {
    match std::str::from_utf8(message) {
        Ok(text) if !text.contains('\0') => return text.to_string(),
        _ => {}
    }
    if depth > MAX_NESTED {
        return String::from_utf8_lossy(message).replace('\0', "");
    }
    let root = parts::parse(message);
    let mut found = Vec::new();
    leaves(message, &root, 0, &|_, _| true, &mut found);
    found.retain(|leaf| {
        message
            .get(leaf.part.body.clone())
            .is_some_and(|body| !body.is_ascii() || body.contains(&0))
    });
    let out = rewrite(message, &found, &["Content-Transfer-Encoding"], &|part| {
        if part.content_type == "message/rfc822" {
            // Not to be encoded as a whole (RFC 2046 5.2.1).
            return (
                "Content-Transfer-Encoding: 8bit\r\n".to_string(),
                as_text_at(&part.decoded(message), depth + 1).into_bytes(),
            );
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(part.decoded(message));
        let mut lines = Vec::with_capacity(encoded.len() + encoded.len() / 38);
        for line in encoded.as_bytes().chunks(76) {
            lines.extend_from_slice(line);
            lines.extend_from_slice(b"\r\n");
        }
        ("Content-Transfer-Encoding: base64\r\n".to_string(), lines)
    });
    // Headers may hold raw bytes too, in no charset anyone knows.
    String::from_utf8_lossy(&out).replace('\0', "")
}

/// The device's message with the original attached, but for whom it was
/// secretly sent to: that is for its sender alone.
pub(super) fn forward(message: &[u8], original: &[u8]) -> Vec<u8> {
    let original = &without_private(original)[..];
    let (all, rest) = fields(message);
    let (entity, top): (Vec<&[u8]>, Vec<&[u8]>) = all
        .into_iter()
        .filter(|field| !is_field(field, "MIME-Version"))
        .partition(|field| {
            field
                .get(..8)
                .is_some_and(|start| start.eq_ignore_ascii_case(b"content-"))
        });
    let encoding = |eight_bit: bool| {
        if eight_bit {
            "Content-Transfer-Encoding: 8bit\r\n"
        } else {
            ""
        }
    };
    let boundary = format!("=_rmail_eas_{:016x}", rand::random::<u64>());
    let mut out = Vec::with_capacity(message.len() + original.len() + 1024);
    top.iter().for_each(|field| push_field(&mut out, field));
    out.extend_from_slice(
        format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n{}\r\n--{boundary}\r\n",
            encoding(!message.is_ascii() || !original.is_ascii())
        )
        .as_bytes(),
    );
    entity.iter().for_each(|field| push_field(&mut out, field));
    if !entity.iter().any(|field| is_field(field, "Content-Type")) {
        out.extend_from_slice(b"Content-Type: text/plain; charset=utf-8\r\n");
    }
    // The rest of the message begins with its empty line.
    out.extend_from_slice(if rest.is_empty() { b"\r\n" } else { rest });
    out.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"forwarded.eml\"\r\n{}\r\n",
            encoding(!original.is_ascii())
        )
        .as_bytes(),
    );
    out.extend_from_slice(original);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    with_crlf(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &[u8] = b"From: Ann <ann@remote.test>\r\nDate: Tue, 13 Jan 2026 09:00:00 +0100\r\nSubject: Lunch\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nR\xF8dgr\xF8d?\r\n> yes\r\n";

    #[test]
    fn a_reply_quotes_the_original_in_each_version_of_the_text() {
        let message = b"From: me@example.test\r\nTo: ann@remote.test\r\nSubject: Re: Lunch\r\nX-Odd: \xF8\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=out\r\n\r\npreamble\r\n--out\r\nContent-Type: multipart/alternative; boundary=in\r\n\r\n--in\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nJa tak \xC3\xA6\r\n--in\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nPGh0bWw+PGJvZHk+SmEgdGFrPC9ib2R5PjwvaHRtbD4=\r\n--in--\r\n--out\r\nContent-Type: text/plain; name=a.txt\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\nunt\xFFouched\r\n--out--\r\n";
        let out = reply(message, ORIGINAL);
        assert!(
            out.starts_with(b"From: me@example.test\r\nTo: ann@remote.test\r\nSubject: Re: Lunch\r\nX-Odd: \xF8\r\n"),
            "the headers stay as they were"
        );
        assert!(out.windows(10).any(|w| w == b"unt\xFFouched"));
        let root = parts::parse(&out);
        assert_eq!(root.sub_parts.len(), 2);
        let versions = &root.sub_parts[0].sub_parts;
        assert_eq!(versions.len(), 2);
        assert_eq!(
            versions[0].text(&out).replace("\r\n", "\n").trim_end(),
            "Ja tak \u{e6}\n\nOn Tue, 13 Jan 2026 09:00:00 +0100, Ann <ann@remote.test> wrote:\n> R\u{f8}dgr\u{f8}d?\n>> yes"
        );
        let html = versions[1].text(&out).replace("\r\n", "\n");
        assert!(
            html.starts_with("<html><body>Ja tak<br>")
                && html.contains("Ann &lt;ann@remote.test&gt; wrote:")
                && html.contains("<blockquote type=\"cite\">R\u{f8}dgr\u{f8}d?<br>")
                && html.trim_end().ends_with("</blockquote>\n</body></html>"),
            "{html}"
        );
    }

    #[test]
    fn a_plain_reply_may_be_a_header_and_text_only() {
        for message in [
            &b"To: ann@remote.test\nSubject: Re: Lunch\n\nSure"[..],
            b"To: ann@remote.test\r\nSubject: Re: Lunch",
        ] {
            let out = reply(message, ORIGINAL);
            let root = parts::parse(&out);
            assert_eq!(root.content_type, "text/plain");
            assert!(root.text(&out).contains("> R\u{f8}dgr\u{f8}d?"));
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text.matches("MIME-Version").count(), 1);
            assert!(text.starts_with("To: ann@remote.test\r\nSubject: Re: Lunch\r\nMIME-Version"));
        }
        // A signature covers the text: it is left alone.
        let signed = b"To: ann@remote.test\r\nContent-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nSigned\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\nxx\r\n--s--\r\n";
        let out = reply(signed, ORIGINAL);
        let root = parts::parse(&out);
        assert_eq!(root.content_type, "multipart/mixed");
        assert_eq!(root.sub_parts[0].content_type, "multipart/signed");
        assert_eq!(root.sub_parts[1].content_type, "message/rfc822");
    }

    #[test]
    fn a_forward_carries_the_original_byte_for_byte() {
        let message = b"To: bob@remote.test\r\nSubject: Fwd\r\nContent-Type: text/plain;\r\n charset=iso-8859-1\r\n\r\nSe her: \xE6\r\n";
        let out = forward(message, ORIGINAL);
        assert!(out.windows(ORIGINAL.len()).any(|w| w == ORIGINAL));
        let root = parts::parse(&out);
        assert_eq!(root.sub_parts.len(), 2);
        assert_eq!(root.sub_parts[0].text(&out).trim_end(), "Se her: \u{e6}");
        assert_eq!(root.sub_parts[1].encoding, "8bit");
        assert_eq!(root.encoding, "8bit");
    }

    #[test]
    fn a_message_in_another_charset_becomes_text_without_loss() {
        assert_eq!(as_text("a \u{e6}\r\n".as_bytes()), "a \u{e6}\r\n");
        let message = [
            &b"Subject: K\xF8b\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nR\xF8d\r\n--x\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--x\r\nContent-Type: message/rfc822\r\n\r\n"[..],
            ORIGINAL,
            b"\r\n--x--\r\n",
        ]
        .concat();
        let text = as_text(&message);
        let root = parts::parse(text.as_bytes());
        assert_eq!(root.sub_parts.len(), 3);
        assert_eq!(
            root.sub_parts[0].text(text.as_bytes()).trim_end(),
            "R\u{f8}d"
        );
        assert!(text.contains("\r\nAAEC\r\n--x"), "{text}");
        let inner = root.sub_parts[2].decoded(text.as_bytes());
        let inner_root = parts::parse(&inner);
        assert!(inner_root.text(&inner).starts_with("R\u{f8}dgr\u{f8}d?"));
    }

    #[test]
    fn odd_messages_do_not_break_it() {
        for message in [
            &b""[..],
            b"\r\n",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n--x\r\n--x--",
            b"Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n</BODY>\xFF\r\n--x",
            b": \r\n \r\n\r\n\xFF",
        ] {
            for original in [&b""[..], b"\xFF\r\n\r\n\xFF", ORIGINAL] {
                assert!(!reply(message, original).is_empty());
                assert!(!forward(message, original).is_empty());
            }
            as_text(message);
        }
        let nested = [
            &b"Content-Type: message/rfc822\r\n\r\n".repeat(5000)[..],
            b"\xFF",
        ]
        .concat();
        assert!(as_text(&nested).ends_with('\u{fffd}'));
        for message in [&b"\xFF"[..], b"\0"] {
            as_text(message);
        }
        let long = format!("Subject: x\r\n\r\n{}", "\u{e6}".repeat(MAX_QUOTE_BYTES));
        assert!(reply(b"\r\nhi", long.as_bytes()).len() < 8 * MAX_QUOTE_BYTES);
    }

    #[test]
    fn who_got_the_original_secretly_is_not_forwarded() {
        let original = [
            &b"Bcc: hidden@remote.test,\r\n other@remote.test\r\nResent-Bcc: third@remote.test\r\nX-Rmail-Draft-Protection: encrypt;\r\n pgp\r\n"
                [..],
            ORIGINAL,
        ]
        .concat();
        // A signed reply has its original attached too.
        let signed = b"To: ann@remote.test\r\nContent-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nSigned\r\n--s--\r\n";
        for out in [
            forward(b"To: bob@remote.test\r\n\r\nSee\r\n", &original),
            reply(signed, &original),
        ] {
            let root = parts::parse(&out);
            assert_eq!(
                root.sub_parts[1].decoded(&out).trim_ascii(),
                ORIGINAL.trim_ascii()
            );
            let text = String::from_utf8_lossy(&out);
            for hidden in ["hidden@", "other@", "third@"] {
                assert!(!text.contains(hidden), "{text}");
            }
        }
    }
}
