//! What a signature on a message covers, and what else the message holds.
//!
//! A signature says something about the signed part alone, so that part is
//! the message: it is what is shown, listed, answered and forwarded. Parts
//! beside it, which anybody on the way can add, are only ever shown apart.
//! Whether the signature is any good is found out in the browser, which
//! compares the bytes it has checked with the ones shown from here by their
//! digest: of two programs that read a message, one may read it differently.

use std::borrow::Cow;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::mime::{
    self, Attachment, attachment_data, parse_headers, parse_message, split_head, split_multipart,
};
use crate::mime_section::header_fields;

/// Signatures around one another that are taken off. The browser opens as
/// many (`MAX_LAYERS` in `crypto/mime.ts`).
const MAX_LAYERS: usize = 4;
/// Parts beside the signed one that are shown, and how much of their text.
const MAX_BESIDE: usize = 20;
const MAX_BESIDE_TEXT: usize = 64 * 1024;
/// Attachments of the part `n` beside the signed one are numbered from
/// `(n + 1) * BESIDE` on, so that they never pass for the message's own.
const BESIDE: usize = 1 << 30;

const CLEARTEXT_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";

/// A message without the signatures around its content.
pub struct Unsealed<'a> {
    /// The header of the message with the signed content for a body, or the
    /// message as it is when it is not signed.
    pub message: Cow<'a, [u8]>,
    /// The SHA-256 of the signed content, in hexadecimal digits.
    pub digest: Option<String>,
    /// The text of an OpenPGP signature in the text, that `message` has only
    /// the signed lines of.
    pub block: Option<String>,
    /// The parts that no signature covers, from the outside in.
    beside: Vec<Vec<u8>>,
}

/// What stands beside the signed content, as it is shown.
#[derive(Serialize)]
pub struct Beside {
    pub text: String,
    pub attachments: Vec<Attachment>,
}

impl Unsealed<'_> {
    pub fn beside(&self) -> Option<Beside> {
        let mut texts = Vec::new();
        let mut attachments = Vec::new();
        let mut room = MAX_BESIDE_TEXT;
        for (number, part) in self.beside.iter().take(MAX_BESIDE).enumerate() {
            let parsed = parse_message(part);
            let text: String = parsed.text_body.chars().take(room).collect();
            room -= text.chars().count();
            texts.push(text);
            let images = parsed.inline_images.into_iter().map(|image| image.part);
            attachments.extend(
                parsed
                    .attachments
                    .into_iter()
                    .chain(images)
                    .map(|attachment| Attachment {
                        index: attachment.index + (number + 1) * BESIDE,
                        ..attachment
                    }),
            );
        }
        texts.retain(|text| !text.trim().is_empty());
        (!texts.is_empty() || !attachments.is_empty()).then(|| Beside {
            text: texts.join("\n\n"),
            attachments,
        })
    }

    /// The decoded attachment `index`, of the message or of what is beside it.
    pub fn attachment(&self, index: usize) -> Option<(Attachment, Vec<u8>)> {
        match (index / BESIDE).checked_sub(1) {
            None => attachment_data(&self.message, index),
            Some(number) => attachment_data(self.beside.get(number)?, index % BESIDE),
        }
    }
}

/// Take the signatures off `bytes`. An encrypted message stays as it is, and
/// so does one that is not built as signed mail has to be: that is then
/// nothing that a signature is found good for either.
pub fn unseal(bytes: &[u8]) -> Unsealed<'_> {
    let mut content: Option<Vec<u8>> = None;
    let mut beside = Vec::new();
    if mime::protection(bytes) == Some("pgp-inline-signed") {
        return unseal_text(bytes);
    }
    for _ in 0..MAX_LAYERS {
        let Some((inner, extra)) = peel(content.as_deref().unwrap_or(bytes)) else {
            break;
        };
        content = Some(inner);
        beside.extend(extra);
    }
    match content {
        Some(content) => Unsealed {
            digest: Some(
                Sha256::digest(&content)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ),
            message: Cow::Owned(with_content(bytes, &content)),
            block: None,
            beside,
        },
        None => Unsealed {
            message: Cow::Borrowed(bytes),
            digest: None,
            block: None,
            beside,
        },
    }
}

/// The header of `message` without what it says about its body, and `content`
/// with what that says about itself.
fn with_content(message: &[u8], content: &[u8]) -> Vec<u8> {
    let (head, _) = split_head(message);
    let mut out = Vec::with_capacity(head.len() + content.len() + 32);
    for field in header_fields(head) {
        let name = field.name.to_ascii_lowercase();
        if name.starts_with(b"content-") || name == b"mime-version" {
            continue;
        }
        out.extend_from_slice(field.raw);
        if !field.raw.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
    }
    // Also so that no line of the content continues one of the header's.
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(content);
    out
}

/// The content of the outermost signature, and the parts beside it.
fn peel(entity: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let kind = mime::protection(entity)?;
    let (head, body) = split_head(entity);
    let headers = parse_headers(head);
    match kind {
        "pgp-signed" | "smime-signed" => {
            let boundary = mime::header_params(headers.get("content-type")?).remove("boundary")?;
            let mut parts = split_multipart(body, boundary.as_bytes()).into_iter();
            let (signed, signature) = (parts.next()?, parts.next()?);
            let headers = parse_headers(split_head(signature).0);
            let of = headers.get("content-type")?.split(';').next()?;
            let of = match of.trim().to_ascii_lowercase().as_str() {
                "application/pgp-signature" => "pgp-signed",
                "application/pkcs7-signature" | "application/x-pkcs7-signature" => "smime-signed",
                _ => return None,
            };
            (of == kind).then(|| (signed.to_vec(), parts.map(<[u8]>::to_vec).collect()))
        }
        "smime-opaque" => Some((cms_content(&opaque_data(entity))?, Vec::new())),
        _ => None,
    }
}

/// The CMS data that is the body of `entity`. What follows the end of base64
/// is not part of it.
pub(crate) fn opaque_data(entity: &[u8]) -> Vec<u8> {
    let (head, body) = split_head(entity);
    let headers = parse_headers(head);
    let encoding = headers
        .get("content-transfer-encoding")
        .map(|value| value.trim().to_ascii_lowercase());
    if encoding.as_deref() != Some("base64") {
        return body.to_vec();
    }
    let mut digits: Vec<u8> = body
        .iter()
        .copied()
        .take_while(|&b| b != b'=')
        .filter(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        .collect();
    if digits.len() % 4 == 1 {
        digits.pop();
    }
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
    .decode(digits)
    .unwrap_or_default()
}

/// Lines with an OpenPGP signature under them (RFC 9580, section 7) in a
/// message of text.
fn unseal_text(bytes: &[u8]) -> Unsealed<'_> {
    let whole = parse_message(bytes).text_body;
    let found = whole.find(CLEARTEXT_BEGIN).and_then(|start| {
        let end = start + whole[start..].find(SIGNATURE_END)? + SIGNATURE_END.len();
        let block = &whole[start..end];
        Some((start, end, block, cleartext(block)?))
    });
    let Some((start, end, block, signed)) = found else {
        return Unsealed {
            message: Cow::Borrowed(bytes),
            digest: None,
            block: None,
            beside: Vec::new(),
        };
    };
    let text = |text: &str| {
        let mut out =
            b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
                .to_vec();
        out.extend_from_slice(text.as_bytes());
        out
    };
    Unsealed {
        digest: None,
        block: Some(block.to_string()),
        beside: [&whole[..start], &whole[end..]]
            .into_iter()
            .filter(|rest| !rest.trim().is_empty())
            .map(text)
            .collect(),
        message: Cow::Owned(with_content(bytes, &text(&signed))),
    }
}

/// The lines that are signed in a block, without the dashes put in front of
/// some and the white space at their ends, which is not signed.
fn cleartext(block: &str) -> Option<String> {
    let mut lines = block.lines();
    lines.next()?;
    // Up to an empty line it says which digest was used.
    lines.find(|line| line.trim().is_empty())?;
    let mut out = Vec::new();
    for line in lines {
        if line.starts_with(SIGNATURE_BEGIN) {
            return Some(out.join("\n"));
        }
        let line = line.strip_prefix("- ").unwrap_or(line);
        out.push(line.trim_end_matches([' ', '\t', '\r']));
    }
    None
}

/// Elements within one another that are followed in CMS data.
const MAX_CMS_DEPTH: usize = 32;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OBJECT_ID: u8 = 0x06;
const OCTETS: u8 = 0x04;
const OCTETS_IN_PIECES: u8 = 0x24;
const EXPLICIT: u8 = 0xa0;
const SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";

/// One element of BER data: its tag, what is in it and what follows it.
type Element<'a> = (u8, &'a [u8], &'a [u8]);

fn element(data: &[u8], depth: usize) -> Option<Element<'_>> {
    let (&tag, rest) = data.split_first()?;
    let (&length, rest) = rest.split_first()?;
    // Tags of more than one byte are not in what is read here.
    if tag & 0x1f == 0x1f || depth > MAX_CMS_DEPTH {
        return None;
    }
    if length == 0x80 {
        // As long as it takes to a mark at its end.
        if tag & 0x20 == 0 {
            return None;
        }
        let mut at = rest;
        while !at.starts_with(&[0, 0]) {
            at = element(at, depth + 1)?.2;
        }
        return Some((tag, &rest[..rest.len() - at.len()], &at[2..]));
    }
    let (length, rest) = if length < 0x80 {
        (usize::from(length), rest)
    } else {
        let digits = usize::from(length & 0x7f);
        if digits > 8 || rest.len() < digits {
            return None;
        }
        let (digits, rest) = rest.split_at(digits);
        let length = digits
            .iter()
            .fold(0u64, |sum, &digit| sum << 8 | u64::from(digit));
        (usize::try_from(length).ok()?, rest)
    };
    (length <= rest.len()).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The next element of `data`, which has to be a `tag`; `data` goes on after it.
fn expect<'a>(data: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (found, body, rest) = element(data, 0)?;
    *data = rest;
    (found == tag).then_some(body)
}

/// Whether CMS data is signed and not encrypted, which mail does not always say.
pub(crate) fn is_signed_data(der: &[u8]) -> bool {
    signed_data(der).is_some()
}

fn signed_data(mut der: &[u8]) -> Option<&[u8]> {
    let mut info = expect(&mut der, SEQUENCE)?;
    if expect(&mut info, OBJECT_ID)? != SIGNED_DATA {
        return None;
    }
    let mut wrapped = expect(&mut info, EXPLICIT)?;
    expect(&mut wrapped, SEQUENCE)
}

/// The content that CMS SignedData carries (RFC 5652, section 5).
fn cms_content(der: &[u8]) -> Option<Vec<u8>> {
    let mut data = signed_data(der)?;
    expect(&mut data, INTEGER)?;
    expect(&mut data, SET)?;
    let mut inside = expect(&mut data, SEQUENCE)?;
    if expect(&mut inside, OBJECT_ID)? != DATA {
        return None;
    }
    let content = expect(&mut inside, EXPLICIT)?;
    let mut out = Vec::new();
    octets(content, 0, &mut out)?.is_empty().then_some(out)
}

/// The octets of a string, which can be in pieces, and those in pieces again.
/// Gives what follows it.
fn octets<'a>(data: &'a [u8], depth: usize, out: &mut Vec<u8>) -> Option<&'a [u8]> {
    let (tag, mut body, rest) = element(data, depth)?;
    match tag {
        OCTETS => out.extend_from_slice(body),
        OCTETS_IN_PIECES => {
            while !body.is_empty() {
                body = octets(body, depth + 1, out)?;
            }
        }
        _ => return None,
    }
    Some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        message: String,
        signed: Option<String>,
        beside: Vec<String>,
    }

    /// Shared with the browser's tests, which have to find the same.
    fn cases() -> Vec<Case> {
        serde_json::from_str(include_str!("signed_cases.json")).unwrap()
    }

    #[test]
    fn what_is_shown_of_a_signed_message_is_what_was_signed() {
        for case in cases() {
            let name = &case.name;
            let unsealed = unseal(case.message.as_bytes());
            let beside: Vec<_> = (unsealed.beside.iter())
                .map(|part| parse_message(part).text_body)
                .collect();
            assert_eq!(beside, case.beside, "{name}");
            let Some(signed) = case.signed else {
                assert!(unsealed.digest.is_none(), "{name}");
                assert_eq!(&*unsealed.message, case.message.as_bytes(), "{name}");
                continue;
            };
            let digest = Sha256::digest(signed.as_bytes());
            let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(unsealed.digest, Some(digest), "{name}");
            assert!(unsealed.message.ends_with(signed.as_bytes()), "{name}");
            let parsed = parse_message(&unsealed.message);
            assert_eq!(parsed.subject, "Signed", "{name}");
            assert_eq!(parsed.from, "Bob <bob@example.com>", "{name}");
            if !name.starts_with("more signatures") {
                assert_eq!(parsed.text_body, "The signed words.", "{name}");
                assert_eq!(parsed.html_body, None, "{name}");
            }
        }
    }

    #[test]
    fn attachments_beside_the_signed_part_have_numbers_of_their_own() {
        let file = |name: &str, words: &str| {
            format!(
                "Content-Type: application/pdf; name={name}\r\nContent-Disposition: attachment\r\n\r\n{words}"
            )
        };
        let (ours, theirs) = (file("a.pdf", "signed"), file("a.pdf", "added"));
        let message = format!(
            "Subject: x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=b\r\n\r\n\
             --b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n\r\nwords\r\n--c\r\n{ours}\r\n--c--\r\n\r\n\
             --b\r\nContent-Type: application/pgp-signature\r\n\r\nx\r\n--b\r\n\r\nmore\r\n--b\r\n{theirs}\r\n--b--\r\n"
        );
        let unsealed = unseal(message.as_bytes());
        let parsed = parse_message(&unsealed.message);
        assert_eq!(parsed.text_body, "words");
        assert_eq!(
            parsed.attachments.len(),
            1,
            "neither the signature nor what is beside"
        );
        let ours = unsealed.attachment(parsed.attachments[0].index).unwrap();
        assert_eq!(ours.1, b"signed");
        let beside = unsealed.beside().unwrap();
        assert_eq!(beside.text, "more");
        assert_eq!(beside.attachments.len(), 1);
        let theirs = unsealed.attachment(beside.attachments[0].index).unwrap();
        assert_eq!(theirs.1, b"added");
        assert!(unsealed.attachment(9 * BESIDE).is_none());
        assert!(unsealed.attachment(usize::MAX).is_none());
    }

    #[test]
    fn text_with_a_signature_is_the_signed_lines() {
        let message = "Subject: x\r\n\r\nBefore.\r\n-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nSigned.  \r\n- -- dashes\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\nabc\r\n-----END PGP SIGNATURE-----\r\nAfter.\r\n";
        let unsealed = unseal(message.as_bytes());
        assert_eq!(
            parse_message(&unsealed.message).text_body,
            "Signed.\n-- dashes"
        );
        let block = unsealed.block.as_deref().unwrap();
        assert!(block.starts_with(CLEARTEXT_BEGIN) && block.ends_with(SIGNATURE_END));
        assert_eq!(unsealed.beside().unwrap().text, "Before.\n\nAfter.");
        // Without its end there is nothing signed in it.
        let cut = &message[..message.find("-----END").unwrap()];
        let unsealed = unseal(cut.as_bytes());
        assert!(unsealed.block.is_none());
        assert_eq!(&*unsealed.message, cut.as_bytes());
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x84];
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// The same as BER of a length that is not said.
    fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
        [&[tag, 0x80], body, &[0, 0]].concat()
    }

    fn cms(content: &[u8], wrap: fn(u8, &[u8]) -> Vec<u8>) -> Vec<u8> {
        let inside = [der(OBJECT_ID, DATA), wrap(EXPLICIT, content)].concat();
        let data = [der(INTEGER, &[1]), der(SET, &[]), wrap(SEQUENCE, &inside)].concat();
        let info = [
            der(OBJECT_ID, SIGNED_DATA),
            wrap(EXPLICIT, &wrap(SEQUENCE, &data)),
        ];
        wrap(SEQUENCE, &info.concat())
    }

    #[test]
    fn signed_content_is_taken_out_of_cms_data() {
        let words = b"Content-Type: text/plain\r\n\r\nThe signed words.\r\n";
        let pieces = ber(
            OCTETS_IN_PIECES,
            &[der(OCTETS, &words[..9]), der(OCTETS, &words[9..])].concat(),
        );
        for data in [
            cms(&der(OCTETS, words), der),
            cms(&der(OCTETS, words), ber),
            cms(&pieces, ber),
        ] {
            let mut body = base64::engine::general_purpose::STANDARD.encode(&data);
            for after in ["", "=\r\n\r\n", "\r\n-- \r\n", "="] {
                body.push_str(after);
                for kind in ["; smime-type=signed-data", ""] {
                    let message = format!(
                        "Subject: Signed\r\nContent-Type: application/pkcs7-mime{kind}\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}"
                    );
                    let unsealed = unseal(message.as_bytes());
                    let parsed = parse_message(&unsealed.message);
                    assert_eq!(parsed.text_body, "The signed words.");
                    assert_eq!(parsed.subject, "Signed");
                    assert!(parsed.attachments.is_empty());
                }
            }
            // Cut off or changed anywhere it is read or it is not.
            for at in 0..data.len() {
                assert_eq!(cms_content(&data[..at]), None);
                for value in [0, 0x1f, 0x7f, 0x80, 0xff] {
                    let mut data = data.clone();
                    data[at] = value;
                    cms_content(&data);
                }
            }
        }
        let mut deep = der(OCTETS, b"x");
        for _ in 0..100_000 {
            deep = [&[OCTETS_IN_PIECES, 0x80], &deep[..], &[0, 0]].concat();
            if deep.len() > 2000 {
                break;
            }
        }
        assert_eq!(cms_content(&cms(&deep, ber)), None);
        let open = [OCTETS_IN_PIECES, 0x80].repeat(1_000_000);
        assert_eq!(cms_content(&cms(&open, ber)), None);
    }
}
