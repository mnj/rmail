use super::super::result_tests::{NOERROR, NXDOMAIN, SERVFAIL, SILENT, analyze, dns};
use super::super::{dkim_signature, with_arc_set};
use super::*;
use crate::dkim::{Algorithm, DkimKey};
use openssl::hash::MessageDigest;
use openssl::pkey::Private;
use openssl::sha::sha256;
use openssl::sign::{Signer, Verifier};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::sync::{Arc, Mutex};

/// DKIM written a second time from RFC 6376, sections 3.4 to 3.7, to compare
/// with. It works on whole lines and words, not on single characters.
mod second {
    use super::*;

    fn lines(text: &[u8]) -> Vec<&[u8]> {
        let mut lines = Vec::new();
        let mut rest = text;
        while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
            lines.push(&rest[..end]);
            rest = &rest[end + 2..];
        }
        if !rest.is_empty() {
            lines.push(rest);
        }
        lines
    }

    fn words(line: &[u8]) -> Vec<&[u8]> {
        line.split(|byte| *byte == b' ' || *byte == b'\t')
            .filter(|word| !word.is_empty())
            .collect()
    }

    pub fn body(relaxed: bool, body: &[u8]) -> Vec<u8> {
        let mut lines: Vec<Vec<u8>> = lines(body)
            .into_iter()
            .map(|line| {
                let words = words(line).join(&b' ');
                match line.first() {
                    _ if !relaxed => line.to_vec(),
                    Some(b' ' | b'\t') if !words.is_empty() => [b" ", &*words].concat(),
                    _ => words,
                }
            })
            .collect();
        while lines.last().is_some_and(Vec::is_empty) {
            lines.pop();
        }
        if lines.is_empty() && !relaxed {
            lines.push(Vec::new());
        }
        lines
            .iter()
            .flat_map(|line| [line, &b"\r\n"[..]].concat())
            .collect()
    }

    pub fn header(relaxed: bool, field: &[u8]) -> Vec<u8> {
        if !relaxed {
            return field.to_vec();
        }
        let colon = field.iter().position(|byte| *byte == b':').unwrap();
        let name = String::from_utf8(field[..colon].to_vec()).unwrap();
        let value = words(&lines(&field[colon + 1..]).concat()).join(&b' ');
        [
            name.trim_end().to_lowercase().as_bytes(),
            b":",
            &value,
            b"\r\n",
        ]
        .concat()
    }

    /// The header fields of `message`, each with its folded lines, and the
    /// body.
    pub fn split(message: &[u8]) -> (Vec<Vec<u8>>, &[u8]) {
        let end = message
            .windows(4)
            .position(|end| end == b"\r\n\r\n")
            .unwrap()
            + 2;
        let mut fields: Vec<Vec<u8>> = Vec::new();
        for line in lines(&message[..end]) {
            let line = [line, b"\r\n"].concat();
            match fields.last_mut() {
                Some(field) if matches!(line[0], b' ' | b'\t') => field.extend(line),
                _ => fields.push(line),
            }
        }
        (fields, &message[end + 2..])
    }

    /// What a signature covers: the fields named in `names`, each name from
    /// the last field up, and the signature's own field without its value.
    fn covered(relaxed: bool, fields: &[Vec<u8>], names: &str, own: &str) -> Vec<u8> {
        let mut left: Vec<&Vec<u8>> = fields.iter().collect();
        let mut covered = Vec::new();
        for name in names.split(':') {
            let found = left.iter().rposition(|field| {
                let colon = field.iter().position(|byte| *byte == b':').unwrap();
                field[..colon]
                    .trim_ascii()
                    .eq_ignore_ascii_case(name.trim().as_bytes())
            });
            if let Some(at) = found {
                covered.extend(header(relaxed, left.remove(at)));
            }
        }
        let own = header(relaxed, format!("{own}\r\n").as_bytes());
        covered.extend(own.strip_suffix(b"\r\n").unwrap());
        covered
    }

    /// `message` with a signature in the form `c`, such as `relaxed/simple`.
    pub fn sign(key: &PKey<Private>, c: &str, extra: &str, message: &[u8]) -> Vec<u8> {
        let (head, tail) = c.split_once('/').unwrap();
        let (fields, body) = split(message);
        let hash = BASE64.encode(sha256(&self::body(tail == "relaxed", body)));
        let own = format!(
            "DKIM-Signature: v=1; a=rsa-sha256; c={c}; d=sender.test; s=k1;{extra}\r\n\
             \th=from : subject; bh={hash};\r\n b="
        );
        let covered = covered(head == "relaxed", &fields, "from:subject", &own);
        let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
        let value = BASE64.encode(signer.sign_oneshot_to_vec(&covered).unwrap());
        [own.as_bytes(), value.as_bytes(), b"\r\n", message].concat()
    }

    /// `message` with a signature whose tags are `tags`, where `BH` stands for
    /// the hash of the body. The tag `b` comes last. What `names` lists is
    /// signed, whatever the tags say.
    pub fn sign_tags(
        key: &PKey<Private>,
        digest: MessageDigest,
        tags: &str,
        names: &str,
        message: &[u8],
    ) -> Vec<u8> {
        let (fields, body) = split(message);
        let hash = openssl::hash::hash(digest, &self::body(true, body)).unwrap();
        let own = format!("DKIM-Signature: {tags}; b=").replace("BH", &BASE64.encode(hash));
        let covered = covered(true, &fields, names, &own);
        let mut signer = Signer::new(digest, key).unwrap();
        let value = BASE64.encode(signer.sign_oneshot_to_vec(&covered).unwrap());
        [own.as_bytes(), value.as_bytes(), b"\r\n", message].concat()
    }

    /// `message` with another ARC set (RFC 8617 section 5.1). `signature` and
    /// `seal` are the tags after `i=`, where `BH` stands for the hash of the
    /// body; `names` is signed, whatever they say.
    pub fn seal(
        key: &PKey<Private>,
        signature: &str,
        names: &str,
        seal: &str,
        message: &[u8],
    ) -> Vec<u8> {
        let (fields, body) = split(message);
        let hash = BASE64.encode(sha256(&self::body(true, body)));
        let is_arc = |field: &&Vec<u8>| field.to_ascii_lowercase().starts_with(b"arc-");
        let sets = fields.iter().filter(is_arc).count() / 3;
        let i = sets + 1;
        let sign = |covered: &[u8]| {
            let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
            BASE64.encode(signer.sign_oneshot_to_vec(covered).unwrap())
        };
        let results = format!("ARC-Authentication-Results: i={i}; mx.other.test; dkim=pass");
        let own = format!("ARC-Message-Signature: i={i}; {signature}; b=").replace("BH", &hash);
        let covered = covered(true, &fields, names, &own);
        let own = own + &sign(&covered);
        let cv = if sets == 0 { "none" } else { "pass" };
        let seal = format!("ARC-Seal: i={i}; cv={cv}; {seal}; b=");
        // The sets from the first on, which is the last in the message.
        let mut chain = Vec::new();
        for set in fields.iter().filter(is_arc).collect::<Vec<_>>().rchunks(3) {
            // As they are written here: seal, signature, results.
            for field in set.iter().rev() {
                chain.extend(header(true, field));
            }
        }
        for field in [&results, &own, &seal] {
            chain.extend(header(true, format!("{field}\r\n").as_bytes()));
        }
        let seal = seal + &sign(chain.strip_suffix(b"\r\n").unwrap());
        let set = format!("{seal}\r\n{own}\r\n{results}\r\n");
        [set.as_bytes(), message].concat()
    }

    /// Whether the signature in the first field of `message` is right.
    pub fn verify(key: &PKey<Private>, message: &[u8]) -> bool {
        let (fields, body) = split(message);
        let own = std::str::from_utf8(&fields[0]).unwrap().trim_end();
        let tag = |name: &str| -> String {
            own.split_once(':')
                .unwrap()
                .1
                .split(';')
                .filter_map(|tag| tag.split_once('='))
                .find(|(tag, _)| tag.trim() == name)
                .map(|(_, value)| value.split_ascii_whitespace().collect())
                .unwrap()
        };
        assert_eq!(tag("c"), "relaxed/relaxed");
        if tag("bh") != BASE64.encode(sha256(&self::body(true, body))) {
            return false;
        }
        let unsigned: Vec<&str> = own
            .split(';')
            .map(|tag| {
                if tag.trim_start().starts_with("b=") {
                    &tag[..tag.find('=').unwrap() + 1]
                } else {
                    tag
                }
            })
            .collect();
        let covered = covered(true, &fields[1..], &tag("h"), &unsigned.join(";"));
        let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
        verifier
            .verify_oneshot(&BASE64.decode(tag("b")).unwrap(), &covered)
            .unwrap()
    }
}

const HEAD: &str = "From: a@sender.test\r\nSubject: hi\r\n\r\n";

/// A body, and its relaxed and simple form as RFC 6376 has them.
const BODIES: &[(&str, &str, &str)] = &[
    // The example in section 3.4.5.
    (
        " C \r\nD \t E\r\n\r\n\r\n",
        " C\r\nD E\r\n",
        " C \r\nD \t E\r\n",
    ),
    // A last line of only blanks, one and several, and empty ones after it.
    ("text\r\n \r\n", "text\r\n", "text\r\n \r\n"),
    ("text\r\n\t\r\n", "text\r\n", "text\r\n\t\r\n"),
    (
        "text\r\n \r\n\t \r\n  \r\n",
        "text\r\n",
        "text\r\n \r\n\t \r\n  \r\n",
    ),
    ("text\r\n \r\n\r\n\r\n", "text\r\n", "text\r\n \r\n"),
    ("text\r\n\r\n \r\n", "text\r\n", "text\r\n\r\n \r\n"),
    ("text \t\r\n \r\n", "text\r\n", "text \t\r\n \r\n"),
    // No line end after the last line.
    ("text", "text\r\n", "text\r\n"),
    ("text ", "text\r\n", "text \r\n"),
    ("text\r\n ", "text\r\n", "text\r\n \r\n"),
    ("text\r\n \r\n\t", "text\r\n", "text\r\n \r\n\t\r\n"),
    // Nothing, or nothing to see.
    ("", "", "\r\n"),
    ("\r\n", "", "\r\n"),
    ("\r\n\r\n", "", "\r\n"),
    (" ", "", " \r\n"),
    (" \r\n", "", " \r\n"),
    ("\r\n\t\r\n \r\n\r\n", "", "\r\n\t\r\n \r\n"),
    // Lines of blanks with text after them stay, as empty lines.
    (" \r\ntext\r\n", "\r\ntext\r\n", " \r\ntext\r\n"),
    (
        "a\r\n \r\n\t\r\nb\r\n",
        "a\r\n\r\n\r\nb\r\n",
        "a\r\n \r\n\t\r\nb\r\n",
    ),
    (
        "a  b\t \tc \r\n\td\r\n",
        "a b c\r\n d\r\n",
        "a  b\t \tc \r\n\td\r\n",
    ),
    // Only the space and the tab are blanks.
    (
        "text\r\n\u{a0}\r\n",
        "text\r\n\u{a0}\r\n",
        "text\r\n\u{a0}\r\n",
    ),
    (
        "text\r\n\u{c}\r\n",
        "text\r\n\u{c}\r\n",
        "text\r\n\u{c}\r\n",
    ),
];

fn hash(text: impl AsRef<[u8]>) -> String {
    BASE64.encode(sha256(text.as_ref()))
}

/// The body hash rMail checks a signature in the form `c` against.
fn checked_hash(c: &str, message: &[u8]) -> String {
    let signature = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; c={c}; d=sender.test; s=k1; h=from; bh=AAAA; b=AAAA\r\n"
    );
    let message = [signature.as_bytes(), message].concat();
    let message = parse(&message).unwrap();
    assert_eq!(message.body_hashes.len(), 1);
    BASE64.encode(&message.body_hashes[0].3)
}

/// The value of `tag` in the first field of `message` with the name `field`.
fn tag(message: &[u8], field: &str, tag: &str) -> String {
    let (fields, _) = second::split(message);
    let field = fields
        .iter()
        .map(|text| String::from_utf8(text.clone()).unwrap())
        .find(|text| text.to_lowercase().starts_with(field))
        .unwrap();
    field[field.find(':').unwrap() + 1..]
        .split(';')
        .filter_map(|text| text.split_once('='))
        .find(|(name, _)| name.trim() == tag)
        .map(|(_, value)| value.split_ascii_whitespace().collect())
        .unwrap()
}

fn rsa_key(bits: u32) -> (PKey<Private>, DkimKey) {
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(bits).unwrap()).unwrap();
    let pem = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let ours = DkimKey {
        domain: "sender.test".into(),
        selector: "k1".into(),
        algorithm: Algorithm::Rsa,
        arc: false,
        created_at: 0,
        dns_record: crate::dkim::dns_record(&pem).unwrap(),
        private_key: pem,
    };
    (key, ours)
}

/// A resolver that has `record` for the key, and a policy to reject.
async fn publish(record: String) -> MessageAuthenticator {
    let record: &'static str = Box::leak(record.into_boxed_str());
    dns(move |name| match name {
        "k1._domainkey.sender.test" => (NOERROR, record),
        "_dmarc.sender.test" => (NOERROR, "v=DMARC1; p=reject"),
        _ => (NXDOMAIN, ""),
    })
    .await
}

#[test]
fn bodies_are_hashed_as_rfc_6376_has_them() {
    let (_, key) = rsa_key(1024);
    let mut wrong = Vec::new();
    for (body, relaxed, simple) in BODIES {
        assert_eq!(
            second::body(true, body.as_bytes()),
            relaxed.as_bytes(),
            "{body:?}"
        );
        assert_eq!(
            second::body(false, body.as_bytes()),
            simple.as_bytes(),
            "{body:?}"
        );
        let message = [HEAD, body].concat().into_bytes();
        let signed = dkim_signature(&key, &message).unwrap() + HEAD;
        for (what, found, expected) in [
            (
                "signing",
                tag(signed.as_bytes(), "dkim-signature:", "bh"),
                relaxed,
            ),
            (
                "relaxed",
                checked_hash("relaxed/relaxed", &message),
                relaxed,
            ),
            ("simple", checked_hash("relaxed/simple", &message), simple),
        ] {
            if found != hash(expected) {
                wrong.push((what, *body));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// SMTP takes neither in text. In what a client may send as binary they are
/// line ends or nothing, as before.
#[test]
fn a_bare_cr_or_lf_at_the_end_is_no_text() {
    for body in [
        "text\r\n \n",
        "text\n \n",
        "text\r\n \r",
        "text \r\r\n\r\n",
        "text\n",
    ] {
        let message = [HEAD, body].concat();
        let found = checked_hash("relaxed/relaxed", message.as_bytes());
        assert_eq!(found, hash("text\r\n"), "{body:?}");
    }
}

#[test]
fn a_message_that_is_only_headers_is_signed_as_it_is() {
    for message in [
        "From: a@sender.test\r\n",
        "From: a@sender.test\r\n\r\n",
        "From: a@sender.test",
    ] {
        assert_eq!(part_to_sign(message.as_bytes()), message.as_bytes());
    }
    // The blanks belong to a header.
    let message = b"From: a@sender.test\r\nSubject: hi \r\n \r\n";
    assert_eq!(part_to_sign(message), message);
}

/// The RFC's example for header fields: a folded line, and blanks before the
/// colon, around the value and in it.
#[tokio::test]
async fn header_fields_are_read_as_rfc_6376_has_them() {
    assert_eq!(second::header(true, b"A: X\r\n"), b"a:X\r\n");
    assert_eq!(second::header(true, b"B : Y\t\r\n\tZ  \r\n"), b"b:Y Z\r\n");
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    for subject in [
        "Subject: Y\t\r\n\tZ  ",
        "Subject:\r\n \t a \t b\r\n \r\n\tc",
        "Subject:",
        "SUBJECT: \t",
    ] {
        let message = format!("From: a@sender.test\r\n{subject}\r\n\r\ntext\r\n \r\n");
        let signed = dkim_signature(&ours, message.as_bytes()).unwrap() + &message;
        assert!(second::verify(&key, signed.as_bytes()), "{subject:?}");
        for c in ["relaxed/relaxed", "simple/relaxed"] {
            let signed = second::sign(&key, c, "", message.as_bytes());
            let results = analyze(&resolver, &signed, "a@other.test").await;
            assert_eq!(results.dkim.as_deref(), Some("pass"), "{c} {subject:?}");
        }
    }
}

fn pick(random: &mut StdRng, parts: &[&str], most: usize) -> String {
    (0..random.gen_range(0..=most))
        .map(|_| parts[random.gen_range(0..parts.len())])
        .collect()
}

fn some_body(random: &mut StdRng) -> String {
    let mut body = pick(
        random,
        &["\r\n", "\r\n", " ", "\t", "a", "b c", "é", ".", "=20"],
        24,
    );
    // Past the size of any buffer in between, at every offset.
    if random.gen_range(0..200) == 0 {
        body.insert_str(0, &"x ".repeat(random.gen_range(32_000..34_000)));
    }
    body + &pick(random, &["\r\n", " ", "\t"], 6)
}

#[test]
fn a_second_implementation_hashes_the_same_bodies_alike() {
    let mut random = StdRng::seed_from_u64(6376);
    for _ in 0..50_000 {
        let body = some_body(&mut random);
        let message = [HEAD, &body].concat();
        for (c, relaxed) in [("simple/relaxed", true), ("simple/simple", false)] {
            let expected = hash(second::body(relaxed, body.as_bytes()));
            assert_eq!(
                checked_hash(c, message.as_bytes()),
                expected,
                "{c} {body:?}"
            );
        }
    }
}

/// Signatures of either side, checked by the other.
#[tokio::test]
async fn a_second_implementation_and_ours_accept_each_other() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    let mut random = StdRng::seed_from_u64(8617);
    for round in 0..600 {
        let subject = pick(
            &mut random,
            &[" ", "\t", "\r\n ", "\r\n\t", "a", "b c", "é"],
            12,
        );
        let body = some_body(&mut random);
        let message = format!("From: a@sender.test\r\nSubject:{subject}\r\n\r\n{body}");
        let message = message.as_bytes();

        let mut signed = dkim_signature(&ours, message).unwrap().into_bytes();
        signed.extend(message);
        assert!(second::verify(&key, &signed), "{subject:?} {body:?}");

        let c = [
            "relaxed/relaxed",
            "relaxed/simple",
            "simple/relaxed",
            "simple/simple",
        ][round % 4];
        let signed = second::sign(&key, c, "", message);
        let results = analyze(&resolver, &signed, "a@other.test").await;
        assert_eq!(
            results.dkim.as_deref(),
            Some("pass"),
            "{c} {subject:?} {body:?}"
        );
        assert_eq!(
            results.dmarc.as_deref(),
            Some("pass"),
            "{c} {subject:?} {body:?}"
        );
        let changed = [&*signed, b"x\r\n"].concat();
        let results = analyze(&resolver, &changed, "a@other.test").await;
        assert_ne!(results.dkim.as_deref(), Some("pass"), "{c} {body:?}");
        assert_eq!(results.dmarc.as_deref(), Some("reject"), "{c} {body:?}");
    }
}

/// Anything could follow the part such a signature covers.
#[tokio::test]
async fn a_signature_of_part_of_the_body_does_not_count() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    let message = [HEAD, "text\r\n \r\n"].concat();
    let signed = second::sign(&key, "relaxed/relaxed", " l=6;", message.as_bytes());
    let results = analyze(&resolver, &signed, "a@other.test").await;
    assert_ne!(results.dkim.as_deref(), Some("pass"));
    assert_eq!(results.dmarc.as_deref(), Some("reject"));
}

#[tokio::test]
async fn sealed_mail_has_the_right_body_hash_too() {
    let (key, ours) = rsa_key(2048);
    let resolver = publish(ours.dns_record.clone()).await;
    for (body, relaxed, _) in BODIES {
        let plain = [HEAD, body].concat().into_bytes();
        // A body hash the message already brings is not made again.
        for message in [
            plain.clone(),
            second::sign(&key, "relaxed/relaxed", "", &plain),
            second::sign(&key, "relaxed/simple", "", &plain),
            // It stays as it is, and is not signed: not every verifier finds it.
            [b"Cc : c@us.test\r\n", &*plain].concat(),
        ] {
            let results = mail_auth::AuthenticationResults::new("sender.test");
            let parsed = parse(&message).unwrap();
            let signatures = Signatures::read(&resolver, &message, parsed, &[]).await;
            let chain = signatures.arc(&resolver).await;
            let sealed = with_arc_set(&ours, &message, &results, &chain).unwrap();
            assert!(sealed.ends_with(&message));
            let named = tag(&sealed, "arc-message-signature:", "h").to_lowercase();
            assert!(!named.split(':').any(|name| name == "cc"));
            assert!(named.split(':').any(|name| name == "subject"));
            assert_eq!(
                tag(&sealed, "arc-message-signature:", "bh"),
                hash(relaxed),
                "{body:?}"
            );
            let results = analyze(&resolver, &sealed, "a@other.test").await;
            assert_eq!(results.arc.as_deref(), Some("pass"), "{body:?}");
        }
    }
}

/// The record of `key` without the NULL after the name of the algorithm.
fn without_null(key: &PKey<Private>, tags: &str) -> String {
    let der = key.public_key_to_der().unwrap();
    // SEQUENCE, its length (xx, 81 xx or 82 xx xx), and what is in it.
    let start = 2 + usize::from(der[1].saturating_sub(0x80));
    let (names, rest) = der[start..].split_at(15);
    assert_eq!(names[13..], [5, 0]);
    let inner = [&[0x30, 0x0b], &names[2..13], rest].concat();
    let mut der = vec![0x30];
    match inner.len() {
        len @ ..=127 => der.push(len as u8),
        len @ ..=255 => der.extend([0x81, len as u8]),
        len => der.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    der.extend(inner);
    format!("v=DKIM1; k=rsa;{tags} p={}", BASE64.encode(der))
}

#[tokio::test]
async fn an_rsa_key_without_the_null_counts() {
    let message = [HEAD, "text\r\n"].concat();
    for (bits, tags, extra, result) in [
        (1024, "", "", "pass"),
        (2048, "", "", "pass"),
        (4096, "", "", "pass"),
        // Too short (RFC 8301, section 3.2), if only by a bit.
        (512, "", "", "fail"),
        (1023, "", "", "fail"),
        // The other tags of the record are still followed.
        (2048, " t=s;", " i=@sender.test;", "pass"),
        (2048, " t=s;", " i=@sub.sender.test;", "fail"),
    ] {
        let (key, _) = rsa_key(bits);
        let resolver = publish(without_null(&key, tags)).await;
        let signed = second::sign(&key, "relaxed/relaxed", extra, message.as_bytes());
        let results = analyze(&resolver, &signed, "a@other.test").await;
        assert_eq!(results.dkim.as_deref(), Some(result), "{bits}{tags}{extra}");
        // It has to be the right key.
        let (other, _) = rsa_key(bits);
        let forged = second::sign(&other, "relaxed/relaxed", extra, message.as_bytes());
        let results = analyze(&resolver, &forged, "a@other.test").await;
        assert_eq!(results.dkim.as_deref(), Some("fail"), "{bits}{tags}{extra}");
        assert_eq!(
            results.dmarc.as_deref(),
            Some("reject"),
            "{bits}{tags}{extra}"
        );
    }
}

#[test]
fn other_key_records_are_left_alone() {
    let (key, ours) = rsa_key(1024);
    let unusual = without_null(&key, " t=y; n=a note;");
    let usual = ours.dns_record.split_once("p=").unwrap().1;
    assert_eq!(
        with_usual_key(&unusual).unwrap(),
        format!("v=DKIM1; k=rsa; t=y; n=a note;p={usual}")
    );
    // Cut short anywhere, or with any byte changed, it is refused or a key.
    let der = BASE64.decode(unusual.rsplit_once("p=").unwrap().1).unwrap();
    for at in 0..der.len() {
        assert_eq!(usual_key(&BASE64.encode(&der[..at])), None, "{at}");
        let mut der = der.clone();
        der[at] ^= 0xff;
        usual_key(&BASE64.encode(&der));
    }
    for record in [
        &*ours.dns_record,
        "",
        "p",
        "p=",
        ";;=;p=;",
        "p=AAAA",
        "p=!",
        "v=spf1 -all",
    ] {
        assert_eq!(with_usual_key(record), None, "{record:?}");
    }
}

const ALL_FIELDS: &str = "from:subject:to:date:reply-to:content-type:content-transfer-encoding";
const PLAIN: &str = "From: a@sender.test\r\nTo: b@us.test\r\nSubject: hi\r\n\
     Date: Mon, 1 Jun 2026 10:00:00 +0000\r\nReply-To: a@sender.test\r\n\
     Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\ntext\r\n";

/// `message` signed by sender.test, with the fields in `names`.
fn signed_for(key: &PKey<Private>, names: &str, message: &str) -> String {
    let tags =
        format!("v=1; a=rsa-sha256; c=relaxed/relaxed; d=sender.test; s=k1; h={names}; bh=BH");
    let signed = second::sign_tags(
        key,
        MessageDigest::sha256(),
        &tags,
        names,
        message.as_bytes(),
    );
    String::from_utf8(signed).unwrap()
}

/// The DKIM and DMARC results of `message`. SPF is never aligned, and the
/// policy of sender.test is to reject.
async fn results(resolver: &MessageAuthenticator, message: &str) -> (String, String) {
    let results = analyze(resolver, message.as_bytes(), "a@other.test").await;
    (results.dkim.unwrap(), results.dmarc.unwrap())
}

fn both(dkim: &str, dmarc: &str) -> (String, String) {
    (dkim.to_string(), dmarc.to_string())
}

/// RFC 6376 sections 5.4 and 6.1.1.
#[tokio::test]
async fn a_signature_without_the_from_field_does_not_count() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let without = signed_for(&key, "subject:to:date", PLAIN);
    assert_eq!(
        results(&resolver, &without).await,
        both("permerror", "reject")
    );
    // The others are looked at all the same, in whatever order they come.
    for message in [
        signed_for(&key, "from:to", &without),
        signed_for(&key, "subject:to", &signed_for(&key, "From", PLAIN)),
    ] {
        assert_eq!(results(&resolver, &message).await, both("pass", "pass"));
        let all = analyze(&resolver, message.as_bytes(), "a@other.test").await;
        let mut each: Vec<_> = all.dkim_signatures.iter().map(|s| &s.result).collect();
        each.sort();
        assert_eq!(each, ["pass", "permerror"]);
    }
}

/// RFC 6376 section 8.15.
#[tokio::test]
async fn a_signature_covers_every_field_there_may_be_one_of() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let signed = signed_for(&key, ALL_FIELDS, PLAIN);
    assert_eq!(results(&resolver, &signed).await, both("pass", "pass"));
    let (head, body) = signed.split_once("\r\n\r\n").unwrap();
    for field in [
        "From: c@sender.test",
        "From: c@other.test",
        "Subject: other",
        "SUBJECT : other",
        "Subject:",
        "Subject: hi there",
        "Date: Tue, 2 Jun 2026 10:00:00 +0000",
        "Reply-To: c@other.test",
        "Content-Type: text/html",
        "content-transfer-encoding: base64",
    ] {
        for message in [
            format!("{field}\r\n{signed}"),
            format!("{head}\r\n{field}\r\n\r\n{body}"),
        ] {
            let (dkim, dmarc) = results(&resolver, &message).await;
            assert_ne!(dkim, "pass", "{message}");
            assert_eq!(dmarc, "reject", "{message}");
        }
    }
    // Covered as often as it is there, both are what the signer sent.
    let two = format!("Subject: other\r\n{PLAIN}");
    let signed = signed_for(&key, "from:subject:subject", &two);
    assert_eq!(results(&resolver, &signed).await, both("pass", "pass"));
    let three = format!("Subject: third\r\n{signed}");
    assert_eq!(results(&resolver, &three).await, both("neutral", "reject"));
}

#[tokio::test]
async fn repeated_fields_of_ordinary_mail_do_no_harm() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    // Signers name each field they sign, once or once more than it is there,
    // and some sign little.
    let oversigned = format!("{ALL_FIELDS}:{ALL_FIELDS}:cc:sender:message-id:mime-version");
    let more = format!("{ALL_FIELDS}:cc:sender:message-id:mime-version:references:in-reply-to");
    for names in [ALL_FIELDS, "From", "from:to:date", &oversigned, &more] {
        let signed = signed_for(&key, names, PLAIN);
        for added in [
            "",
            "Received: from a.test by b.test; Mon, 1 Jun 2026 10:00:01 +0000\r\n",
            "List-Id: <list.other.test>\r\nList-Unsubscribe: <mailto:l@other.test>\r\n",
            "Return-Path: <a@other.test>\r\nX-Spam-Status: No\r\n",
        ] {
            let message = format!("{added}{signed}");
            assert_eq!(results(&resolver, &message).await, both("pass", "pass"));
        }
    }
    // Written twice by the sender, of which a signer may cover the last only.
    for field in [
        "To: Bee <b@us.test>",
        "Cc: c@us.test\r\nCc: d@us.test",
        "Sender: x@sender.test\r\nSender: y@sender.test",
        "MIME-Version: 1.0\r\nMIME-Version: 1.0 (other)",
        "Message-ID: <1@sender.test>\r\nMessage-ID: <2@sender.test>",
        "References: <1@sender.test>\r\nReferences: <2@sender.test>",
        "In-Reply-To: <1@sender.test>\r\nIn-Reply-To: <2@sender.test>",
        "Subject: hi",
        "subject:   hi ",
        "Content-Type: text/plain",
    ] {
        let message = format!("{field}\r\n{PLAIN}");
        let signed = signed_for(&key, &more, &message);
        assert_eq!(
            results(&resolver, &signed).await,
            both("pass", "pass"),
            "{field}"
        );
    }
    // A field that the signature does not name is none of its business.
    for field in ["Subject: hi", "Content-Type: text/plain; charset=utf-8"] {
        let signed = signed_for(&key, "from:to", PLAIN);
        let message = format!("{field}\r\n{signed}");
        assert_eq!(results(&resolver, &message).await, both("pass", "pass"));
    }
}

#[test]
fn a_signature_has_to_cover_what_readers_find() {
    let needed = |data: &str| {
        let message = parse(data.as_bytes()).unwrap();
        // That of Subject.
        Coverage::needed(data.as_bytes(), &message).0[1]
    };
    assert_eq!(needed("From: a@b.test\r\n\r\nSubject: x\r\n"), 0);
    assert_eq!(needed("Subject: x\r\n\r\n"), 1);
    assert_eq!(needed("Subject: x\r\nSubject:\r\n x\r\n\r\n"), 1);
    assert_eq!(needed("Subject: x\r\nsubject: y\r\n\r\n"), 2);
    // mail-auth finds a field only by its name as it is.
    assert_eq!(needed("Subject: x\r\nsubject : y\r\n\r\n"), usize::MAX);
    assert_eq!(needed("Subject : y\r\n\r\n"), usize::MAX);
    assert_eq!(needed("Subject: x\r\nsubject : x\r\n\r\n"), 1);
    assert_eq!(needed("X: x\rSubject: x\r\nSubject: x\r\n\r\n"), usize::MAX);
    assert_eq!(needed("Subject: x\r\nSubject: y\r\nSubject: x\r\n\r\n"), 3);
    // For mail-auth the header ends at a line without a colon.
    let unclear = "Subject: x\r\nno field\r\nSubject: y\r\n\r\n";
    assert_eq!(needed(unclear), usize::MAX);
    let hidden = "From: a@b.test\r\nno field\r\nSubject: y\r\n\r\n";
    assert_eq!(needed(hidden), usize::MAX);
    assert_eq!(needed(&unclear.replace('y', "x")), 1);
}

/// RFC 7489 section 6.6.1.
#[tokio::test]
async fn a_message_with_two_from_fields_never_passes_dmarc() {
    use crate::mail_auth::AuthenticationScope;
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let two = format!("From: c@sender.test\r\n{PLAIN}");
    // Even when the sender signed both of them, or wrote the same twice.
    for message in [
        signed_for(&key, "from:from", &two),
        signed_for(&key, "from", &format!("From: a@sender.test\r\n{PLAIN}")),
        signed_for(&key, "from:from", &format!("From:\r\n{PLAIN}")),
    ] {
        let results = analyze(&resolver, message.as_bytes(), "a@sender.test").await;
        assert_eq!(results.dkim.as_deref(), Some("pass"), "{message}");
        assert_eq!(results.dmarc.as_deref(), Some("permerror"), "{message}");
        for scope in [AuthenticationScope::Direct, AuthenticationScope::HandedOver] {
            let header = results.header("mail.example.com", scope, None, None);
            assert!(header.contains("dmarc=permerror"), "{header}");
        }
    }
    // A failure stays one.
    let message = signed_for(&key, "from", &two);
    assert_eq!(
        results(&resolver, &message).await,
        both("neutral", "reject")
    );
    // One field with two authors in the same domain is one that DMARC knows.
    let authors = PLAIN.replace("From: a@sender.test", "From: a@sender.test, c@sender.test");
    let message = signed_for(&key, "from", &authors);
    assert_eq!(results(&resolver, &message).await, both("pass", "pass"));
}

/// What SMTP puts before each message that arrives.
const RECEIVED: &str = "Received: from a.test by b.test; Mon, 1 Jun 2026 10:00:01 +0000\r\n";

/// How a field may be written so that some reader, here or elsewhere, takes
/// it for the one called `name`. The value is not the signed one.
fn ways_to_write(name: &str) -> Vec<String> {
    let (head, tail) = name.split_at(name.len() - 2);
    let mut ways = vec![
        format!("{name}: other"),
        format!("{}:other", name.to_uppercase()),
        format!("x\r\n{name}: other"),
        format!("x\n{name}: other"),
        format!("From x@other.test Mon Jan  1 2026\r\n{name}: other"),
        format!("From x@other.test Mon Jan  1 10:00:00 2026\r\n{name}: other"),
        format!(": x\r\n{name}: other"),
        format!("X-Other: x\r{name}: other"),
        format!("X-Other: x\r\r{name} : other"),
        format!("{name}\r\n : other"),
        format!("{name}\n : other"),
        format!("{name}{}: other", " ".repeat(2000)),
        format!("{}: other", name.replace('S', "\u{17f}")),
    ];
    for blank in [
        " ", "\t", " \t ", "\0", "\r", "\u{b}", "\u{c}", "\u{7f}", "\u{85}", "\u{a0}", "\u{200b}",
        "\u{feff}",
    ] {
        ways.push(format!("{name}{blank}: other"));
        // After a space or a tab it is more of the line before.
        if !blank.starts_with([' ', '\t']) {
            ways.push(format!("{blank}{name}: other"));
        }
        ways.push(format!("{head}{blank}{tail}: other"));
    }
    ways
}

/// The value of the last field called `name` for a reader that takes more for
/// a field than any here: every line end counts, blanks of any kind do not,
/// and neither does a line that is no field.
fn read_elsewhere(message: &str, name: &str) -> Option<String> {
    let message = message.replace("\r\n", "\n").replace('\r', "\n");
    let head = message.split("\n\n").next().unwrap();
    let head = head.replace("\n ", " ").replace("\n\t", " ");
    let fields = head.split('\n').filter_map(|line| line.split_once(':'));
    let invisible = |c: char| c.is_whitespace() || c.is_control() || "\u{200b}\u{feff}".contains(c);
    fields
        .filter(|(field, _)| field.replace(invisible, "").eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
        .next_back()
}

/// What is counted has to be what is checked: a signature that names a field
/// covers it in whatever way it is written, or does not count.
#[tokio::test]
async fn a_field_written_in_another_way_is_covered_or_the_signature_does_not_count() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let mut wrong = Vec::new();
    for name in SINGLE_FIELDS {
        let line = PLAIN
            .split_inclusive("\r\n")
            .find(|line| line.starts_with(name));
        let without = PLAIN.replacen(line.unwrap(), "", 1);
        let mut messages = vec![
            ("signed", signed_for(&key, ALL_FIELDS, PLAIN)),
            (
                "signed once more",
                signed_for(&key, &format!("{ALL_FIELDS}:{ALL_FIELDS}"), PLAIN),
            ),
            (
                "signed often",
                signed_for(&key, &[ALL_FIELDS; 5].join(":"), PLAIN),
            ),
        ];
        // Named although it is not there. A message has to have a From.
        if name != "From" {
            messages.push(("absent", signed_for(&key, ALL_FIELDS, &without)));
        }
        for (what, signed) in messages {
            assert_eq!(results(&resolver, &signed).await, both("pass", "pass"));
            let (head, body) = signed.split_once("\r\n\r\n").unwrap();
            for field in ways_to_write(name) {
                for message in [
                    format!("{field}\r\n{signed}"),
                    format!("{field}\n{signed}"),
                    format!("{head}\r\n{field}\r\n\r\n{body}"),
                    signed.replacen("\r\nTo:", &format!("\r\n{field}\r\nTo:"), 1),
                ] {
                    let (dkim, dmarc) = results(&resolver, &(RECEIVED.to_owned() + &message)).await;
                    if dkim == "pass" || !["reject", "quarantine"].contains(&&*dmarc) {
                        wrong.push(format!("{what} {name} {field:?}: {dkim} {dmarc}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Whatever is added or changed, a message that passes shows what was signed.
#[tokio::test]
async fn readers_show_what_was_signed_in_all_that_passes() {
    use crate::{mime_section, trace_headers};
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let mut random = StdRng::seed_from_u64(815);
    let more = format!("{ALL_FIELDS}:{ALL_FIELDS}");
    let mut passed = 0;
    for round in 0..4_000 {
        // Each message lacks some fields, though never the From.
        let sent: String = PLAIN
            .split_inclusive("\r\n")
            .filter(|line| !line.contains(": ") || line.starts_with("From") || random.gen_bool(0.7))
            .collect();
        let names = [ALL_FIELDS, &more][round % 2];
        let mut message = signed_for(&key, names, &sent);
        for _ in 0..random.gen_range(0..3) {
            let name = SINGLE_FIELDS[random.gen_range(0..SINGLE_FIELDS.len())];
            let mut ways = ways_to_write(name);
            ways.extend(["X: y".into(), format!("X-{name}: y"), " y".into()]);
            ways.push(format!(" {name}: y"));
            let field = &ways[random.gen_range(0..ways.len())];
            let ends: Vec<_> = message
                .match_indices('\n')
                .map(|(at, _)| at + 1)
                .chain([0])
                .collect();
            message.insert_str(
                ends[random.gen_range(0..ends.len())],
                &format!("{field}{}", ["\r\n", "\n"][random.gen_range(0..2)]),
            );
        }
        message.insert_str(0, RECEIVED);
        let (dkim, dmarc) = results(&resolver, &message).await;
        if dkim != "pass" {
            // The latter if nobody can tell who wrote it.
            assert!(["reject", "quarantine"].contains(&&*dmarc), "{message:?}");
            continue;
        }
        passed += 1;
        let data = message.as_bytes();
        for name in SINGLE_FIELDS {
            let signed = mime_section::header_text(sent.as_bytes(), name);
            assert_eq!(mime_section::header_text(data, name), signed, "{message:?}");
            let traced = trace_headers::values(data, name).last();
            let traced = traced.map(|value| String::from_utf8_lossy(value).trim().to_string());
            assert_eq!(traced, signed, "{message:?}");
            let decoded = crate::mime::parse_headers(data).remove(&name.to_lowercase());
            assert_eq!(decoded, signed, "{message:?}");
            assert_eq!(read_elsewhere(&message, name), signed, "{message:?}");
        }
    }
    assert!(passed > 1_000, "{passed}");
}

/// Fields that a signature does not name, or that are in no place where a
/// reader looks for them, leave its result as it is.
#[tokio::test]
async fn oddly_written_fields_nobody_signed_change_nothing() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    let odd = PLAIN.replace("Subject:", "Subject :");
    for message in [
        signed_for(&key, "from:to:date", &odd),
        signed_for(&key, "from:to", &PLAIN.replace("Date:", "Date\t:")),
        format!(
            "X-Subject : x\r\nTo : c\r\n{}",
            signed_for(&key, ALL_FIELDS, PLAIN)
        ),
        signed_for(
            &key,
            ALL_FIELDS,
            &format!("{PLAIN}Subject : in the body\r\n"),
        ),
        signed_for(
            &key,
            ALL_FIELDS,
            &format!("X-Note: a\r\n Subject: b\r\n{PLAIN}"),
        ),
        // The same words are no difference.
        format!("Subject : hi\r\n{}", signed_for(&key, ALL_FIELDS, PLAIN)),
    ] {
        assert_eq!(
            results(&resolver, &message).await,
            both("pass", "pass"),
            "{message}"
        );
    }
    // mail-auth does not find what the signer did, as before.
    let signed = signed_for(&key, "from:subject", &odd);
    assert_eq!(results(&resolver, &signed).await.1, "reject");
}

const TAGS: &str = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=sender.test; s=k1; \
     h=from:subject:to:date; bh=BH";
const NAMES: &str = "from:subject:to:date";

/// [`PLAIN`] with a signature whose tags are `tags`, and the results.
async fn tagged(
    resolver: &MessageAuthenticator,
    key: &PKey<Private>,
    tags: &str,
) -> (String, String) {
    let digest = match tags.contains("sha1") {
        true => MessageDigest::sha1(),
        false => MessageDigest::sha256(),
    };
    let signed = second::sign_tags(key, digest, tags, NAMES, PLAIN.as_bytes());
    results(resolver, &String::from_utf8(signed).unwrap()).await
}

/// Every way in which signers in use write their tags.
#[tokio::test]
async fn signatures_of_ordinary_signers_count() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    for tags in [
        TAGS.to_string(),
        // Fields listed more often than they are there, or not there at all.
        TAGS.replace(
            "h=from",
            "h=cc:from:from:list-id:x-ms-exchange-senderadcheck",
        ),
        // In any order, folded anywhere, and with an empty tag at the end.
        " s=k1; d=sender.test; t=1700000000;\r\n\tx=9999999999;\r\n h=From:\r\n Subject:To\r\n\t :Date;\r\n \
             bh=BH; c=relaxed/relaxed;\r\n a=rsa-sha256;\r\n v=1;"
            .to_string(),
        format!("{TAGS};q=dns/txt;i=@sender.test;t=1700000000;dara=example"),
        format!("{TAGS}; q=dns; i=news@mail.sender.test; fh=abc+/=; darn=us.test"),
        format!("{TAGS}; i=bounce=2Bx=3Dus.test@sender.test; cv=none"),
        TAGS.replace("; d=", ";; d=") + "; ",
        TAGS.replace("v=1", "V=1").replace("d=sender", "D = Sender"),
        TAGS.replace("rsa-sha256", "RSA-SHA256"),
        TAGS.replace("s=k1", "s=K1"),
        TAGS.replace("sender.test;", "sender.\r\n\t test;"),
        format!("{TAGS}; i=x@Sub.Sender.test"),
        format!("{TAGS}; i=a=40b@sender.test"),
        // The dot that ends a name in DNS, and what is no address.
        format!("{TAGS}; i=a@sender.test."),
        format!("{TAGS}; i="),
        format!("{TAGS}; i=@"),
        format!("{TAGS}; i=ann"),
        format!("{TAGS}; i=sender.test"),
        // Without a value, as if they were not there.
        format!("{TAGS}; q=; x=; t=; l=; z="),
        format!("q=; x= ;t=;\r\n l=\r\n ;{TAGS}"),
        format!("{TAGS}; l="),
        // Names that the RFC does not allow, but nobody goes by.
        format!("{TAGS}; x-foo=1; x.foo=2; 1x=3; _=4; b-h=5; d.=6"),
        format!("{TAGS}; foo=1; Foo=2; FOO=3"),
        format!("{TAGS}; z=From:a|To:b=3Bc; unknown_1=x=y"),
        format!("{TAGS}; q=other:DNS/txt"),
        TAGS.replace("h=from", &format!("h={}from", "x:".repeat(200))),
        TAGS.to_string() + &(0..100).map(|n| format!("; x{n}=1")).collect::<String>(),
    ] {
        assert_eq!(
            tagged(&resolver, &key, &tags).await,
            both("pass", "pass"),
            "{tags}"
        );
    }
}

/// RFC 6376 sections 3.2, 3.5 and 6.1.1, and RFC 8301.
#[tokio::test]
async fn a_signature_that_is_not_written_as_the_rfc_has_it_does_not_count() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record).await;
    for tags in [
        TAGS.replace("d=sender.test", "d=other.test; d=sender.test"),
        TAGS.replace("d=sender.test", "d=other.test; D=sender.test"),
        TAGS.replace("h=from", "h=subject; h=from"),
        TAGS.replace("bh=BH", "bh=AAAA; bh=BH"),
        format!("{TAGS}; other=1; other=1"),
        format!("{TAGS}; b=AAAA"),
        format!("{TAGS}; no tag"),
        format!("{TAGS}; n o=y"),
        format!("{TAGS}; b h=AAAA"),
        format!("{TAGS}; =y"),
        format!("{TAGS}; x-foo=1; x-foo=1"),
        TAGS.replace("v=1; ", ""),
        TAGS.replace("v=1", "v=1.0"),
        TAGS.replace("a=rsa-sha256; ", ""),
        TAGS.replace("sha256", "sha1"),
        format!("{TAGS}; i=@other.test"),
        format!("{TAGS}; i=@notsender.test"),
        format!("{TAGS}; i=@other.test."),
        format!("{TAGS}; i=a@sender.test@other.test"),
        format!("{TAGS}; x=2000z"),
        format!("{TAGS}; X=; x=9999999999"),
        format!("{TAGS}; t=-1"),
        format!("{TAGS}; l=1z"),
        format!("{TAGS}; q=http/x"),
        TAGS.replace("s=k1", "s=k1\\."),
        TAGS.replace("d=sender.test", "d=sender\\.test"),
        TAGS.replace("s=k1", "s=k1..x"),
        TAGS.replace("s=k1", &format!("s={}", "k".repeat(64))),
        TAGS.replace("h=from", &format!("h={}from", "x:".repeat(300))),
    ] {
        let (dkim, dmarc) = tagged(&resolver, &key, &tags).await;
        // "none" for what mail-auth itself cannot read.
        assert!(
            ["permerror", "neutral", "none"].contains(&&*dkim),
            "{dkim} {tags}"
        );
        assert_eq!(dmarc, "reject", "{tags}");
        // It is no obstacle to another one.
        let good = signed_for(&key, ALL_FIELDS, PLAIN);
        let signed =
            second::sign_tags(&key, MessageDigest::sha256(), &tags, NAMES, good.as_bytes());
        let signed = String::from_utf8(signed).unwrap();
        assert_eq!(
            results(&resolver, &signed).await,
            both("pass", "pass"),
            "{tags}"
        );
    }
}

/// What passes for other purposes may still leave open who wrote the message.
#[tokio::test]
async fn a_proof_covers_what_a_reader_goes_by() {
    const NEEDED: &str = "from:subject:date:to:content-type";
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    let tested = ours.dns_record.replace("p=", "t=y; p=");
    let tested = publish(tested).await;
    let proves = async |resolver: &MessageAuthenticator, signed: &str, sender: &str| {
        let results = analyze(resolver, signed.as_bytes(), sender).await;
        assert_eq!(results.dkim.as_deref(), Some("pass"), "{signed}");
        results.prove_sender(sender)
    };
    let sender = "a@sender.test";
    let signed = signed_for(&key, NEEDED, PLAIN);
    assert!(proves(&resolver, &signed, sender).await);
    assert!(!proves(&resolver, &signed, "a@sub.sender.test").await);
    assert!(!proves(&resolver, &signed, "").await);
    assert!(!proves(&tested, &signed, sender).await);
    for name in ["subject", "date", "to", "content-type"] {
        let names = NEEDED.replace(&format!(":{name}"), "");
        let signed = signed_for(&key, &names, PLAIN);
        assert!(!proves(&resolver, &signed, sender).await, "{names}");
        // Not when the message has no such field.
        let without: String = PLAIN
            .split_inclusive("\r\n")
            .filter(|line| !line.to_lowercase().starts_with(&format!("{name}:")))
            .collect();
        assert!(without.len() < PLAIN.len());
        let signed = signed_for(&key, &names, &without);
        assert!(proves(&resolver, &signed, sender).await, "{names}");
    }
    // A second one, which the signature does not cover.
    let more = PLAIN.replace("To: ", "To: c@us.test\r\nTo: ");
    let signed = signed_for(&key, NEEDED, &more);
    assert!(!proves(&resolver, &signed, sender).await);
    // Only the start of the body.
    let head = "From: a@sender.test\r\nSubject: hi\r\n\r\n";
    for (extra, proved) in [("", true), (" l=6;", false)] {
        let message = [head, "text\r\n"].concat();
        let mut signed = second::sign(&key, "relaxed/simple", extra, message.as_bytes());
        if !proved {
            signed.extend_from_slice(b"and more\r\n");
        }
        let signed = String::from_utf8(signed).unwrap();
        let results = analyze(&resolver, signed.as_bytes(), sender).await;
        assert_eq!(results.prove_sender(sender), proved, "{extra} {results:?}");
    }
}

/// RFC 6376 section 3.6.1 and RFC 8301 section 3.2.
#[tokio::test]
async fn a_key_has_to_be_long_enough_and_meant_for_mail() {
    let (key, ours) = rsa_key(1024);
    let signed = signed_for(&key, ALL_FIELDS, PLAIN);
    let public = ours.dns_record.split_once("p=").unwrap().1;
    for (record, dkim) in [
        // As they are found: with little in them, in any order, with notes, and
        // with tags of older standards that mean nothing any more.
        ("p=KEY", "pass"),
        ("v=DKIM1; p=KEY;", "pass"),
        ("k=rsa; p=KEY", "pass"),
        ("v=DKIM1;k=rsa;p=KEY;;", "pass"),
        ("v=DKIM1; g=*; k=rsa; p=KEY", "pass"),
        ("v=DKIM1; g=; k=rsa; p=KEY", "pass"),
        ("v=DKIM1; g=somebody; p=KEY", "pass"),
        ("v=DKIM1; k=RSA; n=a note, no tag; p=KEY", "pass"),
        ("v=DKIM1; k=; p=KEY", "pass"),
        ("v=DKIM1; t=y; p=KEY", "pass"),
        ("v=DKIM1; t=y:s; p=KEY", "pass"),
        ("v=DKIM1; t=y; t=s; p=KEY", "pass"),
        ("v=DKIM1; k=rsa; k=rsa; p=KEY", "pass"),
        ("v=DKIM1; s=email; p=KEY", "pass"),
        ("v=DKIM1; s=other : *; p=KEY", "pass"),
        ("v=DKIM1; s=; h=; p=KEY", "pass"),
        ("v=DKIM1; h=sha1:SHA256; p=KEY", "pass"),
        ("v=DKIM1; s=tlsrpt; p=KEY", "permerror"),
        ("v=DKIM1; h=sha1; p=KEY", "permerror"),
        ("v=DKIM1; k=other; p=KEY", "permerror"),
        ("v=DKIM2; p=KEY", "permerror"),
        ("v=DKIM1; p=", "permerror"),
        ("v=DKIM1", "permerror"),
        ("v=spf1 -all", "permerror"),
        // The key is not of the kind that the signature needs.
        ("v=DKIM1; k=ed25519; p=KEY", "fail"),
    ] {
        let resolver = publish(record.replace("KEY", public)).await;
        assert_eq!(results(&resolver, &signed).await.0, dkim, "{record}");
    }
    for (bits, dkim) in [
        (1016, "fail"),
        (1023, "fail"),
        (1025, "pass"),
        (3072, "pass"),
    ] {
        let (key, ours) = rsa_key(bits);
        let resolver = publish(ours.dns_record).await;
        let signed = signed_for(&key, ALL_FIELDS, PLAIN);
        assert_eq!(results(&resolver, &signed).await.0, dkim, "{bits}");
    }
}

fn from_hex(text: &str) -> Vec<u8> {
    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(byte).collect()
}

/// For such a key a signature can be written without knowing any secret.
#[tokio::test]
async fn an_ed25519_key_that_fits_any_signature_is_refused() {
    let nothing = from_hex(&("01".to_owned() + &"00".repeat(31)));
    // With this key, this is a signature of every message.
    let value = BASE64.encode([&*nothing, &[0; 32]].concat());
    let tags = TAGS.replace("rsa-sha256", "ed25519-sha256");
    let hash = hash("text\r\n");
    let message = format!(
        "DKIM-Signature: {}; b={value}\r\n{PLAIN}",
        tags.replace("BH", &hash)
    );
    // Computed from the curve in Python: the eight points, in each way to
    // write them.
    let mut keys = vec![nothing];
    for point in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        keys.push(from_hex(point));
    }
    for mut key in keys {
        for sign in [0, 0x80] {
            key[31] |= sign;
            assert!(has_small_order(&key), "{key:02x?}");
            let record = format!("v=DKIM1; k=ed25519; p={}", BASE64.encode(&key));
            let resolver = publish(record).await;
            assert_eq!(
                results(&resolver, &message).await,
                both("permerror", "reject"),
                "{key:02x?}"
            );
        }
    }
    for _ in 0..200 {
        let key = PKey::generate_ed25519().unwrap().raw_public_key().unwrap();
        assert!(!has_small_order(&key));
    }
    assert!(!has_small_order(&[]));
    assert!(!has_small_order(&[0; 31]));
    assert!(!has_small_order(&[0; 33]));
}

const ARC_TAGS: &str = "a=rsa-sha256; c=relaxed/relaxed; d=sender.test; s=k1; \
     h=from:subject:to:date; bh=BH";
const SEAL_TAGS: &str = "a=rsa-sha256; d=sender.test; s=k1";

async fn arc_result(resolver: &MessageAuthenticator, message: &[u8]) -> String {
    let results = analyze(resolver, message, "a@other.test").await;
    results.arc.unwrap()
}

/// The rules for DKIM hold for the last set, and those for seals for each
/// (RFC 8617 sections 4.1.2, 4.1.3 and 5.2).
#[tokio::test]
async fn arc_sets_follow_the_same_rules() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    let seal =
        |tags: &str, seal: &str, message: &[u8]| second::seal(&key, tags, NAMES, seal, message);
    let one = seal(ARC_TAGS, SEAL_TAGS, PLAIN.as_bytes());
    let two = seal(ARC_TAGS, SEAL_TAGS, &one);
    assert_eq!(arc_result(&resolver, &one).await, "pass");
    assert_eq!(arc_result(&resolver, &two).await, "pass");
    // As the large mailbox providers write theirs.
    for (tags, seal_tags) in [
        (
            format!("{ARC_TAGS}; fh=AbC+/1=; t=1700000000; dara=example"),
            format!("{SEAL_TAGS}; t=1700000000"),
        ),
        (format!("v=1; {ARC_TAGS}"), SEAL_TAGS.to_string()),
        (
            format!("{ARC_TAGS}; q=; x=; t=; l="),
            format!("{SEAL_TAGS}; t=; x-foo=1"),
        ),
        (
            ARC_TAGS.replace(
                "h=from",
                "h=dkim-signature:x-ms-exchange-senderadcheck:from:from",
            ),
            SEAL_TAGS.to_string(),
        ),
    ] {
        let sealed = seal(&tags, &seal_tags, &one);
        assert_eq!(arc_result(&resolver, &sealed).await, "pass", "{tags}");
    }
    for (tags, seal_tags) in [
        (ARC_TAGS.replace("from:", ""), SEAL_TAGS.to_string()),
        (
            ARC_TAGS.replace("a=rsa-sha256; ", ""),
            SEAL_TAGS.to_string(),
        ),
        (format!("{ARC_TAGS}; d=sender.test"), SEAL_TAGS.to_string()),
        (format!("{ARC_TAGS}; x=20z"), SEAL_TAGS.to_string()),
        (
            ARC_TAGS.replace("h=from", &format!("h={}from", "x:".repeat(300))),
            SEAL_TAGS.to_string(),
        ),
        (ARC_TAGS.to_string(), format!("{SEAL_TAGS}; s=k1")),
        (ARC_TAGS.to_string(), format!("{SEAL_TAGS}; t=20z")),
        (
            ARC_TAGS.to_string(),
            SEAL_TAGS.replace("a=rsa-sha256; ", ""),
        ),
    ] {
        let names = ["subject:to:date", NAMES][usize::from(tags.contains("from"))];
        for before in [PLAIN.as_bytes(), &one] {
            let sealed = second::seal(&key, &tags, names, &seal_tags, before);
            let arc = arc_result(&resolver, &sealed).await;
            assert_eq!(arc, "fail", "{tags} {seal_tags}");
        }
    }
    // Something else is shown than what was sealed.
    for added in ["Subject: other\r\n", "Subject : other\r\n"] {
        let changed = [added.as_bytes(), &one].concat();
        assert_eq!(arc_result(&resolver, &changed).await, "fail");
    }
    // The same keys count.
    for (record, arc) in [
        (without_null(&key, ""), "pass"),
        (
            ours.dns_record.replace("k=rsa;", "k=rsa; s=tlsrpt;"),
            "permerror",
        ),
    ] {
        let resolver = publish(record).await;
        assert_eq!(arc_result(&resolver, &two).await, arc);
    }
}

/// A resolver with `record` for each key in sender.test, a failure for keys in
/// failing.test, and the names of the keys it was asked for.
async fn counting(record: String) -> (MessageAuthenticator, Arc<Mutex<Vec<String>>>) {
    let record: &'static str = Box::leak(record.into_boxed_str());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let noted = asked.clone();
    let resolver = dns(move |name| {
        if name.contains("._domainkey.") {
            let mut asked = noted.lock().unwrap();
            // The library asks again when a server fails.
            if !asked.iter().any(|it| it == name) {
                asked.push(name.to_string());
            }
        }
        match name {
            "_dmarc.sender.test" | "_dmarc.failing.test" => (NOERROR, "v=DMARC1; p=reject"),
            _ if name.ends_with("_domainkey.sender.test") => (NOERROR, record),
            _ if name.ends_with("_domainkey.failing.test") => (SERVFAIL, ""),
            _ => (NXDOMAIN, ""),
        }
    })
    .await;
    (resolver, asked)
}

/// The signature of the author counts, whatever else is there.
#[tokio::test]
async fn a_message_has_a_limited_number_of_signatures_checked() {
    let (key, ours) = rsa_key(1024);
    let good = signed_for(&key, ALL_FIELDS, PLAIN);
    let field = good.split_inclusive("\r\n").next().unwrap();
    let many = |count: usize, change: &dyn Fn(usize) -> String| -> String {
        (0..count).map(change).collect()
    };
    let of_others = |count| {
        many(count, &|n| {
            field.replace("d=sender.test", &format!("d=d{n}.other.test"))
        })
    };
    let of_body = many(300, &|n| {
        field
            .replace("s=k1", &format!("s=b{n}"))
            .replace("bh=", "bh=AAAA")
    });
    for (before, after, asked_for, unchecked) in [
        (String::new(), String::new(), 1, 0),
        (of_others(9), String::new(), 10, 0),
        (of_others(10), String::new(), 10, 1),
        (of_others(300), String::new(), 10, 291),
        (String::new(), of_others(300), 10, 291),
        // Those that fail as they are take no place.
        (of_body.clone(), of_body, 1, 0),
    ] {
        // One each time, for they keep what they were told.
        let (resolver, asked) = counting(ours.dns_record.clone()).await;
        let message = format!("{before}{good}").replacen(PLAIN, &format!("{after}{PLAIN}"), 1);
        let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
        assert_eq!(results.dkim.as_deref(), Some("pass"));
        assert_eq!(results.dmarc.as_deref(), Some("pass"));
        assert_eq!(asked.lock().unwrap().len(), asked_for);
        let neutral = results
            .dkim_signatures
            .iter()
            .filter(|s| s.result == "neutral" && s.selector == "k1");
        assert_eq!(neutral.count(), unchecked);
        match unchecked {
            0 => assert!(results.signature_limits.is_empty()),
            _ => assert_eq!(
                results.signature_limits,
                [format!(
                    "DKIM signatures not checked: {unchecked}, because at most 10 of a message \
                     are, those of the author's domain first"
                )]
            ),
        }
    }
    // Those of the author's own domain are limited all the same.
    let (resolver, asked) = counting(ours.dns_record.clone()).await;
    let own = many(300, &|n| field.replace("s=k1", &format!("s=k{n}")));
    let message = format!("{own}{PLAIN}");
    let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
    assert_eq!(results.dkim_signatures.len(), 300);
    assert_eq!(asked.lock().unwrap().len(), MAX_SIGNATURES);
    // Several with one key ask for it once.
    let (resolver, asked) = counting(ours.dns_record.clone()).await;
    let same = field.repeat(5) + PLAIN;
    let results = analyze(&resolver, same.as_bytes(), "a@other.test").await;
    assert!(results.dkim_signatures.iter().all(|s| s.result == "pass"));
    assert_eq!(asked.lock().unwrap().len(), 1);
    // The other limit is in the log too.
    let long = TAGS.replace("h=from", &format!("h={}from", "x:".repeat(300)));
    let long = second::sign_tags(&key, MessageDigest::sha256(), &long, NAMES, good.as_bytes());
    let results = analyze(&resolver, &long, "a@other.test").await;
    assert_eq!(results.dkim.as_deref(), Some("pass"));
    assert_eq!(
        results.signature_limits,
        ["signatures that do not count: 1, because each names more than 256 header fields"]
    );
}

/// The result of one signature says nothing about another one, and a failure
/// that may pass is never made one that stays.
#[tokio::test]
async fn a_key_that_cannot_be_looked_up_now_is_a_failure_for_now() {
    let (key, _) = rsa_key(1024);
    let (resolver, asked) = counting(without_null(&key, "")).await;
    let good = signed_for(&key, ALL_FIELDS, PLAIN);
    let field = good.split_inclusive("\r\n").next().unwrap();
    let failing = field.replace("d=sender.test", "d=failing.test");
    let wrong = field.replace("s=k1", "s=k2");
    let old = format!("{}x=1000;{}", &field[..16], &field[16..]);
    let message = format!("{old}{failing}{wrong}{good}");
    let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
    let each: Vec<_> = results.dkim_signatures.iter().map(|s| &*s.result).collect();
    assert_eq!(each, ["temperror", "fail", "pass", "neutral"]);
    assert_eq!(results.dmarc.as_deref(), Some("pass"));
    assert!(!results.dmarc_undecided);
    assert_eq!(asked.lock().unwrap().len(), 3);

    // The key of the author's domain is the one that cannot be had: the
    // message is to come again, whatever the other signatures are.
    let from_failing = PLAIN.replace("a@sender.test", "a@failing.test");
    for others in ["", &*wrong, &*old, &*wrong.repeat(20)] {
        let message = format!("{others}{failing}{from_failing}");
        let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
        assert_eq!(results.dkim.as_deref(), Some("temperror"), "{others}");
        assert!(results.dmarc_undecided, "{others}");
    }
    // The key of somebody else's signature decides nothing.
    let message = format!("{failing}{old}{PLAIN}");
    let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
    assert_eq!(results.dkim.as_deref(), Some("temperror"));
    assert_eq!(results.dmarc.as_deref(), Some("reject"));
    assert!(!results.dmarc_undecided);

    let failing = SEAL_TAGS.replace("sender.test", "failing.test");
    let sealed = second::seal(&key, ARC_TAGS, NAMES, &failing, PLAIN.as_bytes());
    assert_eq!(arc_result(&resolver, &sealed).await, "temperror");
    let sealed = second::seal(&key, ARC_TAGS, NAMES, SEAL_TAGS, &sealed);
    assert_eq!(arc_result(&resolver, &sealed).await, "temperror");
}

/// RFC 8617 sections 4.2.1 and 5.2.
#[tokio::test]
async fn a_chain_has_at_most_fifty_sets_and_ends_with_a_key_that_is_missing() {
    let (key, ours) = rsa_key(1024);
    let (resolver, asked) = counting(ours.dns_record).await;
    let mut chain = PLAIN.as_bytes().to_vec();
    for n in 1..=50 {
        let tags = SEAL_TAGS.replace("s=k1", &format!("s=k{n}"));
        chain = second::seal(&key, ARC_TAGS, NAMES, &tags, &chain);
        if [1, 2, 3, 10, 49].contains(&n) {
            assert_eq!(arc_result(&resolver, &chain).await, "pass", "{n}");
        }
    }
    let results = analyze(&resolver, &chain, "a@other.test").await;
    assert_eq!(results.arc.as_deref(), Some("pass"));
    assert!(results.signature_limits.is_empty());
    assert_eq!(asked.lock().unwrap().len(), 50);

    asked.lock().unwrap().clear();
    let more = second::seal(&key, ARC_TAGS, NAMES, SEAL_TAGS, &chain);
    let results = analyze(&resolver, &more, "a@other.test").await;
    assert_eq!(results.arc.as_deref(), Some("fail"));
    assert_eq!(
        results.signature_limits,
        ["the ARC chain does not count, because it has more than 50 sets"]
    );
    // Nobody is asked about a message that was changed since, as mailing
    // lists do.
    let changed = [&*chain, b"more\r\n"].concat();
    assert_ne!(arc_result(&resolver, &changed).await, "pass");
    let text = String::from_utf8(chain).unwrap();
    let broken = text.replacen("i=50; cv=pass", "i=50; cv=fail", 1);
    assert_ne!(broken, text);
    assert_ne!(arc_result(&resolver, broken.as_bytes()).await, "pass");
    assert_eq!(asked.lock().unwrap().len(), 0);

    let nowhere = SEAL_TAGS.replace("d=sender.test", "d=nowhere.test");
    let three = (0..3).fold(PLAIN.as_bytes().to_vec(), |message, n| {
        let tags = nowhere.replace("s=k1", &format!("s=n{n}"));
        second::seal(&key, ARC_TAGS, NAMES, &tags, &message)
    });
    assert_eq!(arc_result(&resolver, &three).await, "permerror");
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked, ["n2._domainkey.nowhere.test"]);
}

/// Somebody who writes a chain chooses the name servers for each seal. None is
/// asked for a seal before those above it are found to be good, but for three
/// times as many as were good so far.
#[tokio::test]
async fn keys_of_a_chain_are_asked_for_as_far_as_it_is_good() {
    let (key, ours) = rsa_key(1024);
    let (wrong, _) = rsa_key(1024);
    let chain = |bad: usize| {
        (1..=50).fold(PLAIN.as_bytes().to_vec(), |message, n| {
            let key = if n <= bad { &wrong } else { &key };
            let tags = SEAL_TAGS.replace("s=k1", &format!("s=k{n}"));
            second::seal(key, ARC_TAGS, NAMES, &tags, &message)
        })
    };
    // One is the key of the last signature.
    for (bad, asked_for) in [
        (50, 2),
        (49, 5),
        (47, 5),
        (46, 17),
        (35, 17),
        (34, 50),
        (1, 50),
    ] {
        let (resolver, asked) = counting(ours.dns_record.clone()).await;
        // Of a bad set the signature is bad too, and for the last it counts.
        assert_eq!(arc_result(&resolver, &chain(bad)).await, "fail", "{bad}");
        assert_eq!(asked.lock().unwrap().len(), asked_for, "{bad}");
    }

    // A server that never answers is waited for once.
    let record: &'static str = Box::leak(ours.dns_record.into_boxed_str());
    let asked = Arc::new(Mutex::new(HashSet::new()));
    let noted = asked.clone();
    let resolver = dns(move |name| {
        if name.contains("._domainkey.") {
            noted.lock().unwrap().insert(name.to_string());
        }
        match name {
            "k1._domainkey.sender.test" | "k50._domainkey.sender.test" => (NOERROR, record),
            _ if name.contains("._domainkey.") => (SILENT, ""),
            _ => (NXDOMAIN, ""),
        }
    })
    .await;
    // The first set has the key of the last signature, so it is not one more.
    let good = chain(0);
    let started = std::time::Instant::now();
    assert_eq!(arc_result(&resolver, &good).await, "temperror");
    let one_silent = started.elapsed();
    assert_eq!(asked.lock().unwrap().len(), 5);
    // The stub's resolver waits two seconds for an answer, and asks twice.
    assert!(one_silent.as_secs() < 8, "{one_silent:?}");
}

/// RFC 6376 section 8.15: what we sign says how many fields there are.
#[tokio::test]
async fn our_signatures_name_single_fields_once_more_than_they_are_there() {
    let (key, ours) = rsa_key(1024);
    let resolver = publish(ours.dns_record.clone()).await;
    let plain = format!(
        "Received: from a by b\r\nCc: c@us.test\r\nReferences: <1@a>\r\nReceived: from b by c\r\n\
         Message-ID: <2@a>\r\n{PLAIN}"
    );
    let signature = dkim_signature(&ours, plain.as_bytes()).unwrap();
    let signed = signature.clone() + &plain;
    assert!(second::verify(&key, signed.as_bytes()));
    assert_eq!(results(&resolver, &signed).await, both("pass", "pass"));
    let named = tag(signed.as_bytes(), "dkim-signature:", "h").to_lowercase();
    let named: Vec<_> = named.split(':').collect();
    let once_more = [
        "From",
        "To",
        "Cc",
        "Subject",
        "Date",
        "Reply-To",
        "Message-ID",
        "Content-Type",
        "Content-Transfer-Encoding",
    ];
    let times = |name: &str| {
        let name = name.to_lowercase();
        named.iter().filter(|named| **named == name).count()
    };
    for name in once_more {
        assert_eq!(times(name), 2, "{name}");
    }
    // Named though it is not there, but a second one does no harm.
    assert_eq!(times("MIME-Version"), 1);
    let mime = format!("MIME-Version: 1.0\r\n{plain}");
    let gateway = dkim_signature(&ours, mime.as_bytes()).unwrap() + "MIME-Version: 1.0\r\n" + &mime;
    assert!(second::verify(&key, gateway.as_bytes()));
    assert_eq!(times("References"), 1);
    // Others see it without a rule of their own: one more of these, above or
    // below, and the second implementation refuses it.
    let (head, body) = signed.split_once("\r\n\r\n").unwrap();
    for name in once_more.into_iter().chain(["MIME-Version"]) {
        let below = format!("{head}\r\n{name}: other\r\n\r\n{body}");
        assert!(!second::verify(&key, below.as_bytes()), "{name}");
        let above = format!("{signature}{name}: other\r\n{plain}");
        assert!(!second::verify(&key, above.as_bytes()), "{name}");
    }
    // What servers and mailing lists on the way add changes nothing.
    for added in [
        "Received: from c by d",
        "Return-Path: <a@sender.test>",
        "Delivered-To: b@us.test",
        "Authentication-Results: us.test; dkim=pass",
        "ARC-Seal: i=1; cv=none; b=x",
        "ARC-Message-Signature: i=1; b=x",
        "ARC-Authentication-Results: i=1; us.test",
        "DKIM-Signature: v=1; b=x",
        "List-Id: <l.other.test>",
        "List-Unsubscribe: <mailto:l@other.test>",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
        "List-Post: <mailto:l@other.test>",
        "Resent-From: c@other.test",
        "Resent-To: d@other.test",
        "Resent-Date: Mon, 1 Jun 2026 10:00:00 +0000",
        "Resent-Message-ID: <3@other.test>",
        "Sender: l@other.test",
        "Precedence: list",
        "X-Spam-Status: No",
    ] {
        assert_eq!(times(added.split(':').next().unwrap()), 0, "{added}");
        let relayed = format!("{signature}{added}\r\n{plain}");
        assert!(second::verify(&key, relayed.as_bytes()), "{added}");
        let below = format!("{head}\r\n{added}\r\n\r\n{body}");
        assert!(second::verify(&key, below.as_bytes()), "{added}");
    }
    // A list may add these to mail that has none.
    let signature = dkim_signature(&ours, HEAD.as_bytes()).unwrap();
    for added in [
        "Reply-To: l@other.test",
        "Cc: l@other.test",
        "Content-Transfer-Encoding: 7bit",
    ] {
        let relayed = format!("{signature}{added}\r\n{HEAD}");
        assert!(second::verify(&key, relayed.as_bytes()), "{added}");
    }
    // Several of one field are all signed.
    let two = format!("To: d@us.test\r\n{PLAIN}");
    let signed = dkim_signature(&ours, two.as_bytes()).unwrap() + &two;
    assert!(second::verify(&key, signed.as_bytes()));
    let changed = signed.replace("d@us.test", "e@us.test");
    assert!(!second::verify(&key, changed.as_bytes()));
}

/// The work grows with the message, not with signatures times fields.
#[tokio::test]
async fn many_signatures_and_many_fields_are_not_multiplied() {
    let (key, ours) = rsa_key(1024);
    let (resolver, asked) = counting(ours.dns_record).await;
    let good = signed_for(&key, ALL_FIELDS, PLAIN);
    let field = good.split_inclusive("\r\n").next().unwrap();
    let fields: String = (0..5_000)
        .map(|n| format!("X-{n}: {}\r\n", "x ".repeat(100)))
        .collect();
    let bad = field.replace("bh=", "bh=AAAA").repeat(5_000);
    let message = format!("{bad}{fields}{good}");
    let results = analyze(&resolver, message.as_bytes(), "a@other.test").await;
    assert_eq!(results.dkim_signatures.len(), 5_001);
    // The header that is written for the reader has only the first ones.
    assert_eq!(results.dkim_signatures[0].result, "pass");
    assert_eq!(asked.lock().unwrap().len(), 1);
}
