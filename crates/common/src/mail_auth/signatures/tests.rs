use super::super::result_tests::{NOERROR, NXDOMAIN, analyze, dns};
use super::super::{arc_set, dkim_signature};
use super::*;
use crate::dkim::{Algorithm, DkimKey};
use openssl::hash::MessageDigest;
use openssl::pkey::Private;
use openssl::sha::sha256;
use openssl::sign::{Signer, Verifier};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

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
        ] {
            let results = mail_auth::AuthenticationResults::new("sender.test");
            let parsed = parse(&message).unwrap();
            let chain = resolver.verify_arc(&parsed).await;
            let headers = arc_set(&ours, &message, &results, &chain).unwrap();
            let sealed = [headers.as_bytes(), &message].concat();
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
