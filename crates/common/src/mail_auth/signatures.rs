//! What rMail does itself for DKIM and ARC signatures, where mail-auth 0.11
//! departs from RFC 6376: the end of a body in relaxed form, one way to write
//! an RSA key, and which header fields a signature has to cover.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use mail_auth::common::crypto::CryptoError;
use mail_auth::common::parse::TxtRecordParser;
use mail_auth::common::verify::{DomainKey, VerifySignature};
use mail_auth::dkim::Canonicalization;
use mail_auth::hickory_resolver::proto::rr::RData;
use mail_auth::{
    AuthenticatedMessage, DkimOutput, DkimResult, Error, MessageAuthenticator, Parameters,
    ResolverCache, Txt,
};
use once_cell::sync::OnceCell;
use openssl::pkey::PKey;
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

/// Where `text` ends without the blanks and line ends after its last other
/// character, if there are blanks among them. In a body in relaxed form they
/// do not count: blanks go from the end of each line first, and then the empty
/// lines from the end of the body (RFC 6376 section 3.4.4). mail-auth keeps a
/// last line that only had blanks.
fn before_final_blanks(text: &[u8]) -> Option<usize> {
    let end = text
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(0, |last| last + 1);
    text[end..]
        .iter()
        .any(|byte| matches!(byte, b' ' | b'\t'))
        .then_some(end)
}

/// The part of `message` to give to a signer, so that it hashes the body in
/// relaxed form as everybody else does. The message is sent as it is.
pub(super) fn part_to_sign(message: &[u8]) -> &[u8] {
    let Some(end) = before_final_blanks(message) else {
        return message;
    };
    // Blanks at the end of the headers are none of the body.
    AuthenticatedMessage::parse(message).map_or(message, |parsed| {
        &message[..end.max(parsed.body_offset as usize)]
    })
}

/// Reads a message to check its signatures, with the body hashes they should
/// have.
pub(super) fn parse(data: &[u8]) -> Option<AuthenticatedMessage<'_>> {
    let mut message = AuthenticatedMessage::parse(data)?;
    let body = data.get(message.body_offset as usize..).unwrap_or_default();
    if let Some(end) = before_final_blanks(body) {
        // Signatures of only a part of the body (l=) are not among these.
        for (form, algorithm, _, hash) in &mut message.body_hashes {
            if *form == Canonicalization::Relaxed {
                let body = form.canonical_body(&body[..end], 0);
                *hash = algorithm.hash(body).as_ref().to_vec();
            }
        }
    }
    Some(message)
}

/// Fields a message has once (RFC 5322 section 3.6, RFC 2045) and that say
/// who wrote it, where answers go, and what is read. With more of them than a
/// signature covers, a reader may show one that nobody signed.
///
/// The others are left out, because they matter less and programs that send
/// two of them (`To` or `Cc` of a web script, `MIME-Version`) mean no harm. This
/// server's readers take the last, which is the one a signature covers.
const SINGLE_FIELDS: [&str; 6] = [
    "From",
    "Subject",
    "Date",
    "Reply-To",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// How often a signature has to name each of [`SINGLE_FIELDS`] so that it
/// covers them all, if it names them.
struct Coverage([usize; SINGLE_FIELDS.len()]);

impl Coverage {
    fn needed(data: &[u8], message: &AuthenticatedMessage<'_>) -> Self {
        /// The words of a value, for folding is no difference (RFC 6376
        /// section 3.4.2).
        fn words(value: &[u8]) -> Vec<&[u8]> {
            value
                .split(u8::is_ascii_whitespace)
                .filter(|word| !word.is_empty())
                .collect()
        }
        let readable: Vec<_> = crate::trace_headers::readable(data).collect();
        Self(SINGLE_FIELDS.map(|name| {
            let read = readable
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case(name));
            // Nobody checks such a one.
            if read.clone().any(|field| field.after_cr) {
                return usize::MAX;
            }
            let read: Vec<_> = read.map(|field| words(field.value)).collect();
            // By the name as it is written, for that is how mail-auth finds
            // what to hash. A blank before the colon hides a field from it.
            let checked: Vec<_> = message
                .headers
                .iter()
                .filter(|(field, _)| field.eq_ignore_ascii_case(name.as_bytes()))
                .map(|(_, value)| words(value))
                .collect();
            let same = |fields: &[Vec<&[u8]>]| fields.iter().all(|field| *field == fields[0]);
            if read == checked {
                // Copies say nothing new, so covering one of them will do.
                if same(&read) {
                    read.len().min(1)
                } else {
                    read.len()
                }
            } else {
                // A reader may find a field that was not checked. What it
                // shows must be what was.
                match (read.first(), checked.first()) {
                    (Some(a), Some(b)) if a == b && same(&read) && same(&checked) => 1,
                    _ => usize::MAX,
                }
            }
        }))
    }

    /// Why a signature of the fields `named` does not count, if so.
    fn refuse(&self, named: &[String]) -> Option<DkimOutput<'static>> {
        let times = |name: &str| {
            named
                .iter()
                .filter(|named| named.eq_ignore_ascii_case(name))
                .count()
        };
        // RFC 6376 sections 5.4 and 6.1.1.
        if times("From") == 0 {
            return Some(DkimOutput::perm_err(Error::MissingParameters));
        }
        // Section 8.15 leaves this to the verifier.
        SINGLE_FIELDS
            .iter()
            .zip(self.0)
            .any(|(name, needed)| (1..needed).contains(&times(name)))
            .then(|| DkimOutput::neutral(Error::NotAligned))
    }
}

/// Checks the DKIM signatures of `message`, which [`parse`] read from `data`.
/// `keys` is where keys are kept that mail-auth cannot read.
pub(super) async fn verify_dkim<'x>(
    resolver: &MessageAuthenticator,
    data: &[u8],
    message: &'x AuthenticatedMessage<'x>,
    keys: &'x OnceCell<Keys>,
) -> Vec<DkimOutput<'x>> {
    let mut output = verify_signatures(resolver, message, keys).await;
    if output.is_empty() {
        return output;
    }
    let coverage = Coverage::needed(data, message);
    for output in &mut output {
        let signature = output.signature().and_then(|checked| {
            message
                .dkim_headers
                .iter()
                .map(|field| &field.header)
                .find(|signature| std::ptr::eq(*signature, checked))
        });
        if let Some(signature) = signature
            && let Some(refused) = coverage.refuse(&signature.h)
        {
            *output = refused.with_signature(signature);
        }
    }
    output
}

/// Checks the signatures as such. Those that fail are checked again when
/// their key is one mail-auth cannot read.
async fn verify_signatures<'x>(
    resolver: &MessageAuthenticator,
    message: &'x AuthenticatedMessage<'x>,
    keys: &'x OnceCell<Keys>,
) -> Vec<DkimOutput<'x>> {
    let output = resolver.verify_dkim(message).await;
    let mut unusual = HashMap::new();
    for failed in &output {
        if let DkimResult::Fail(Error::Crypto(CryptoError::FailedVerification)) = failed.result()
            && let Some(signature) = failed.signature()
        {
            let name = signature.domain_key().to_lowercase().into_boxed_str();
            if !unusual.contains_key(&name)
                && let Some(key) = unusual_key(resolver, &name).await
            {
                unusual.insert(name, key);
            }
        }
    }
    if unusual.is_empty() {
        return output;
    }
    let keys = keys.get_or_init(|| Keys(unusual));
    resolver
        .verify_dkim(Parameters::new(message).with_txt_cache(keys))
        .await
}

/// The key at `name` when only mail-auth cannot read it. The resolver still
/// has the answer mail-auth got.
async fn unusual_key(resolver: &MessageAuthenticator, name: &str) -> Option<Txt> {
    let lookup = resolver.resolver().txt_lookup(name).await.ok()?;
    lookup.answers().iter().find_map(|record| {
        let RData::TXT(txt) = &record.data else {
            return None;
        };
        let record = with_usual_key(std::str::from_utf8(&txt.txt_data.concat()).ok()?)?;
        Some(DomainKey::parse(record.as_bytes()).ok()?.into())
    })
}

/// `record` with its RSA key written as in RFC 3279 section 2.3.1, if it was
/// not.
fn with_usual_key(record: &str) -> Option<String> {
    let mut changed = false;
    let tags: Vec<String> = record
        .split(';')
        .map(|tag| {
            match tag.split_once('=') {
                Some((name, value)) if name.trim() == "p" => usual_key(value).map(|key| {
                    changed = true;
                    format!("p={key}")
                }),
                _ => None,
            }
            .unwrap_or_else(|| tag.to_string())
        })
        .collect();
    changed.then(|| tags.join(";"))
}

/// An RSA key that leaves out the NULL after the name of its algorithm, with
/// it. Many programs read both, and it is the same key.
fn usual_key(key: &str) -> Option<String> {
    const WITHOUT_NULL: &[u8] = b"\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x03";
    let key: String = key.split_ascii_whitespace().collect();
    let key = BASE64.decode(key).ok()?;
    // The length before it takes one to three bytes.
    if !(2..=4).any(|at| {
        key.get(at..)
            .is_some_and(|key| key.starts_with(WITHOUT_NULL))
    }) {
        return None;
    }
    let key = PKey::public_key_from_der(&key).ok()?;
    Some(BASE64.encode(key.public_key_to_der().ok()?))
}

/// Keys that take the place of what DNS has.
pub(super) struct Keys(HashMap<Box<str>, Txt>);

impl ResolverCache<Box<str>, Txt> for Keys {
    fn get<Q>(&self, name: &Q) -> Option<Txt>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.get(name).cloned()
    }

    fn remove<Q>(&self, _: &Q) -> Option<Txt>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: Txt, _: std::time::Instant) {}
}

#[cfg(test)]
mod tests;
