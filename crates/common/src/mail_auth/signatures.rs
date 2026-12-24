//! What rMail does itself for DKIM and ARC signatures, where mail-auth 0.11
//! departs from RFC 6376: the end of a body in relaxed form, and one way to
//! write an RSA key.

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

/// Checks the DKIM signatures of `message`, from [`parse`]. Those that fail
/// are checked again when their key is one mail-auth cannot read; `keys` is
/// where such keys are kept.
pub(super) async fn verify_dkim<'x>(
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
