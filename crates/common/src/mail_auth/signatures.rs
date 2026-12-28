//! What rMail does itself for DKIM and ARC signatures, where mail-auth 0.11
//! departs from RFC 6376: the end of a body in relaxed form, how a signature
//! and its key have to be written, which header fields a signature has to
//! cover, and how many are looked at.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use mail_auth::arc::ArcError;
use mail_auth::common::crypto::{CryptoError, HashAlgorithm};
use mail_auth::common::parse::TxtRecordParser;
use mail_auth::common::verify::{DomainKey, VerifySignature};
use mail_auth::dkim::{Canonicalization, DkimError, Signature};
use mail_auth::hickory_resolver::proto::rr::{Name, RData};
use mail_auth::{
    ArcOutput, AuthenticatedMessage, DkimOutput, DkimResult, DnsError, Error, MessageAuthenticator,
    Parameters, ResolverCache, Txt,
};
use openssl::pkey::PKey;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};

mod tags;

use tags::Tags;

/// DKIM signatures of one message whose keys are looked up. Each may cost a
/// question to name servers the sender chose; mail has one to four of them.
/// RFC 6376 section 6.1 leaves the limit to the verifier.
pub(super) const MAX_SIGNATURES: usize = 10;
/// Fields that one signature may name. Signers name each once or twice.
const MAX_NAMED_FIELDS: usize = 256;
/// ARC sets of one message (RFC 8617 section 5.2).
const MAX_ARC_SETS: usize = 50;
/// Keys for one message that are looked up at the same time.
const LOOKUPS_AT_ONCE: usize = 10;
/// Keys of older ARC seals to ask for, for each seal that proved good. Every
/// step checks the newer seals again: with 3 a chain of 50 takes less than
/// twice the time of checking it once, and with 1 three times as long.
const SEALS_FOR_A_GOOD_ONE: usize = 3;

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
    fn check(&self, named: &[String]) -> Result<(), DkimResult> {
        let times = |name: &str| {
            named
                .iter()
                .filter(|named| named.eq_ignore_ascii_case(name))
                .count()
        };
        // RFC 6376 sections 5.4 and 6.1.1.
        if times("From") == 0 {
            return Err(DkimResult::PermError(Error::MissingParameters));
        }
        // Section 8.15 leaves this to the verifier.
        let uncovered = SINGLE_FIELDS
            .iter()
            .zip(self.0)
            .any(|(name, needed)| (1..needed).contains(&times(name)));
        match uncovered {
            true => Err(DkimResult::Neutral(Error::NotAligned)),
            false => Ok(()),
        }
    }
}

/// The signatures of a message, with the keys to check them.
pub(super) struct Signatures<'x> {
    /// With only those DKIM signatures that are worth checking.
    message: AuthenticatedMessage<'x>,
    /// The others, and why.
    refused: Vec<(Signature, DkimResult)>,
    /// Why the ARC sets do not count, if that is known without their keys.
    refused_arc: Option<Error>,
    keys: Keys,
    /// How many DKIM signatures there are above [`MAX_SIGNATURES`].
    unchecked: usize,
    /// What was not checked because of a limit, for the log.
    pub(super) limits: Vec<String>,
}

impl<'x> Signatures<'x> {
    /// Chooses what to check in `message`, which [`parse`] read from `data`,
    /// and looks up the keys. `authors` are the domains it says it is from:
    /// their signatures go first, for DMARC only counts those.
    pub(super) async fn read(
        resolver: &MessageAuthenticator,
        data: &[u8],
        mut message: AuthenticatedMessage<'x>,
        authors: &[String],
    ) -> Self {
        let mut this = Self {
            message: AuthenticatedMessage::default(),
            refused: Vec::new(),
            refused_arc: None,
            keys: Keys::default(),
            unchecked: 0,
            limits: Vec::new(),
        };
        if message.dkim_headers.is_empty() && message.ams_headers.is_empty() {
            this.message = message;
            return this;
        }
        for field in &mut message.dkim_headers {
            field.header.i = usual_signer(&field.header.i);
        }
        let coverage = Coverage::needed(data, &message);
        this.choose(&mut message, &coverage, authors);
        let mut names: Vec<_> = message
            .dkim_headers
            .iter()
            .map(|field| field.header.domain_key())
            .collect();
        this.refused_arc = refuse_chain(&message, &coverage);
        let arc_counts = this.refused_arc.is_none();
        if let (Some(last), Some(seal)) = (message.ams_headers.last(), message.as_headers.last())
            && arc_counts
            && this.keys.lack_one(resolver, &message).await
        {
            // The last set and its seal first: most chains that do not count
            // fail there.
            names.extend([last.header.domain_key(), seal.header.domain_key()]);
        }
        this.note_limits(&message);
        this.keys.look_up(resolver, names).await;
        // Then from the newest seal down, some more for each that has proved
        // good so far: whoever writes a chain has to seal it for the next
        // questions, and a long one does not take a turn for every set.
        let mut good = 1;
        loop {
            let mut names = Vec::new();
            for seal in message.as_headers.iter().rev().filter(|_| arc_counts) {
                let name = seal.header.domain_key();
                if names.len() < good * SEALS_FOR_A_GOOD_ONE
                    && !this.keys.were_asked_for(&name)
                    && !names.contains(&name)
                {
                    names.push(name);
                }
            }
            if names.is_empty() || !this.keys.lack_one(resolver, &message).await {
                break;
            }
            good += names.len();
            this.keys.look_up(resolver, names).await;
        }
        this.message = message;
        this
    }

    /// Moves the DKIM signatures that cannot count, or are too many, from
    /// `message` to `refused`.
    fn choose(
        &mut self,
        message: &mut AuthenticatedMessage<'x>,
        coverage: &Coverage,
        authors: &[String],
    ) {
        let mut results: Vec<_> = message
            .dkim_headers
            .iter()
            .map(|field| check_dkim(field.value, &field.header, message, coverage))
            .collect();
        let mut left = MAX_SIGNATURES;
        for of_author in [true, false] {
            for (field, result) in message.dkim_headers.iter().zip(&mut results) {
                if result.is_err() {
                    continue;
                }
                let domain = crate::domain::canonicalize_domain(&field.header.d)
                    .unwrap_or_else(|_| field.header.d.clone());
                let aligned = authors
                    .iter()
                    .any(|author| super::may_align(&domain, author));
                if aligned != of_author {
                    continue;
                }
                match left.checked_sub(1) {
                    Some(fewer) => left = fewer,
                    None => {
                        self.unchecked += 1;
                        *result = Err(DkimResult::Neutral(Error::NotAligned));
                    }
                }
            }
        }
        for (mut field, result) in std::mem::take(&mut message.dkim_headers)
            .into_iter()
            .zip(results)
        {
            // Neither reports about signatures (RFC 6651) nor signatures for
            // somebody else (RFC 6541): both ask for more records.
            field.header.r = false;
            field.header.atps = None;
            match result {
                Ok(()) => message.dkim_headers.push(field),
                Err(result) => self.refused.push((field.header, result)),
            }
        }
    }

    fn note_limits(&mut self, message: &AuthenticatedMessage<'_>) {
        if self.unchecked > 0 {
            self.limits.push(format!(
                "DKIM signatures not checked: {}, because at most {MAX_SIGNATURES} of a message \
                 are, those of the author's domain first",
                self.unchecked
            ));
        }
        let dkim = self.refused.iter().map(|(signature, _)| &signature.h);
        let arc = message.ams_headers.last().map(|last| &last.header.h);
        let long = dkim
            .chain(arc)
            .filter(|named| named.len() > MAX_NAMED_FIELDS)
            .count();
        if long > 0 {
            self.limits.push(format!(
                "signatures that do not count: {long}, because each names more than \
                 {MAX_NAMED_FIELDS} header fields"
            ));
        }
        if self.refused_arc == Some(Error::Arc(ArcError::ChainTooLong)) {
            self.limits.push(format!(
                "the ARC chain does not count, because it has more than {MAX_ARC_SETS} sets"
            ));
        }
    }

    pub(super) fn message(&self) -> &AuthenticatedMessage<'x> {
        &self.message
    }

    /// The result of each DKIM signature, those that were not checked last.
    pub(super) async fn dkim(&self, resolver: &MessageAuthenticator) -> Vec<DkimOutput<'_>> {
        let mut output = resolver
            .verify_dkim(Parameters::new(&self.message).with_txt_cache(&self.keys))
            .await;
        output.extend(self.refused.iter().map(|(signature, result)| {
            match result {
                DkimResult::PermError(error) => DkimOutput::perm_err(error.clone()),
                DkimResult::Neutral(error) => DkimOutput::neutral(error.clone()),
                _ => DkimOutput::neutral(Error::NotAligned),
            }
            .with_signature(signature)
        }));
        output
    }

    /// Whether `signature`, if it passed, leaves nothing open that a reader
    /// goes by: it covers the whole body and these fields wherever `data` has
    /// them, and its key is not one its domain only tries out (`t=y`, RFC 6376
    /// section 3.6.1).
    pub(super) fn proves(&self, data: &[u8], signature: &Signature) -> bool {
        let covers = |name: &str| {
            let named = signature.h.iter();
            named
                .filter(|named| named.eq_ignore_ascii_case(name))
                .count()
                >= crate::trace_headers::count(data, name)
        };
        let key = self.keys.found.get(&*signature.domain_key().to_lowercase());
        signature.l == 0
            && ["From", "Subject", "Date", "To", "Content-Type"]
                .into_iter()
                .all(covers)
            && matches!(key, Some(Txt::DomainKey(key)) if key.f & TESTING == 0)
    }

    /// What the ARC sets are worth.
    pub(super) async fn arc(&self, resolver: &MessageAuthenticator) -> ArcOutput<'_> {
        match &self.refused_arc {
            Some(error) => ArcOutput::default().with_result(DkimResult::Fail(error.clone())),
            None => {
                resolver
                    .verify_arc(Parameters::new(&self.message).with_txt_cache(&self.keys))
                    .await
            }
        }
    }
}

/// Why a DKIM signature does not count, if that can be told without its key.
fn check_dkim(
    value: &[u8],
    signature: &Signature,
    message: &AuthenticatedMessage<'_>,
    coverage: &Coverage,
) -> Result<(), DkimResult> {
    tags::Kind::Dkim
        .check(value)
        .map_err(DkimResult::PermError)?;
    if signature.h.len() > MAX_NAMED_FIELDS {
        return Err(DkimResult::PermError(Error::ParseError));
    }
    // The signer is the domain or somebody below it (RFC 6376 section 6.1.1).
    let host = signature.i.rsplit_once('@').map(|(_, host)| host);
    if host.is_some_and(|host| !is_within(host, &signature.d)) {
        return Err(DkimResult::PermError(Error::Dkim(
            DkimError::FailedAuidMatch,
        )));
    }
    coverage.check(&signature.h)?;
    // mail-auth checks both again, but one that fails here takes no place
    // among those whose keys are looked up.
    if signature.x != 0 && (signature.x <= signature.t || signature.x <= now()) {
        return Err(DkimResult::Neutral(Error::Dkim(
            DkimError::SignatureExpired,
        )));
    }
    let algorithm = HashAlgorithm::from(signature.a);
    let right = message.body_hashes.iter().any(|(form, a, part, hash)| {
        (*form, *a, *part) == (signature.cb, algorithm, signature.l) && *hash == signature.bh
    });
    match right {
        true => Ok(()),
        false => Err(DkimResult::Neutral(Error::Dkim(
            DkimError::FailedBodyHashMatch,
        ))),
    }
}

/// An `i=` tag without the dot that may end a name in DNS. One that is no
/// address names nobody, and is as good as none: nothing goes by it.
fn usual_signer(i: &str) -> String {
    let i = i.strip_suffix('.').unwrap_or(i);
    match i.rsplit_once('@') {
        Some((_, host)) if !host.is_empty() => i.to_string(),
        _ => String::new(),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_secs())
}

/// Whether `host` is `domain` or below it.
fn is_within(host: &str, domain: &str) -> bool {
    let canonical = |name: &str| {
        crate::domain::canonicalize_domain(name).unwrap_or_else(|_| name.to_lowercase())
    };
    let (host, domain) = (canonical(host), canonical(domain));
    host.strip_suffix(&*domain)
        .is_some_and(|below| below.is_empty() || below.ends_with('.'))
}

/// Why the ARC sets do not count, if that can be told without their keys. A
/// set is refused for what a DKIM signature is (RFC 8617 section 4.1.2), and
/// only the last one covers the message as it is (section 5.2).
fn refuse_chain(message: &AuthenticatedMessage<'_>, coverage: &Coverage) -> Option<Error> {
    // mail-auth cannot read the sets after the last one there may be.
    let above = message.errors.iter().any(|field| {
        matches!(field.header, Error::Arc(ArcError::InvalidInstance(i)) if i as usize > MAX_ARC_SETS)
    });
    if above || message.ams_headers.len() > MAX_ARC_SETS {
        return Some(Error::Arc(ArcError::ChainTooLong));
    }
    if message.has_arc_errors {
        // mail-auth says what is wrong.
        return None;
    }
    let last = message.ams_headers.last()?;
    if let Err(error) = tags::Kind::ArcSignature.check(last.value) {
        return Some(error);
    }
    if last.header.h.len() > MAX_NAMED_FIELDS {
        return Some(Error::ParseError);
    }
    if let Err(DkimResult::PermError(error) | DkimResult::Neutral(error)) =
        coverage.check(&last.header.h)
    {
        return Some(error);
    }
    message
        .as_headers
        .iter()
        .find_map(|seal| tags::Kind::ArcSeal.check(seal.value).err())
}

/// `t=y` among the flags of a [`DomainKey`]; mail-auth keeps the name of the
/// bit to itself.
const TESTING: u64 = 0x10;

/// What [`Keys`] says of a key that is not there.
const NO_KEY: Error = Error::Dns(DnsError::InvalidRecordType);

/// Keys by their names in DNS, or why there is none.
#[derive(Default)]
struct Keys {
    found: HashMap<Box<str>, Txt>,
    /// Whether mail-auth wanted one that was not looked up.
    lacking: AtomicBool,
}

impl Keys {
    /// Asks for the keys called `names`, each once.
    async fn look_up(&mut self, resolver: &MessageAuthenticator, names: Vec<String>) {
        // As mail-auth has them when it asks for one.
        let names: HashSet<String> = names
            .into_iter()
            .map(|name| name.to_lowercase())
            .filter(|name| !self.were_asked_for(name))
            .collect();
        let keys: Vec<(Box<str>, Txt)> = futures_util::stream::iter(names)
            .map(|name| async move {
                let key = look_up_key(resolver, &name).await;
                (name.into(), key.map_or_else(Txt::Error, Txt::from))
            })
            .buffer_unordered(LOOKUPS_AT_ONCE)
            .collect()
            .await;
        self.found.extend(keys);
    }

    fn were_asked_for(&self, name: &str) -> bool {
        self.found.contains_key(name.to_lowercase().as_str())
    }

    /// Whether the ARC sets are in order as far as these keys go, and it
    /// takes another one to tell more.
    async fn lack_one(
        &self,
        resolver: &MessageAuthenticator,
        message: &AuthenticatedMessage<'_>,
    ) -> bool {
        self.lacking.store(false, Ordering::Relaxed);
        resolver
            .verify_arc(Parameters::new(message).with_txt_cache(self))
            .await;
        self.lacking.load(Ordering::Relaxed)
    }
}

/// The first record at `name` that can be used, as mail-auth chooses it.
async fn look_up_key(resolver: &MessageAuthenticator, name: &str) -> Result<DomainKey, Error> {
    // One that DNS cannot have will not be there later either.
    let name = Name::from_str_relaxed(name).map_err(|_| NO_KEY)?;
    // A failure of a name server must not pass for "there is no key".
    let lookup = crate::dns::checked(resolver.resolver().txt_lookup(name).await)?;
    let mut result = Err(NO_KEY);
    for record in lookup.answers() {
        if let RData::TXT(txt) = &record.data {
            result = read_key(&txt.txt_data.concat());
            if result.is_ok() {
                break;
            }
        }
    }
    result
}

/// Reads a key record (RFC 6376 section 3.6.1). mail-auth passes over what the
/// record says the key is for.
fn read_key(record: &[u8]) -> Result<DomainKey, Error> {
    let tags = Tags::of_key(record);
    // Lists of what is allowed; without one everything is.
    let allows = |tag: &str, any: &[&str]| {
        tags.get(tag)
            .filter(|list| !list.is_empty())
            .is_none_or(|list| {
                list.split(':')
                    .any(|item| any.iter().any(|any| any.eq_ignore_ascii_case(item)))
            })
    };
    if !allows("s", &["*", "email"]) {
        return Err(Error::Dkim(DkimError::UnsupportedKeyType));
    }
    if !allows("h", &["sha256"]) {
        return Err(Error::Dkim(DkimError::UnsupportedAlgorithm));
    }
    let is_ed25519 = tags
        .get("k")
        .is_some_and(|kind| kind.eq_ignore_ascii_case("ed25519"));
    let key = tags.get("p").and_then(|key| BASE64.decode(key).ok());
    if is_ed25519 && key.is_some_and(|key| has_small_order(&key)) {
        return Err(Error::Crypto(CryptoError::IncompatibleAlgorithms));
    }
    let usual = std::str::from_utf8(record).ok().and_then(with_usual_key);
    DomainKey::parse(usual.as_deref().map_or(record, str::as_bytes))
}

/// Whether `key` is one of the few points of Ed25519 that no private key
/// belongs to, and for which anybody can write a signature: those of small order.
fn has_small_order(key: &[u8]) -> bool {
    /// Their second coordinates, the lowest byte first, in each way to write
    /// them in 255 bits. The last bit is the sign of the first coordinate.
    const POINTS: [[u8; 32]; 7] = {
        const fn filled(first: u8, middle: u8, last: u8) -> [u8; 32] {
            let mut point = [middle; 32];
            point[0] = first;
            point[31] = last;
            point
        }
        [
            filled(0, 0, 0),
            filled(1, 0, 0),
            filled(0xec, 0xff, 0x7f),
            filled(0xed, 0xff, 0x7f),
            filled(0xee, 0xff, 0x7f),
            *b"\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\
               \xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05",
            *b"\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\
               \x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a",
        ]
    };
    let Ok(mut key) = <[u8; 32]>::try_from(key) else {
        return false;
    };
    key[31] &= 0x7f;
    POINTS.contains(&key)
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

impl ResolverCache<Box<str>, Txt> for Keys {
    /// Always has an answer, so that nobody asks elsewhere.
    fn get<Q>(&self, name: &Q) -> Option<Txt>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let key = self.found.get(name).cloned();
        Some(key.unwrap_or_else(|| {
            self.lacking.store(true, Ordering::Relaxed);
            Txt::Error(NO_KEY)
        }))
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
