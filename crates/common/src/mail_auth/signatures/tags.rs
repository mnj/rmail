//! The lists of tags in signatures and key records (RFC 6376 section 3.2).
//! mail-auth takes the last of several tags with one name, and what it cannot
//! read for not being there. Section 6.1.1 asks to be strict with signatures.

use mail_auth::Error;
use mail_auth::dkim::DkimError;
use std::collections::HashMap;

/// The tags of a list, their names in lower case and their values without
/// white space.
pub(super) struct Tags(HashMap<String, String>);

fn split(tag: &str) -> Option<(String, String)> {
    let (name, value) = tag.split_once('=')?;
    let value = value.chars().filter(|c| !c.is_ascii_whitespace());
    Some((name.trim_ascii().to_ascii_lowercase(), value.collect()))
}

impl Tags {
    /// The tags of a signature; nothing if a name is there twice, or if
    /// something is not a tag.
    fn of_signature(field: &[u8]) -> Option<Self> {
        let is_name = |name: &str| {
            name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        let mut tags = HashMap::new();
        for tag in String::from_utf8_lossy(field).split(';') {
            // An empty one between two others does no harm.
            if tag.trim_ascii().is_empty() {
                continue;
            }
            let (name, value) = split(tag).filter(|(name, _)| is_name(name))?;
            if tags.insert(name, value).is_some() {
                return None;
            }
        }
        Some(Self(tags))
    }

    /// The tags of a key record. It is the signer's own, so nothing is gained
    /// by being strict: what is no tag is left out, and the last of several
    /// counts, as for mail-auth.
    pub(super) fn of_key(record: &[u8]) -> Self {
        let record = String::from_utf8_lossy(record);
        Self(record.split(';').filter_map(split).collect())
    }

    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// The fields with a list of tags that is checked before it is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `DKIM-Signature` (RFC 6376 section 3.5).
    Dkim,
    /// `ARC-Message-Signature` (RFC 8617 section 4.1.2).
    ArcSignature,
    /// `ARC-Seal` (RFC 8617 section 4.1.3).
    ArcSeal,
}

impl Kind {
    /// Why the signature in the field `value` cannot count, if so.
    pub(super) fn check(self, value: &[u8]) -> Result<(), Error> {
        let tags = Tags::of_signature(value).ok_or(Error::ParseError)?;
        let required: &[&str] = match self {
            Self::Dkim => &["v", "a", "b", "bh", "d", "h", "s"],
            Self::ArcSignature => &["i", "a", "b", "bh", "d", "h", "s"],
            Self::ArcSeal => &["i", "a", "b", "cv", "d", "s"],
        };
        if required.iter().any(|name| tags.get(name).is_none()) {
            return Err(Error::MissingParameters);
        }
        if self == Self::Dkim && tags.get("v") != Some("1") {
            return Err(Error::Dkim(DkimError::UnsupportedVersion));
        }
        // RFC 8301 section 3.1: not rsa-sha1 any more.
        let algorithm = tags.get("a").unwrap_or_default();
        if !["rsa-sha256", "ed25519-sha256"]
            .iter()
            .any(|known| known.eq_ignore_ascii_case(algorithm))
        {
            return Err(Error::Dkim(DkimError::UnsupportedAlgorithm));
        }
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let mut numbers = ["t", "x", "l"].iter().filter_map(|name| tags.get(name));
        if !numbers.all(is_number) {
            return Err(Error::ParseError);
        }
        // Names that DNS and people read alike: DNS has a way to write a dot
        // that ends no label. Some names are not in ASCII (RFC 8616).
        let is_plain = |name: &str| {
            name.chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || "-_.".contains(c))
        };
        let mut names = ["d", "s"].iter().filter_map(|name| tags.get(name));
        if !names.all(is_plain) {
            return Err(Error::ParseError);
        }
        // Where the key is; there is only one way. DomainKeys called it "dns".
        let is_dns = |way: &str| {
            ["dns", "dns/txt"]
                .iter()
                .any(|dns| dns.eq_ignore_ascii_case(way))
        };
        let query = tags.get("q").filter(|_| self == Self::Dkim);
        if query.is_some_and(|ways| !ways.split(':').any(is_dns)) {
            return Err(Error::ParseError);
        }
        Ok(())
    }
}
