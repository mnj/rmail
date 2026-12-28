//! DKIM and ARC signing keys, stored in the `dkim_keys` table.
//!
//! Every key for a sender domain signs its outbound mail, so a domain can
//! carry RSA and Ed25519 signatures side by side (RFC 8463 section 6). One
//! RSA key may also be the ARC key that seals forwarded mail.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use mail_auth::common::crypto::{CryptoError, Ed25519Key};
use mail_auth::common::headers::Writable;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use rusqlite::{Connection, OptionalExtension, params};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    Rsa,
    Ed25519,
}

impl Algorithm {
    pub fn parse(text: &str) -> Result<Self> {
        match text.to_ascii_lowercase().as_str() {
            "rsa" => Ok(Self::Rsa),
            "ed25519" => Ok(Self::Ed25519),
            _ => bail!("unknown DKIM key algorithm {text:?} (use rsa or ed25519)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Ed25519 => "ed25519",
        }
    }
}

#[derive(Clone, Serialize)]
pub struct DkimKey {
    pub domain: String,
    pub selector: String,
    pub algorithm: Algorithm,
    #[serde(skip)]
    pub private_key: String,
    /// Seals forwarded mail with ARC.
    pub arc: bool,
    pub created_at: i64,
    /// The TXT record to publish at `<selector>._domainkey.<domain>`.
    pub dns_record: String,
}

impl std::fmt::Debug for DkimKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DkimKey")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("arc", &self.arc)
            .finish_non_exhaustive()
    }
}

impl DkimKey {
    /// The DNS name the public key goes under.
    pub fn dns_name(&self) -> String {
        format!("{}._domainkey.{}", self.selector, self.domain)
    }
}

/// Headers every DKIM signature covers. One the message lacks is listed as
/// well, so that adding it later breaks the signature.
pub const SIGNED_HEADERS: &[&str] = &[
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
];
/// Headers that are signed when the message has them: those a recipient or
/// mail app acts on. One-click unsubscribe is only offered when both
/// List-Unsubscribe headers are signed (RFC 8058 section 4).
///
/// Absent ones are left out of the signature. Mailing lists add these headers
/// to messages they pass on, and that alone should not break the author's
/// signature.
pub const SIGNED_IF_PRESENT: &[&str] = &[
    "Reply-To",
    "Cc",
    "Content-Transfer-Encoding",
    "In-Reply-To",
    "References",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
];

/// Headers a message has one of, and that say who wrote it, to whom, and what
/// is read. (A second MIME-Version says nothing.) A DKIM signature lists them
/// once more than the message has them, so that a second one breaks it
/// (RFC 6376 section 8.15). Servers on the way add none of these. What they do
/// add (Received, List-*, Resent-*, other signatures and results) is not in
/// any of these lists, or not listed twice.
const SIGNED_ONCE_MORE: &[&str] = &[
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "Reply-To",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// Headers covered by ARC-Message-Signature: the DKIM set plus any
/// DKIM-Signature the forwarded message carries. [`SIGNED_IF_PRESENT`]
/// applies to it as well.
pub const ARC_SIGNED_HEADERS: &[&str] = &[
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
    "DKIM-Signature",
];

/// The headers to sign in `message`: all of `always`, and those of
/// [`SIGNED_IF_PRESENT`] that it has, but none that [`has_blank_after_name`].
pub(crate) fn headers_to_sign(always: &[&'static str], message: &[u8]) -> Vec<&'static str> {
    always
        .iter()
        .chain(SIGNED_IF_PRESENT.iter().filter(|name| has(message, name)))
        .filter(|name| !has_blank_after_name(message, name))
        .copied()
        .collect()
}

/// The names in a DKIM signature of `message`, apart from more of those it has
/// several of: [`headers_to_sign`], and those of [`SIGNED_ONCE_MORE`] that it
/// has a second time.
pub(crate) fn headers_to_name(message: &[u8]) -> Vec<&'static str> {
    let mut names = headers_to_sign(SIGNED_HEADERS, message);
    let more = SIGNED_ONCE_MORE.iter().filter(|name| has(message, name));
    names.extend(more.filter(|name| !has_blank_after_name(message, name)));
    names
}

/// Whether there is something between the name and the colon of one of the
/// fields called `name`. mail-auth does not find it then, and others do, so
/// they would check something else than was signed.
pub(crate) fn has_blank_after_name(message: &[u8], name: &str) -> bool {
    crate::trace_headers::fields(message).any(|field| {
        memchr::memchr(b':', field).is_some_and(|colon| {
            let written = &field[..colon];
            written.len() != name.len()
                && written.trim_ascii().eq_ignore_ascii_case(name.as_bytes())
        })
    })
}

fn has(message: &[u8], name: &str) -> bool {
    message
        .split(|byte| *byte == b'\n')
        .take_while(|line| !(line.is_empty() || *line == b"\r"))
        .any(|line| {
            line.iter()
                .position(|byte| *byte == b':')
                .is_some_and(|colon| {
                    line[..colon]
                        .trim_ascii_end()
                        .eq_ignore_ascii_case(name.as_bytes())
                })
        })
}

static DATABASE: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Sign and seal with the keys in `db_path`. Processes that never call this
/// leave mail unsigned.
pub fn use_database(db_path: impl Into<PathBuf>) {
    *DATABASE.write().unwrap() = Some(db_path.into());
}

pub(crate) fn database() -> Option<PathBuf> {
    DATABASE.read().unwrap().clone()
}

fn open(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// A new private key as PKCS#8 PEM.
pub fn generate(algorithm: Algorithm) -> Result<String> {
    match algorithm {
        Algorithm::Rsa => {
            let key = Rsa::generate(2048).context("generating an RSA key")?;
            RsaKey(PKey::from_rsa(key)?).to_pem()
        }
        Algorithm::Ed25519 => {
            let key = PKey::generate_ed25519().context("generating an Ed25519 key")?;
            let mut der = ED25519_HEAD.to_vec();
            der.extend_from_slice(&key.raw_private_key()?);
            der.extend_from_slice(ED25519_PUBLIC);
            der.extend_from_slice(&key.raw_public_key()?);
            Ok(pem("PRIVATE KEY", &der))
        }
    }
}

/// An Ed25519 key with its public key in PKCS#8 (RFC 5958, RFC 8410), up to
/// the private key, and what is between the two.
const ED25519_HEAD: &[u8; 16] = b"\x30\x51\x02\x01\x01\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
const ED25519_PUBLIC: &[u8] = b"\x81\x21\x00";

fn pem(label: &str, der: &[u8]) -> String {
    let body = BASE64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// An RSA key that signs with OpenSSL: how long that takes says nothing about
/// the key, which matters as anybody can have mail signed and time it. The
/// other library at hand, AWS-LC, does not sign with keys below 2048 bits,
/// which imported ones may have.
pub(crate) struct RsaKey(PKey<Private>);

impl RsaKey {
    fn from_der(der: &PrivateKeyDer<'_>) -> Result<Self> {
        let key = match der {
            PrivateKeyDer::Pkcs1(der) => {
                PKey::from_rsa(Rsa::private_key_from_der(der.secret_pkcs1_der())?)?
            }
            PrivateKeyDer::Pkcs8(der) => PKey::private_key_from_pkcs8(der.secret_pkcs8_der())?,
            _ => bail!("unsupported format"),
        };
        if key.id() != Id::RSA {
            bail!("another kind of key");
        }
        Ok(Self(key))
    }

    fn to_pem(&self) -> Result<String> {
        Ok(String::from_utf8(self.0.private_key_to_pem_pkcs8()?)?)
    }
}

impl mail_auth::common::crypto::SigningKey for RsaKey {
    type Hasher = mail_auth::common::crypto::Sha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        let mut data = Vec::with_capacity(1024);
        input.write(&mut data);
        Signer::new(MessageDigest::sha256(), &self.0)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(&data))
            .map_err(|error| mail_auth::Error::Crypto(CryptoError::Library(error.to_string())))
    }

    fn algorithm(&self) -> mail_auth::common::crypto::Algorithm {
        mail_auth::common::crypto::Algorithm::RsaSha256
    }
}

/// A private key ready for signing.
pub(crate) enum SigningKey {
    Rsa(RsaKey),
    Ed25519(Ed25519Key),
}

fn key_der(pem: &str) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).context("parsing the private key PEM")
}

fn ed25519_key(der: &[u8]) -> Option<Ed25519Key> {
    // Not every program writes the public key next to the private one.
    if let Ok(key) = Ed25519Key::from_pkcs8_maybe_unchecked_der(der) {
        return Some(key);
    }
    // Early versions of ring, and programs that used them, wrote the public
    // key with one tag too many around it.
    let (head, key) = der.split_at_checked(ED25519_HEAD.len())?;
    let (private, public) = key.split_at_checked(32)?;
    let public = public.strip_prefix(b"\xa1\x23\x03\x21\x00")?;
    if head[..2] != [0x30, 0x53] || head[2..] != ED25519_HEAD[2..] {
        return None;
    }
    Ed25519Key::from_seed_and_public_key(private, public).ok()
}

/// Parse a PEM private key: Ed25519 (PKCS#8) or RSA (PKCS#1 or PKCS#8).
pub(crate) fn parse_key(pem: &str) -> Result<SigningKey> {
    let der = key_der(pem)?;
    if let PrivateKeyDer::Pkcs8(pkcs8) = &der
        && let Some(key) = ed25519_key(pkcs8.secret_pkcs8_der())
    {
        return Ok(SigningKey::Ed25519(key));
    }
    RsaKey::from_der(&der)
        .map(SigningKey::Rsa)
        .map_err(|error| anyhow!("not an RSA or Ed25519 private key ({error})"))
}

/// The `v=DKIM1` TXT record for a PEM private key.
pub fn dns_record(pem: &str) -> Result<String> {
    match parse_key(pem)? {
        SigningKey::Ed25519(key) => Ok(format!(
            "v=DKIM1; k=ed25519; p={}",
            BASE64.encode(key.public_key())
        )),
        SigningKey::Rsa(key) => Ok(format!(
            "v=DKIM1; k=rsa; p={}",
            BASE64.encode(key.0.public_key_to_der()?)
        )),
    }
}

fn validate_selector(selector: &str) -> Result<()> {
    let valid = !selector.is_empty()
        && selector.len() <= 63
        && selector.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        });
    if !valid {
        bail!("invalid DKIM selector {selector:?}");
    }
    Ok(())
}

fn row_to_key(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, String, String, bool, i64)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn into_key(
    (domain, selector, algorithm, private_key, arc, created_at): (
        String,
        String,
        String,
        String,
        bool,
        i64,
    ),
) -> Result<DkimKey> {
    Ok(DkimKey {
        dns_record: dns_record(&private_key)
            .with_context(|| format!("DKIM key {selector}._domainkey.{domain}"))?,
        algorithm: Algorithm::parse(&algorithm)?,
        domain,
        selector,
        private_key,
        arc,
        created_at,
    })
}

const COLUMNS: &str = "domain, selector, algorithm, private_key, arc, created_at";

/// Store a key for `domain`/`selector`: `pem` when given, otherwise a newly
/// generated `algorithm` key.
pub fn add_key(
    db_path: &Path,
    domain: &str,
    selector: &str,
    algorithm: Algorithm,
    pem: Option<&str>,
) -> Result<DkimKey> {
    let domain = crate::domain::canonicalize_domain(domain.trim())?;
    let selector = selector.trim().to_ascii_lowercase();
    validate_selector(&selector)?;
    let pem = match pem {
        Some(pem) => pem.to_string(),
        None => generate(algorithm)?,
    };
    let algorithm = match parse_key(&pem)? {
        SigningKey::Rsa(key) => {
            // Signatures of a damaged key would fail everywhere.
            if !key.0.rsa()?.check_key().unwrap_or(false) {
                bail!("the parts of the RSA key do not belong together");
            }
            Algorithm::Rsa
        }
        SigningKey::Ed25519(_) => Algorithm::Ed25519,
    };
    let conn = open(db_path)?;
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO dkim_keys (domain, selector, algorithm, private_key, arc, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, strftime('%s','now'))",
        params![domain, selector, algorithm.as_str(), pem],
    )?;
    if inserted == 0 {
        bail!("{selector}._domainkey.{domain} already has a key");
    }
    get_key(db_path, &domain, &selector)?.ok_or_else(|| anyhow!("stored key vanished"))
}

pub fn get_key(db_path: &Path, domain: &str, selector: &str) -> Result<Option<DkimKey>> {
    let conn = open(db_path)?;
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM dkim_keys WHERE domain = ?1 AND selector = ?2"),
        params![domain, selector],
        row_to_key,
    )
    .optional()?
    .map(into_key)
    .transpose()
}

pub fn list_keys(db_path: &Path) -> Result<Vec<DkimKey>> {
    list_keys_in(&open(db_path)?)
}

pub(crate) fn list_keys_in(conn: &Connection) -> Result<Vec<DkimKey>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM dkim_keys ORDER BY domain, selector"
    ))?;
    let rows = statement.query_map([], row_to_key)?;
    rows.map(|row| into_key(row?)).collect()
}

/// The keys that sign mail from `domain`.
pub fn keys_for_domain(db_path: &Path, domain: &str) -> Result<Vec<DkimKey>> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let conn = open(db_path)?;
    let mut statement = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM dkim_keys WHERE domain = ?1 ORDER BY selector"
    ))?;
    let rows = statement.query_map(params![domain], row_to_key)?;
    rows.map(|row| into_key(row?)).collect()
}

pub fn delete_key(db_path: &Path, domain: &str, selector: &str) -> Result<bool> {
    let conn = open(db_path)?;
    Ok(conn.execute(
        "DELETE FROM dkim_keys WHERE domain = ?1 AND selector = ?2",
        params![domain, selector],
    )? > 0)
}

/// Make `domain`/`selector` the ARC sealing key, or clear it with `None`.
/// ARC verifiers expect rsa-sha256 (RFC 8617 section 4.1.3).
pub fn set_arc_key(db_path: &Path, key: Option<(&str, &str)>) -> Result<()> {
    let mut conn = open(db_path)?;
    let tx = conn.transaction()?;
    tx.execute("UPDATE dkim_keys SET arc = 0 WHERE arc = 1", [])?;
    if let Some((domain, selector)) = key {
        let algorithm: Option<String> = tx
            .query_row(
                "SELECT algorithm FROM dkim_keys WHERE domain = ?1 AND selector = ?2",
                params![domain, selector],
                |row| row.get(0),
            )
            .optional()?;
        match algorithm.as_deref() {
            None => bail!("no key {selector}._domainkey.{domain}"),
            Some("rsa") => {}
            Some(_) => bail!("the ARC key must be RSA"),
        }
        tx.execute(
            "UPDATE dkim_keys SET arc = 1 WHERE domain = ?1 AND selector = ?2",
            params![domain, selector],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub fn arc_key(db_path: &Path) -> Result<Option<DkimKey>> {
    let conn = open(db_path)?;
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM dkim_keys WHERE arc = 1"),
        [],
        row_to_key,
    )
    .optional()?
    .map(into_key)
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rmail.db");
        crate::db::init_db(&path).unwrap();
        (dir, path)
    }

    #[test]
    fn generated_keys_round_trip_with_dns_records() {
        let (_dir, path) = db();
        let rsa = add_key(&path, "Example.TEST", "rsa1", Algorithm::Rsa, None).unwrap();
        assert_eq!(rsa.domain, "example.test");
        assert_eq!(rsa.algorithm, Algorithm::Rsa);
        assert!(rsa.dns_record.starts_with("v=DKIM1; k=rsa; p=MII"));
        let ed = add_key(&path, "example.test", "ed1", Algorithm::Ed25519, None).unwrap();
        assert!(ed.dns_record.starts_with("v=DKIM1; k=ed25519; p="));
        // A raw 32-byte key is 44 base64 characters.
        assert_eq!(ed.dns_record.rsplit("p=").next().unwrap().len(), 44);
        assert_eq!(ed.dns_name(), "ed1._domainkey.example.test");
        assert_eq!(keys_for_domain(&path, "example.test").unwrap().len(), 2);
        assert!(add_key(&path, "example.test", "ed1", Algorithm::Ed25519, None).is_err());
        assert!(add_key(&path, "example.test", "bad selector", Algorithm::Rsa, None).is_err());
        assert!(delete_key(&path, "example.test", "ed1").unwrap());
        assert_eq!(list_keys(&path).unwrap().len(), 1);
    }

    #[test]
    fn imported_keys_take_their_algorithm_from_the_pem() {
        let (_dir, path) = db();
        let pem = generate(Algorithm::Ed25519).unwrap();
        let key = add_key(&path, "example.test", "s1", Algorithm::Rsa, Some(&pem)).unwrap();
        assert_eq!(key.algorithm, Algorithm::Ed25519);
        assert!(add_key(&path, "example.test", "s2", Algorithm::Rsa, Some("junk")).is_err());
    }

    #[test]
    fn arc_key_must_be_rsa_and_is_unique() {
        let (_dir, path) = db();
        add_key(&path, "example.test", "a", Algorithm::Rsa, None).unwrap();
        add_key(&path, "example.test", "b", Algorithm::Rsa, None).unwrap();
        add_key(&path, "example.test", "e", Algorithm::Ed25519, None).unwrap();
        assert!(set_arc_key(&path, Some(("example.test", "e"))).is_err());
        set_arc_key(&path, Some(("example.test", "a"))).unwrap();
        set_arc_key(&path, Some(("example.test", "b"))).unwrap();
        assert_eq!(arc_key(&path).unwrap().unwrap().selector, "b");
        set_arc_key(&path, None).unwrap();
        assert!(arc_key(&path).unwrap().is_none());
    }

    /// Published test keys: those of mail-auth's own tests, and RFC 8410's.
    const PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----\n\
         MIIEoAIBAAKCAQEAplSshLNG7gYj7LckWBQ5Gg1mrFGj2soo3VuMKSbvfR6tMrnj\n\
         khKUSl3TWQyKdkuOOf4EzAyxhJdq/hWGvMdwfwH2q4UzjjcaRHDP54oBH6WHxyAn\n\
         UUkJTFfJo2i8jFE/um09igLr5sEaKMiHgjQIdUScuQRGqKhqS9e4tPpTnfP4ayvM\n\
         zVvD1ptUnaV4O9+GkpEwx/vLVXItMO2KNXXKADYBuWcY9g+Dlpp637radmLJjnvj\n\
         bCJipWjuVzUEQvIvf3x1dZ4b899Bycp4uScmdz5brfxkhLaA9vchnmr+F7aAuwwK\n\
         N5X2Ep6n5d1M0XjA02Z9Zi2W4NkZiNBBmb/f6QIDAQABAoIBAAPzPANNGv4L98jx\n\
         +C3o/F/YbyE1sXmV9lP8I1nr1+FbETvEleQSHGL1aPpIVbZ6/gugXdP3E4qFqmUS\n\
         ik1hQtRFWJVuDPwk5ghiPHxwIYLd+cRFHiHsT96isWzNJTiDinWpN/5XKkE5QfTe\n\
         KaJc4tGJebEG1LhsgtUTxbTImCPxYvKUItDlApOusVvhARjqCnXunNEu5iDiADHH\n\
         Wsv3eSPdWkdF5Jjgt/bI4I9XmagX3e1z6ZQiGvdBwCc8ccwkU6yTswXgWCPqyw/t\n\
         lbTFqE19lEoHGTYYElKaHUo9hCmI3HZS69ShYKG7dMT9dVLhzRlNx7AzZcYWh8Mx\n\
         Ptc8OY0CgYEA1LJe5EpfJ/XvzbiVtNiq07CGhlQj62DAH+XpyqtWHHrUNgMbnBZS\n\
         29had9h2NyfIFDIZAKPGWRuSB6PSyDR6w5Sugh5nRoXshzaFr1pAHmo18s+QELjj\n\
         XyccwivxRXurwmdDL5Bx0YCKII4LJyE3CBlJzq0/wOxvi+iKDRG+TIUCgYEAyDG8\n\
         DXk+E6f9Vd4phaN3sLVDd228U/NNuEr+K74AFHwomgEv//KdK2i/EjFq0zGf31jE\n\
         QMoVbnTDmmzVPfKRDlD3tk5XIz2TDzgGxOYBIWJLUiOlkXxckbLVJBR3NxKn561n\n\
         id7vMR8ik+hAhEp9yZishZr+QrS/4AyHR3ahBRUCgYBYgoGKboh6kJVh/lYOE7vC\n\
         q8rPS2RHJtPMclh/xhznbRWyBEkRAxkn8zhydtl6ykswXEibQ4veuOJj24BzX6NW\n\
         kCCudQh1CHYNLlsjRWM5ROl+SXGiA85aYmRNSQv15ijrlR0YRfuXOu4/7dwmRGQq\n\
         MpvMLbxCBCHHDtWj6qZOIQKBgF+3F7hBbaKsQP2bGLMicwlzwOwK9W4V9+TTRi7X\n\
         yuYAbtEjHDX9Y5Prot8p7W9IXK3GnR51AEYtYZAl1NancR8tKyJo1lStDfDK0sG1\n\
         TnkNrAF7tZ+XnBK1NB7qAg28x7aHO+e5RRdxUXDyLFaT3wxSCLpgXoy6KrsOgmdy\n\
         mo35An9pYQ3Ik9ghh3PJsQ0r/TywuKIzmSvLJZfI/cuBOFkPDoWCleQGdzyQcxuc\n\
         PSCtw8eXUj/Oc09qo5dRWXQkt5uW8sJB0k5fNnfCDqNReUXavDNXOHq31J5USy5R\n\
         8ts1bmtZtK0oRci6A8PcgWChUvSfFUT5IrQM/x4rxabn8qIK\n\
         -----END RSA PRIVATE KEY-----\n";
    const PKCS8: &str = "-----BEGIN PRIVATE KEY-----\n\
         MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDXxo5+n7aZ0psn\n\
         dNjs53za9Af657AuG3sVnvWEBf24OvwwWClJ5vN+cWA7V2yIuuVvd40RxX1N4HLX\n\
         QewaUBVw+XlHanskcYA8WTVuMTI6XNY6hIAtU1ETSWAPke5sH6DyrAzxIoC2R+IH\n\
         ejqwjtdWdQ0MNVudqY3BO6mAH+zYblRzytMmcols+aqYNgZeAYuEie+EiJiTT65v\n\
         y0mG24k0ALF5XLPahxhoUK/xuhjjG/Y/InD8s6C4BksO29bStnyqhMToSGMtUyOT\n\
         PTyh1XgrUB4dlfEnpfX9F/wU8a7ijrD38Qtg935c08Qg9YcwVXzpFHWRw/ZF/auq\n\
         lcazbMaHAgMBAAECggEAOKmhncrfLsHJkLD0jjGz7eOLfO3+q/z3c5QMsSDJoemL\n\
         dD6SiR+m7ZtkQ/EPRVCfE4h3eSU9ZIf+YFylXbuOBd7dZE2oDMfpfu+GQmuU3xKm\n\
         BzPoXP62GbR5D12pGKetokxgEaqX1kZGKuSEKP05uzB9vqj8aAiwev/p4QWBMsw6\n\
         2stumeWMuZortwL9PZpXgzpJPHXDnFdsn3OIINBMFYFdqda8RhL3rWWsbV5nL1oR\n\
         Q2/SMPLc1dQ8ZQKdPmbVhdfnPitVKVEkn8xIiFPWNS3SfYIi+wQj0lWdJbvUUJ1i\n\
         7BIXvnXeeVLyYhekTpE5ZnGeGI4A5lix4PN+GIao8QKBgQDtuPW8BaXWfPHb93Kl\n\
         mWBQNHz0I71p8GL9/+xRpA9SMuUtYS0jJ1whNgcwoSI4cOKo1UsIMDPAPpTU47Ul\n\
         0D+vXr/GyiONL6+IsXAf5xhaQnUWRWKs4G9obadyGkT8aH6y8W+ddKD1JWQKUf4t\n\
         Bmpeim+Ck0I8POhDbNNfThTLwwKBgQDoXZ70Pb6HViZAbzf+rEznNycgG8IqtTSc\n\
         V7YoSMZe17u0AQjE9XZizBrhpz47N6/JvyYTBIh6VPQe880FTnHdUjvbqn8bmLE7\n\
         QEYwvgF5hmHVXlWXUsyKbfMH5Dp8Uy74FV2VTd1hJ7UMSke7LQT41Hgyaz32x7Lm\n\
         r0P63fgh7QKBgQDMrnCGz6YWo8XrS4efJgxTgp4D57HzQVM6t9xV/xhiAghppj4j\n\
         AoTE46wVJug8CJZgICZWiopEgJ3NH7KdOE1dRguBshIiQmi1HXIZRfUl4grGfj+T\n\
         8jp6g8+k4xF68s4EbPVZcU4VRXh5mldrlRaJCFEy8HAbRaYGR/FHIget2QKBgGd/\n\
         o9h4VBAmAD29DDzkdBCc0VGM66xoL/nfW6SP3cPK5bFksIpCJywUa3jNLHvl7ue2\n\
         u3fHEh8jDeVnhI9zhGYnRcAvLhSVq4OPunPlffSqNZN7RDZ1y+Nw28pNDvvndUlN\n\
         AvUIzK2EqTDDOTYW9Fr9EFisydnM01PLB0WLbwV1AoGAGmaWcbNfPyPnJU1nIHGG\n\
         fPlEpGn+3Oxr1ja02FPwexk/bg6CRVIqP2x7RtR1cH9fOqiDOoIqyfKswuZkwVj3\n\
         EMeos/WHHrw+UzXem+IswmwG9rnUBMlMRCkJ9GhXk98bqoWeJpMhlj1L+oBQ3Spj\n\
         j8T1spkdY4jj3CvmzQ0ha0U=\n\
         -----END PRIVATE KEY-----\n";
    const ED25519: &str = "-----BEGIN PRIVATE KEY-----\n\
         MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n\
         -----END PRIVATE KEY-----\n";

    /// The record and the signature of `signed` for each, as rMail made them
    /// with the library it had before.
    const BEFORE: [(&str, &str, &str); 3] = [
        (
            PKCS1,
            "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAplSshLNG7g\
             Yj7LckWBQ5Gg1mrFGj2soo3VuMKSbvfR6tMrnjkhKUSl3TWQyKdkuOOf4EzAyxhJdq/hWGvM\
             dwfwH2q4UzjjcaRHDP54oBH6WHxyAnUUkJTFfJo2i8jFE/um09igLr5sEaKMiHgjQIdUScuQ\
             RGqKhqS9e4tPpTnfP4ayvMzVvD1ptUnaV4O9+GkpEwx/vLVXItMO2KNXXKADYBuWcY9g+Dlp\
             p637radmLJjnvjbCJipWjuVzUEQvIvf3x1dZ4b899Bycp4uScmdz5brfxkhLaA9vchnmr+F7\
             aAuwwKN5X2Ep6n5d1M0XjA02Z9Zi2W4NkZiNBBmb/f6QIDAQAB",
            "On7IICe948j/Ziy9/obNwE7MByIkALDULEgZtHMQBV676g958I20mErx2rAz0JYb12GDg+9n\
             cuNG3k8+ISuWQd8szEn4DjhDz4UwQkXgH15TOF81pxNXhxLzrIUHuNVxE73lWB2+/teXsZ6b\
             xalLRLQjF9CifEm9V/8KV1c1BvPY2RGoY5LotqK031ag848M5rAVEtg2Q/thixG+ulTXgtxy\
             h2eO/H5z3VTZVIeOIKoE4sXcFNm5wyivk3tFq0S0UP0Wu9e9jyQT5WNeRmEIBRBxppIIHdv5\
             LgoxMpzSYgjdeNmwcS1u+QrZRK+JWHyPJFASC0T7uBYgBMx5DWqQRg==",
        ),
        (
            PKCS8,
            "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA18aOfp+2md\
             KbJ3TY7Od82vQH+uewLht7FZ71hAX9uDr8MFgpSebzfnFgO1dsiLrlb3eNEcV9TeBy10HsGl\
             AVcPl5R2p7JHGAPFk1bjEyOlzWOoSALVNRE0lgD5HubB+g8qwM8SKAtkfiB3o6sI7XVnUNDD\
             VbnamNwTupgB/s2G5Uc8rTJnKJbPmqmDYGXgGLhInvhIiYk0+ub8tJhtuJNACxeVyz2ocYaF\
             Cv8boY4xv2PyJw/LOguAZLDtvW0rZ8qoTE6EhjLVMjkz08odV4K1AeHZXxJ6X1/Rf8FPGu4o\
             6w9/ELYPd+XNPEIPWHMFV86RR1kcP2Rf2rqpXGs2zGhwIDAQAB",
            "ck10dz1cDtJwXkgd3kObGL3nruDHhnlY1kxc2jIECnQcjWlVfFC0mlN320IId7p8mDY1+3cQ\
             IokGYQapTb/CxDnrypJSG0knWmSk5NW5bdVfP/Z8EHdffulAeoGqBZSkJLryCtkCTyGmiRiV\
             f9HaeZs0c2SFuUUKFOmrUj8jNmSExgCzUx2dwbuycIWYPEW3aOQJ4MfsIaMIAB+QhCcOJErs\
             0sac65d70ryrMv0fegY2a77CvGpVhKkH/h7YWxZmt+MPUea7nk/WiczAOWL2dHkh+N9NEEp1\
             yuLPyugDuy3geC6f01A2ThgevnoduieUlu1oJnTH1l9D0LEh3A2KFQ==",
        ),
        (
            ED25519,
            "v=DKIM1; k=ed25519; p=Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
            "uOhK5FBqzESCvC1LdaExK/uZd7yJGymnJ0VoW8ttw5xv2QGyrtNqf7zWcDDaVo25QiiJjjnN\
             hgJoJZs8tfgUCw==",
        ),
    ];

    fn sign(pem: &str, data: &[u8]) -> Vec<u8> {
        use mail_auth::common::crypto::SigningKey as _;
        match parse_key(pem).unwrap() {
            SigningKey::Rsa(key) => key.sign(data).unwrap(),
            SigningKey::Ed25519(key) => key.sign(data).unwrap(),
        }
    }

    #[test]
    fn records_and_signatures_stay_as_they_were() {
        for (pem, record, signature) in BEFORE {
            assert_eq!(dns_record(pem).unwrap(), record);
            assert_eq!(BASE64.encode(sign(pem, b"signed")), signature);
        }
    }

    #[test]
    fn new_keys_have_the_format_they_had() {
        // An RSA key comes out of OpenSSL as it went in.
        let key = RsaKey::from_der(&key_der(PKCS8).unwrap()).unwrap();
        assert_eq!(key.to_pem().unwrap(), PKCS8);
        let made = generate(Algorithm::Rsa).unwrap();
        assert!(
            made.starts_with("-----BEGIN PRIVATE KEY-----\nMII"),
            "{made}"
        );
        assert!(made.ends_with("\n-----END PRIVATE KEY-----\n"), "{made}");
        assert!(!made.contains('\r'));
        let key = RsaKey::from_der(&key_der(&made).unwrap()).unwrap();
        assert_eq!(
            (key.0.bits(), key.0.rsa().unwrap().check_key().unwrap()),
            (2048, true)
        );

        // RFC 5958 with the public key, as it was made before.
        let made = generate(Algorithm::Ed25519).unwrap();
        let der = key_der(&made).unwrap().secret_der().to_vec();
        assert_eq!((der.len(), &der[..16]), (83, ED25519_HEAD.as_slice()));
        assert_eq!(&der[48..51], ED25519_PUBLIC);
        assert!(
            dns_record(&made)
                .unwrap()
                .ends_with(&BASE64.encode(&der[51..]))
        );
    }

    #[test]
    fn keys_from_other_programs_are_read() {
        // As stored by earlier versions, which this one was made by.
        let stored = "-----BEGIN PRIVATE KEY-----\n\
             MFECAQEwBQYDK2VwBCIEIPSCWFR04KpszkhTsCpwmjaM05wG4AtAZOk4mOwj909U\n\
             gSEASVlKmzd719iubZSMWmGKB5ukirbcvCwEomytbS6ZOd8=\n\
             -----END PRIVATE KEY-----\n";
        assert_eq!(sign(stored, b"signed").len(), 64);
        // With attributes and the public key (RFC 8410, 10.3).
        let attributes = "-----BEGIN PRIVATE KEY-----\n\
             MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n\
             oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\n\
             Z9w7lshQhqowtrbLDFw4rXAxZuE=\n\
             -----END PRIVATE KEY-----\n";
        assert_eq!(dns_record(attributes).unwrap(), BEFORE[2].1);
        assert_eq!(BASE64.encode(sign(attributes, b"signed")), BEFORE[2].2);
        // The same key as early versions of ring wrote it.
        let ours = key_der(BEFORE[2].0).unwrap().secret_der().to_vec();
        let (seed, public) = (&ours[16..48], BEFORE[2].1.rsplit_once("p=").unwrap().1);
        let public = BASE64.decode(public).unwrap();
        let early = |public: &[u8]| {
            let head = [&[0x30, 0x53], &ED25519_HEAD[2..]].concat();
            let der = [&head, seed, b"\xa1\x23\x03\x21\x00", public].concat();
            pem("PRIVATE KEY", &der)
        };
        assert_eq!(dns_record(&early(&public)).unwrap(), BEFORE[2].1);
        assert_eq!(BASE64.encode(sign(&early(&public), b"signed")), BEFORE[2].2);
        // The two have to belong together, and nothing may be missing.
        let mut other = public.clone();
        other[0] ^= 1;
        for wrong in [&other[..], &public[..31], &[&public[..], &[0]].concat()] {
            assert!(parse_key(&early(wrong)).is_err());
        }
        // Short, as many a key from years ago, and long.
        for bits in [1024, 4096] {
            let key = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
            for pem in [
                key.rsa().unwrap().private_key_to_pem().unwrap(),
                key.private_key_to_pem_pkcs8().unwrap(),
            ] {
                let signature = sign(std::str::from_utf8(&pem).unwrap(), b"signed");
                let mut verifier =
                    openssl::sign::Verifier::new(MessageDigest::sha256(), &key).unwrap();
                assert!(verifier.verify_oneshot(&signature, b"signed").unwrap());
            }
        }
    }

    #[test]
    fn what_cannot_sign_is_refused() {
        let (_dir, path) = db();
        let refused = |pem: &str| {
            add_key(&path, "example.test", "s", Algorithm::Rsa, Some(pem))
                .expect_err("no key to sign with")
        };
        let pem = |key: PKey<Private>| {
            String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap()
        };
        let curve =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = openssl::ec::EcKey::generate(&curve).unwrap();
        refused(std::str::from_utf8(&ec.private_key_to_pem().unwrap()).unwrap());
        refused(&pem(PKey::from_ec_key(ec).unwrap()));
        refused(&pem(PKey::generate_x25519().unwrap()));
        refused(&PKCS8.replace("MIIEvQIBADAN", "MIIEvQIBADAM"));
        refused(&format!("{}-----END PRIVATE KEY-----\n", &PKCS8[..500]));
        // Encrypted: nobody is asked for a password.
        let locked = PKey::from_rsa(Rsa::generate(2048).unwrap())
            .unwrap()
            .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_128_cbc(), b"secret")
            .unwrap();
        refused(std::str::from_utf8(&locked).unwrap());
        // Parts of two keys.
        let (one, two) = (Rsa::generate(2048).unwrap(), Rsa::generate(2048).unwrap());
        let own = |number: &openssl::bn::BigNumRef| number.to_owned().unwrap();
        let mixed = Rsa::from_private_components(
            own(one.n()),
            own(one.e()),
            own(two.d()),
            own(one.p().unwrap()),
            own(one.q().unwrap()),
            own(one.dmp1().unwrap()),
            own(one.dmq1().unwrap()),
            own(one.iqmp().unwrap()),
        )
        .unwrap();
        refused(std::str::from_utf8(&mixed.private_key_to_pem().unwrap()).unwrap());
        assert!(list_keys(&path).unwrap().is_empty());
    }
}
