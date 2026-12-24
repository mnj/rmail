//! The hybrid key exchange (X25519MLKEM768, RFC 10024) for outgoing mail.
//!
//! OpenSSL 3.5 and later offer it by themselves. Earlier ones, which systems
//! that rMail supports still have, do not know it, so everything here goes by
//! what the library that is loaded really sends: nothing is linked that an
//! earlier one lacks, and what the administrator put in `openssl.cnf` counts.
//!
//! The first message of a handshake grows beyond one packet with it, and some
//! old servers and firewalls hang or hang up on that. They get a second try
//! without it, on a new connection, and are remembered for a while. That is
//! the only thing the second try is without: whatever demands TLS, and an
//! authenticated server, demands it just the same. Somebody on the way could
//! force the second try, and would still have to break X25519.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::Result;
use openssl::ssl::{HandshakeError, SslConnector, SslConnectorBuilder, SslMethod};
use rmail_common::checkup::sending::Library;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The key exchanges a handshake offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyExchange {
    /// Those OpenSSL does by itself.
    Default,
    /// The same without the ones that make the first message large.
    Classical,
}

const HYBRID: &str = "X25519MLKEM768";
const HYBRID_ID: u16 = 0x11ec;

/// Groups by their number in the TLS registry, with OpenSSL's name. Those with
/// ML-KEM in them are left out.
const CLASSICAL: &[(u16, &str)] = &[
    (0x0017, "P-256"),
    (0x0018, "P-384"),
    (0x0019, "P-521"),
    (0x001d, "X25519"),
    (0x001e, "X448"),
    (0x0100, "ffdhe2048"),
    (0x0101, "ffdhe3072"),
    (0x0102, "ffdhe4096"),
    (0x0103, "ffdhe6144"),
    (0x0104, "ffdhe8192"),
];

/// What a connection sends first, without a server.
#[derive(Debug)]
struct Unanswered(Vec<u8>);

impl Write for Unanswered {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Unanswered {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// The groups that a client made by `builder` offers, the preferred first.
fn offered(builder: SslConnectorBuilder) -> Result<Vec<u16>> {
    let sent = match builder.build().connect("localhost", Unanswered(Vec::new())) {
        Err(HandshakeError::WouldBlock(waiting)) => waiting.get_ref().0.clone(),
        Err(error) => anyhow::bail!("starting a handshake: {error}"),
        Ok(_) => anyhow::bail!("a handshake ended without a server"),
    };
    supported_groups(&sent).ok_or_else(|| anyhow::anyhow!("unexpected first message"))
}

/// The `supported_groups` in a ClientHello (RFC 9846, section 4.1.2).
fn supported_groups(record: &[u8]) -> Option<Vec<u16>> {
    /// Splits off what a length of `size` bytes is followed by.
    fn counted<'a>(rest: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
        let (length, after) = rest.split_at_checked(size)?;
        let length = length
            .iter()
            .fold(0, |sum, byte| sum << 8 | usize::from(*byte));
        let (content, after) = after.split_at_checked(length)?;
        *rest = after;
        Some(content)
    }
    // Record type and version, then message type.
    let mut rest = record.get(3..)?;
    let mut rest = counted(&mut rest, 2)?.get(1..)?;
    // Version and random.
    let mut rest = counted(&mut rest, 3)?.get(34..)?;
    let _session = counted(&mut rest, 1)?;
    let _cipher_suites = counted(&mut rest, 2)?;
    let _compression = counted(&mut rest, 1)?;
    let mut extensions = counted(&mut rest, 2)?;
    while let Some((kind, after)) = extensions.split_at_checked(2) {
        extensions = after;
        let mut content = counted(&mut extensions, 2)?;
        if kind == [0, 10] {
            let groups = counted(&mut content, 2)?.chunks_exact(2);
            return Some(
                groups
                    .map(|id| u16::from_be_bytes([id[0], id[1]]))
                    .collect(),
            );
        }
    }
    None
}

/// The names of the classical ones among `offered`, for OpenSSL to offer only
/// those. `None` when the hybrid is not there, so that nothing is to be had by
/// leaving it out.
fn without_hybrid(offered: &[u16]) -> Option<String> {
    if !offered.contains(&HYBRID_ID) {
        return None;
    }
    let names = offered
        .iter()
        .filter_map(|id| CLASSICAL.iter().find(|(known, _)| known == id))
        .map(|(_, name)| *name)
        .collect::<Vec<_>>();
    if names.is_empty() {
        return None;
    }
    let names = names.join(":");
    builder().ok()?.set_groups_list(&names).ok()?;
    Some(names)
}

fn builder() -> Result<SslConnectorBuilder> {
    Ok(SslConnector::builder(SslMethod::tls_client())?)
}

/// The groups for a second try. `None` when the first one had no hybrid.
fn second_try() -> Option<&'static str> {
    static GROUPS: OnceLock<Option<String>> = OnceLock::new();
    GROUPS
        .get_or_init(|| without_hybrid(&offered(builder().ok()?).ok()?))
        .as_deref()
}

/// Whether a handshake with `key_exchange` offers the hybrid.
pub(crate) fn is_offered(key_exchange: KeyExchange) -> bool {
    key_exchange == KeyExchange::Default && second_try().is_some()
}

/// Leave the hybrid out of what `builder` offers if `key_exchange` says so.
pub(crate) fn restrict(builder: &mut SslConnectorBuilder, key_exchange: KeyExchange) -> Result<()> {
    if key_exchange == KeyExchange::Classical
        && let Some(groups) = second_try()
    {
        builder.set_groups_list(groups)?;
    }
    Ok(())
}

/// The OpenSSL that is loaded, for the security check.
pub(crate) fn library() -> Library {
    let version = openssl::version::version();
    let knows_hybrid = builder().is_ok_and(|mut builder| builder.set_groups_list(HYBRID).is_ok());
    Library {
        // The date after it is of no use to anybody.
        name: version.split(' ').take(2).collect::<Vec<_>>().join(" "),
        knows_hybrid,
        offers_hybrid: is_offered(KeyExchange::Default),
    }
}

/// The server, or something before it, hung up, stayed silent or gave up
/// instead of answering the first message, which had the hybrid in it.
#[derive(Debug)]
pub(crate) struct HelloRefused(pub(crate) String);

impl std::fmt::Display for HelloRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HelloRefused {}

/// The first byte a server sent, which tells what kind of record it is.
#[derive(Debug, Clone, Default)]
pub(crate) struct FirstByte(Arc<OnceLock<u8>>);

impl FirstByte {
    /// The server said nothing, or gave up with an alert, instead of going on
    /// with the handshake.
    pub(crate) fn is_refusal(&self) -> bool {
        matches!(self.0.get(), None | Some(21))
    }
}

/// A stream whose [`FirstByte`] is noted.
pub(crate) struct Watched<S> {
    stream: S,
    first: FirstByte,
}

impl<S> Watched<S> {
    pub(crate) fn new(stream: S) -> (Self, FirstByte) {
        let first = FirstByte::default();
        let watched = Self {
            stream,
            first: first.clone(),
        };
        (watched, first)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if let Some(byte) = buffer.filled().get(before) {
            let _ = self.first.0.set(*byte);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Hosts that only a second try worked with, and until when they get none of
/// the hybrid.
#[derive(Default)]
struct Avoided(HashMap<(String, u16), Instant>);

impl Avoided {
    /// Servers get updated, so each is asked again once a day.
    const WHILE: Duration = Duration::from_secs(24 * 60 * 60);
    /// There are few such servers. More than this is somebody's doing.
    const MOST: usize = 10_000;

    fn contains(&self, host: &str, port: u16, now: Instant) -> bool {
        self.0
            .get(&(host.to_ascii_lowercase(), port))
            .is_some_and(|until| now < *until)
    }

    fn insert(&mut self, host: &str, port: u16, now: Instant) {
        if self.0.len() >= Self::MOST {
            self.0.retain(|_, until| now < *until);
        }
        if self.0.len() < Self::MOST {
            let key = (host.to_ascii_lowercase(), port);
            self.0.insert(key, now + Self::WHILE);
        }
    }
}

static AVOIDED: LazyLock<Mutex<Avoided>> = LazyLock::new(Mutex::default);

fn avoided() -> std::sync::MutexGuard<'static, Avoided> {
    AVOIDED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What to offer `host` first.
pub(crate) fn for_host(host: &str, port: u16) -> KeyExchange {
    if avoided().contains(host, port, Instant::now()) {
        KeyExchange::Classical
    } else {
        KeyExchange::Default
    }
}

/// Only the second try worked with `host`.
pub(crate) fn avoid(host: &str, port: u16) {
    avoided().insert(host, port, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offering(groups: &str) -> Vec<u16> {
        let mut builder = builder().unwrap();
        builder.set_groups_list(groups).unwrap();
        offered(builder).unwrap()
    }

    #[test]
    fn what_openssl_offers_is_read_from_what_it_sends() {
        assert_eq!(offering("P-384:X25519"), [0x18, 0x1d]);
        // With the loaded library's own choice, whatever that is.
        let own = offered(builder().unwrap()).unwrap();
        assert!(own.contains(&0x17), "{own:x?}");
        let library = library();
        assert!(library.name.starts_with("OpenSSL "), "{}", library.name);
        assert_eq!(library.offers_hybrid, own.contains(&HYBRID_ID));
        assert!(library.knows_hybrid || !library.offers_hybrid);
        assert_eq!(is_offered(KeyExchange::Default), library.offers_hybrid);
        assert!(!is_offered(KeyExchange::Classical));
    }

    #[test]
    fn a_second_try_differs_only_in_the_hybrid() {
        let own = offered(builder().unwrap()).unwrap();
        let mut second = builder().unwrap();
        restrict(&mut second, KeyExchange::Classical).unwrap();
        let second = offered(second).unwrap();
        let expected = own
            .iter()
            .copied()
            .filter(|id| CLASSICAL.iter().any(|(known, _)| known == id));
        assert_eq!(second, expected.collect::<Vec<_>>());
        // An administrator's own choice is kept, too.
        assert_eq!(
            without_hybrid(&[HYBRID_ID, 0x18, 0x17]).as_deref(),
            Some("P-384:P-256")
        );
    }

    /// As with OpenSSL 3.0, or when its settings leave the hybrid out.
    #[test]
    fn without_the_hybrid_there_is_no_second_try() {
        assert_eq!(without_hybrid(&offering("X25519:P-256")), None);
        // Nor when nothing else is offered.
        assert_eq!(without_hybrid(&[HYBRID_ID]), None);
        let mut builder = builder().unwrap();
        assert!(builder.set_groups_list("no-such-group").is_err());
        assert!(offered(builder).is_ok(), "an unknown name does no harm");
    }

    #[test]
    fn a_first_message_that_is_cut_short_is_no_reason_to_panic() {
        let Err(HandshakeError::WouldBlock(waiting)) = builder()
            .unwrap()
            .build()
            .connect("localhost", Unanswered(Vec::new()))
        else {
            panic!("it needs a server");
        };
        let sent = &waiting.get_ref().0;
        assert!(supported_groups(sent).is_some());
        for end in 0..sent.len() {
            assert_eq!(supported_groups(&sent[..end]), None);
        }
    }

    #[test]
    fn hosts_are_avoided_for_a_while_and_not_without_limit() {
        let mut avoided = Avoided::default();
        let now = Instant::now();
        avoided.insert("Old.example", 25, now);
        assert!(avoided.contains("old.example", 25, now));
        assert!(!avoided.contains("old.example", 465, now));
        assert!(!avoided.contains("old.example", 25, now + Avoided::WHILE));
        for index in 0..2 * Avoided::MOST {
            avoided.insert(&format!("mx{index}.example"), 25, now);
        }
        assert_eq!(avoided.0.len(), Avoided::MOST);
        // Those whose time is over make room.
        avoided.insert("new.example", 25, now + Avoided::WHILE);
        assert_eq!(avoided.0.len(), 1);
    }
}
