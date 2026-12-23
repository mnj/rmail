//! HTTP serving shared by the admin console and webmail.
//!
//! Both daemons build an [`axum::Router`] and hand their listeners to an
//! [`HttpServer`], which accepts connections (terminating TLS), limits how
//! many are open, works out the client's address behind trusted reverse
//! proxies, and drives hyper's HTTP/1 implementation with keep-alive,
//! timeouts and graceful shutdown. [`harden`] adds the request body limit
//! and handling timeout every router needs.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::Router;
use axum::body::{Body, HttpBody};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::config::SecurityConfig;
use crate::proxy::Network;
use crate::runtime::GracefulShutdown;
use crate::throttle::client_key;
use crate::tls::ServerTlsReceiver;

/// Deadline for receiving a request's headers; also how long an idle
/// keep-alive connection waits for its next request.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Deadline for reading the body and producing a response.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a client may go without taking any of a response that is
/// waiting to be sent. Event streams with nothing to say are not affected.
pub const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(120);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Refused connections are logged at most this often, so that a flood of
/// them does not fill the log.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);
/// Most forwarding hops looked at in one request.
const MAX_FORWARDED_HOPS: usize = 32;

/// Address of the client, available to handlers as `Extension<Peer>`: the
/// connection's own, or the one a trusted proxy reported (then with port 0).
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub Option<SocketAddr>);

impl Peer {
    pub fn ip(&self) -> Option<IpAddr> {
        self.0.map(|address| address.ip())
    }

    /// The address for logs, without a port that is not known.
    pub fn label(&self) -> Option<String> {
        self.0.map(|address| match address.port() {
            0 => address.ip().to_string(),
            _ => address.to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// Clients behind reverse proxies

/// Reverse proxies whose `X-Forwarded-For` and `Forwarded` headers are
/// believed (`security.http_trusted_proxies`).
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(Vec<Network>);

impl TrustedProxies {
    pub fn parse(networks: &[String]) -> anyhow::Result<Self> {
        networks
            .iter()
            .map(|network| Network::parse(network))
            .collect::<anyhow::Result<Vec<_>>>()
            .map(Self)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(ip))
    }

    /// The client's address for a request that arrived from `peer`.
    ///
    /// The headers are read only when `peer` is a trusted proxy, and from
    /// the right: each proxy appends the address it saw, so entries left of
    /// the first untrusted one are whatever the client chose to send.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !self.contains(peer) {
            return peer;
        }
        let forwarded_for = hops(headers, "x-forwarded-for", Some);
        let forwarded = hops(headers, "forwarded", forwarded_node);
        match (forwarded_for.is_empty(), forwarded.is_empty()) {
            (_, true) => self.walk(peer, &forwarded_for),
            (true, false) => self.walk(peer, &forwarded),
            (false, false) => {
                // A proxy that sets one of the headers passes the other on
                // from the client. Which is which cannot be told, so when
                // they disagree neither is believed.
                let client = self.walk(peer, &forwarded_for);
                if client == self.walk(peer, &forwarded) {
                    client
                } else {
                    peer
                }
            }
        }
    }

    fn walk(&self, peer: IpAddr, hops: &[Option<IpAddr>]) -> IpAddr {
        let mut client = peer;
        for hop in hops.iter().rev().take(MAX_FORWARDED_HOPS) {
            match hop {
                Some(ip) if self.contains(client) => client = *ip,
                _ => break,
            }
        }
        client
    }
}

/// The addresses in a comma-separated forwarding header, oldest first;
/// `None` for an entry that is not an address (`unknown`, `_hidden`).
///
/// Split as bytes: what a client puts to the left of the proxy's entry must
/// not make that entry unreadable.
fn hops<'a>(
    headers: &'a HeaderMap,
    name: &str,
    node: impl Fn(&'a str) -> Option<&'a str>,
) -> Vec<Option<IpAddr>> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(|hop| {
            std::str::from_utf8(hop)
                .ok()
                .and_then(&node)
                .and_then(node_ip)
        })
        .collect()
}

/// Whether the request says it was forwarded for someone, readable or not.
fn is_forwarded(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for") || headers.contains_key("forwarded")
}

/// The `for=` node of one `Forwarded` element (RFC 7239 section 4).
fn forwarded_node(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.trim().eq_ignore_ascii_case("for").then_some(value)
    })
}

/// An address with or without quotes, brackets and a port.
fn node_ip(node: &str) -> Option<IpAddr> {
    let node = node.trim().trim_matches('"').trim();
    let ip = node
        .parse::<IpAddr>()
        .or_else(|_| node.parse::<SocketAddr>().map(|address| address.ip()))
        .ok()
        .or_else(|| node.strip_prefix('[')?.strip_suffix(']')?.parse().ok())?;
    Some(ip.to_canonical())
}

// ---------------------------------------------------------------------------
// Connection limits

/// Open connections (or requests, behind a proxy) per client. IPv6 clients
/// are counted by /64, as for sign-in throttling.
#[derive(Debug)]
struct ClientSlots {
    limit: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// One of a client's slots, given back when dropped.
#[derive(Debug)]
struct ClientSlot {
    slots: Arc<ClientSlots>,
    key: IpAddr,
}

impl ClientSlots {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            open: Mutex::default(),
        })
    }

    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ClientSlot> {
        let key = client_key(ip);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let count = open.entry(key).or_default();
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(ClientSlot {
            slots: self.clone(),
            key,
        })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut open = self.slots.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// A response body that keeps its client's slot until it is sent.
struct SlotBody {
    body: Body,
    _slot: ClientSlot,
}

impl HttpBody for SlotBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A connection that fails once a pending write has made no progress for
/// [`WRITE_STALL_TIMEOUT`], so a client that stops reading cannot hold a
/// response (and its connection) for good.
struct StallGuard<S> {
    inner: S,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> StallGuard<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            stalled: None,
        }
    }

    fn check<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_STALL_TIMEOUT)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for StallGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StallGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        self.check(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.check(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.check(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, data);
        self.check(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// ---------------------------------------------------------------------------
// Listeners

/// What a daemon's HTTP listeners share: connection limits, trusted proxies
/// and the shutdown signal.
#[derive(Clone)]
pub struct HttpServer {
    component: &'static str,
    connections: Arc<Semaphore>,
    clients: Arc<ClientSlots>,
    trusted: Arc<TrustedProxies>,
    shutdown: GracefulShutdown,
    refusal_logged: Arc<Mutex<Option<Instant>>>,
}

impl HttpServer {
    pub fn new(
        component: &'static str,
        security: &SecurityConfig,
        shutdown: GracefulShutdown,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            component,
            connections: Arc::new(Semaphore::new(
                security
                    .http_max_connections
                    .clamp(1, Semaphore::MAX_PERMITS),
            )),
            clients: ClientSlots::new(security.http_max_connections_per_client),
            trusted: Arc::new(
                TrustedProxies::parse(&security.http_trusted_proxies)
                    .context("security.http_trusted_proxies")?,
            ),
            shutdown,
            refusal_logged: Arc::default(),
        })
    }

    /// Accept connections on `listener` until shutdown, terminating TLS
    /// when a context is available.
    pub async fn listen(
        self,
        address: String,
        listener: TcpListener,
        router: Router,
        tls: ServerTlsReceiver,
    ) {
        self.serve_accepted(&address, router, tls, || listener.accept())
            .await;
    }

    async fn serve_accepted<S, F, Fut>(
        &self,
        address: &str,
        router: Router,
        tls: ServerTlsReceiver,
        mut accept: F,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: FnMut() -> Fut,
        Fut: Future<Output = std::io::Result<(S, SocketAddr)>>,
    {
        let mut shutdown_signal = self.shutdown.subscribe();
        loop {
            if *shutdown_signal.borrow() {
                return;
            }
            let (stream, peer) = tokio::select! {
                _ = shutdown_signal.changed() => return,
                accepted = crate::net::retry_accept(self.component, address, &mut accept) => accepted,
            };
            let Ok(permit) = self.connections.clone().try_acquire_owned() else {
                self.refused(peer, "too many connections");
                continue;
            };
            // A proxy's connections carry many clients; those are counted
            // per request instead (see `serve_client`).
            let slot = if self.trusted.contains(peer.ip()) {
                None
            } else {
                let Some(slot) = self.clients.acquire(peer.ip()) else {
                    self.refused(peer, "too many connections from this client");
                    continue;
                };
                Some(slot)
            };
            let session = self.shutdown.start_session();
            let (server, router, tls) = (self.clone(), router.clone(), tls.borrow().clone());
            tokio::spawn(async move {
                let _held = (permit, slot, session);
                let component = server.component;
                let served = match tls {
                    Some(context) => {
                        let handshake = context.acceptor.accept(stream);
                        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
                            Ok(Ok(stream)) => server.serve_client(stream, peer, router).await,
                            Ok(Err(error)) => {
                                crate::structured_log!("error", component, "tls_handshake_failed", { "peer": peer.to_string(), "error": error.to_string() });
                                return;
                            }
                            Err(_) => {
                                crate::structured_log!("warn", component, "tls_handshake_timeout", { "peer": peer.to_string() });
                                return;
                            }
                        }
                    }
                    None => server.serve_client(stream, peer, router).await,
                };
                if let Err(error) = served {
                    crate::structured_log!("debug", component, "connection_error", { "peer": peer.to_string(), "error": error.to_string() });
                }
            });
        }
    }

    fn refused(&self, peer: SocketAddr, reason: &str) {
        let mut logged = self
            .refusal_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if logged.is_none_or(|at| at.elapsed() >= REFUSAL_LOG_INTERVAL) {
            *logged = Some(Instant::now());
            crate::structured_log!("warn", self.component, "connection_refused", { "peer": peer.to_string(), "reason": reason });
        }
    }

    async fn serve_client<S>(
        &self,
        stream: S,
        peer: SocketAddr,
        router: Router,
    ) -> Result<(), hyper::Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let proxied = self.trusted.contains(peer.ip());
        let router = TowerToHyperService::new(router);
        let service = service_fn(move |mut request: Request<Incoming>| {
            let client = self.trusted.client_ip(peer.ip(), request.headers());
            let forwarded = client != peer.ip();
            let peer = if forwarded {
                SocketAddr::new(client, 0)
            } else {
                peer
            };
            request.extensions_mut().insert(Peer(Some(peer)));
            // Requests the proxy makes itself, such as health checks, are
            // not limited: they say nothing about any client. One that was
            // forwarded for a client the proxy did not name counts as the
            // proxy's, so hiding is no way around the limit.
            let slot = (proxied && is_forwarded(request.headers()))
                .then(|| self.clients.acquire(client).ok_or(peer));
            let slot = slot.transpose();
            if let Err(peer) = &slot {
                self.refused(*peer, "too many requests from this client");
            }
            let response = slot.map(|slot| (slot, router.call(request)));
            async move {
                match response {
                    Ok((slot, response)) => {
                        let response = response.await?;
                        Ok::<_, std::convert::Infallible>(match slot {
                            Some(slot) => {
                                response.map(|body| Body::new(SlotBody { body, _slot: slot }))
                            }
                            None => response,
                        })
                    }
                    Err(_) => Ok(too_many_requests()),
                }
            }
        });
        drive(stream, service, Some(self.shutdown.subscribe())).await
    }
}

fn too_many_requests() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        "too many requests from this address at once",
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
    response
}

/// Reject bodies over `max_body_bytes` (413, checked against
/// Content-Length before reading) and requests that take longer than
/// [`REQUEST_TIMEOUT`] (408).
pub fn harden(router: Router, max_body_bytes: usize) -> Router {
    harden_with(router, max_body_bytes, REQUEST_TIMEOUT)
}

/// [`harden`] with a deadline of its own, for routes that take large uploads.
pub fn harden_with(router: Router, max_body_bytes: usize, timeout: Duration) -> Router {
    router
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
}

/// Serve HTTP/1.1 on one connection from `peer` until the client disconnects
/// or `shutdown` flips to true (in-flight requests then finish first).
/// Listeners go through [`HttpServer`]; this is for a stream in hand.
pub async fn serve_connection<S>(
    stream: S,
    peer: Option<SocketAddr>,
    router: Router,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<(), hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let router = TowerToHyperService::new(router);
    let service = service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(Peer(peer));
        router.call(request)
    });
    drive(stream, service, shutdown).await
}

async fn drive<S, H>(
    stream: S,
    service: H,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<(), hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Service<Request<Incoming>, Response = Response, Error = std::convert::Infallible>,
{
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(true)
        // Finish queued requests when the client half-closes its side. That
        // hides one that is gone until something is sent to it, so responses
        // without an end have to send something now and then.
        .half_close(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(StallGuard::new(stream)), service);
    tokio::pin!(connection);
    let Some(mut shutdown) = shutdown else {
        return connection.await;
    };
    tokio::select! {
        result = connection.as_mut() => result,
        // Drop the watch guard before awaiting the connection.
        _ = async { shutdown.wait_for(|stop| *stop).await.map(|_| ()) } => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    }
}

/// Returns true for socket addresses that only accept connections from the
/// local host.
pub fn is_loopback_bind(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .map(|socket| socket.ip().is_loopback())
        .unwrap_or(false)
}

/// Constant-time byte comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn app() -> Router {
        harden(
            Router::new()
                .route("/", get(|| async { "hello" }))
                .route("/echo", post(|body: axum::body::Bytes| async move { body })),
            16,
        )
    }

    async fn exchange(request: &[u8]) -> String {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(serve_connection(server, None, app(), None));
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let _ = task.await;
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn serves_requests_with_keep_alive() {
        let response =
            exchange(b"GET / HTTP/1.1\r\nHost: h\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
        assert_eq!(response.matches("HTTP/1.1 200 OK").count(), 2, "{response}");
        assert!(response.contains("hello"));
    }

    #[tokio::test]
    async fn rejects_oversized_bodies_before_reading_them() {
        let response =
            exchange(b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999\r\n\r\n")
                .await;
        assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    }

    #[tokio::test]
    async fn graceful_shutdown_closes_idle_connections() {
        let (client, server) = tokio::io::duplex(1024);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_connection(server, None, app(), Some(shutdown)));
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("connection closes on shutdown")
            .unwrap()
            .unwrap();
        drop(client);
    }

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in list {
            map.append(*name, value.parse().unwrap());
        }
        map
    }

    #[test]
    fn the_client_address_comes_from_trusted_proxies_only() {
        let trusted = TrustedProxies::parse(&["127.0.0.1".into(), "10.0.0.0/8".into()]).unwrap();
        let resolve = |peer: &str, list: &[(&'static str, &str)]| {
            trusted
                .client_ip(peer.parse().unwrap(), &headers(list))
                .to_string()
        };
        let xff = "x-forwarded-for";
        // Anyone else's header is ignored, as is everyone's by default.
        assert_eq!(resolve("192.0.2.1", &[(xff, "198.51.100.7")]), "192.0.2.1");
        assert_eq!(
            TrustedProxies::default()
                .client_ip(
                    "127.0.0.1".parse().unwrap(),
                    &headers(&[(xff, "198.51.100.7")])
                )
                .to_string(),
            "127.0.0.1"
        );
        assert_eq!(resolve("127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(
            resolve("127.0.0.1", &[(xff, "198.51.100.7")]),
            "198.51.100.7"
        );
        // From the right, past trusted hops, to the first untrusted one;
        // what the client itself sent comes before that.
        assert_eq!(
            resolve("127.0.0.1", &[(xff, "203.0.113.9, 198.51.100.7, 10.1.2.3")]),
            "198.51.100.7"
        );
        assert_eq!(
            resolve("127.0.0.1", &[(xff, "203.0.113.9"), (xff, "198.51.100.7")]),
            "198.51.100.7"
        );
        // Nothing the client puts there hides what the proxy added.
        let mut odd = HeaderMap::new();
        odd.append(xff, HeaderValue::from_bytes(b"\xe9, 198.51.100.7").unwrap());
        let client = trusted.client_ip("127.0.0.1".parse().unwrap(), &odd);
        assert_eq!(client.to_string(), "198.51.100.7");
        // Something that is not an address ends the walk.
        assert_eq!(
            resolve("127.0.0.1", &[(xff, "198.51.100.7, unknown")]),
            "127.0.0.1"
        );
        for forwarded in [
            "for=203.0.113.9, For=\"[2001:db8::7]:4711\";proto=https",
            "for=\"[2001:db8::7]\"",
        ] {
            assert_eq!(
                resolve("127.0.0.1", &[("forwarded", forwarded)]),
                "2001:db8::7"
            );
        }
        // Both headers: only when they agree.
        assert_eq!(
            resolve(
                "127.0.0.1",
                &[(xff, "198.51.100.7"), ("forwarded", "for=198.51.100.7")]
            ),
            "198.51.100.7"
        );
        assert_eq!(
            resolve(
                "127.0.0.1",
                &[(xff, "198.51.100.7"), ("forwarded", "for=203.0.113.9")]
            ),
            "127.0.0.1"
        );
        assert_eq!(
            resolve("::ffff:127.0.0.1", &[(xff, "198.51.100.7:4711")]),
            "198.51.100.7"
        );
    }

    type Accepted = std::io::Result<(tokio::io::DuplexStream, SocketAddr)>;

    /// A server on in-memory connections: send it streams (or accept
    /// errors) with the address they come from.
    fn serve(
        security: SecurityConfig,
        router: Router,
    ) -> (
        tokio::sync::mpsc::UnboundedSender<Accepted>,
        GracefulShutdown,
    ) {
        let shutdown = GracefulShutdown::new();
        let server = HttpServer::new("test", &security, shutdown.clone()).unwrap();
        let (sender, accepted) = tokio::sync::mpsc::unbounded_channel::<Accepted>();
        let accepted = Arc::new(tokio::sync::Mutex::new(accepted));
        let (_, tls) = watch::channel(None);
        tokio::spawn(async move {
            server
                .serve_accepted("memory", router, tls, || {
                    let accepted = accepted.clone();
                    async move {
                        match accepted.lock().await.recv().await {
                            Some(connection) => connection,
                            None => std::future::pending().await,
                        }
                    }
                })
                .await;
        });
        (sender, shutdown)
    }

    fn connect(
        server: &tokio::sync::mpsc::UnboundedSender<Accepted>,
        peer: &str,
    ) -> tokio::io::DuplexStream {
        let (client, stream) = tokio::io::duplex(4096);
        server.send(Ok((stream, peer.parse().unwrap()))).unwrap();
        client
    }

    /// Whether the server still talks HTTP on `client`.
    async fn answers(client: &mut tokio::io::DuplexStream, request: &str) -> Option<String> {
        client.write_all(request.as_bytes()).await.ok()?;
        let mut buffer = vec![0u8; 4096];
        match client.read(&mut buffer).await {
            Ok(0) | Err(_) => None,
            Ok(n) => Some(String::from_utf8_lossy(&buffer[..n]).into_owned()),
        }
    }

    const GET: &str = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";

    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_does_not_end_the_listener() {
        let (server, _shutdown) = serve(SecurityConfig::default(), app());
        for _ in 0..3 {
            // Out of file descriptors.
            server
                .send(Err(std::io::Error::from_raw_os_error(24)))
                .unwrap();
        }
        let mut client = connect(&server, "192.0.2.1:1");
        assert!(answers(&mut client, GET).await.unwrap().contains("200 OK"));
    }

    #[tokio::test]
    async fn connections_are_limited_in_total_and_per_client() {
        let security = SecurityConfig {
            http_max_connections: 3,
            http_max_connections_per_client: 2,
            ..SecurityConfig::default()
        };
        let (server, _shutdown) = serve(security, app());
        let mut first = connect(&server, "[2001:db8::1]:1");
        assert!(answers(&mut first, GET).await.is_some());
        // The same /64 is one client.
        let mut second = connect(&server, "[2001:db8::2]:1");
        assert!(answers(&mut second, GET).await.is_some());
        let mut third = connect(&server, "[2001:db8::3]:1");
        assert!(answers(&mut third, GET).await.is_none(), "client limit");
        let mut other = connect(&server, "192.0.2.1:1");
        assert!(answers(&mut other, GET).await.is_some());
        let mut full = connect(&server, "192.0.2.2:1");
        assert!(answers(&mut full, GET).await.is_none(), "total limit");
        // A closed connection makes room again.
        drop(first);
        for _ in 0..100 {
            let mut again = connect(&server, "[2001:db8::3]:1");
            if answers(&mut again, GET).await.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the slot was not given back");
    }

    #[tokio::test]
    async fn clients_behind_a_proxy_are_limited_one_by_one() {
        let (release, waiting) = watch::channel(false);
        let router =
            Router::new()
                .route(
                    "/",
                    get(|axum::Extension(peer): axum::Extension<Peer>| async move {
                        peer.label().unwrap()
                    }),
                )
                .route(
                    "/hang",
                    get(move || {
                        let mut waiting = waiting.clone();
                        async move {
                            let _ = waiting.wait_for(|done| *done).await;
                        }
                    }),
                );
        let security = SecurityConfig {
            http_max_connections_per_client: 1,
            http_trusted_proxies: vec!["127.0.0.1".into()],
            ..SecurityConfig::default()
        };
        let (server, _shutdown) = serve(security, router);
        let request = |path: &str, client: &str| {
            format!("GET {path} HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: {client}\r\n\r\n")
        };
        let mut hanging = connect(&server, "127.0.0.1:1");
        hanging
            .write_all(request("/hang", "198.51.100.1").as_bytes())
            .await
            .unwrap();
        // More connections from the proxy are fine; more from that client
        // are not.
        let mut proxy = connect(&server, "127.0.0.1:2");
        loop {
            let answer = answers(&mut proxy, &request("/", "198.51.100.1"))
                .await
                .unwrap();
            if answer.contains("503 Service Unavailable") {
                break;
            }
            tokio::task::yield_now().await;
        }
        let other = answers(&mut proxy, &request("/", "198.51.100.2"))
            .await
            .unwrap();
        assert!(other.contains("200 OK"), "{other}");
        assert!(other.ends_with("198.51.100.2"), "{other}");
        release.send(true).unwrap();
        assert!(answers(&mut hanging, "").await.unwrap().contains("200 OK"));
    }

    #[tokio::test]
    async fn hiding_the_client_is_no_way_around_the_limit() {
        let router =
            Router::new()
                .route("/hang", get(std::future::pending::<()>))
                .route(
                    "/",
                    get(|axum::Extension(peer): axum::Extension<Peer>| async move {
                        peer.label().unwrap()
                    }),
                );
        let security = SecurityConfig {
            http_max_connections_per_client: 1,
            http_trusted_proxies: vec!["127.0.0.1".into()],
            ..SecurityConfig::default()
        };
        let (server, _shutdown) = serve(security, router);
        let request =
            |path: &str, headers: &str| format!("GET {path} HTTP/1.1\r\nHost: h\r\n{headers}\r\n");
        // Headers that say nothing certain about the client.
        let hidden = "X-Forwarded-For: unknown\r\n";
        let conflicting = "X-Forwarded-For: 198.51.100.7\r\nForwarded: for=203.0.113.9\r\n";
        let mut hanging = connect(&server, "127.0.0.1:1");
        hanging
            .write_all(request("/hang", hidden).as_bytes())
            .await
            .unwrap();
        let mut proxy = connect(&server, "127.0.0.1:2");
        let refused = async {
            while !answers(&mut proxy, &request("/", hidden))
                .await
                .unwrap()
                .contains("503 Service Unavailable")
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), refused)
            .await
            .expect("hidden clients count together");
        let answer = answers(&mut proxy, &request("/", conflicting)).await;
        assert!(answer.unwrap().contains("503 Service Unavailable"));
        // The proxy's own requests, such as health checks, are not limited.
        let answer = answers(&mut proxy, &request("/", "")).await.unwrap();
        assert!(answer.contains("200 OK"), "{answer}");
    }

    #[tokio::test(start_paused = true)]
    async fn slow_and_idle_connections_are_closed() {
        let (server, _shutdown) = serve(SecurityConfig::default(), app());
        // Headers that never end...
        let mut slow = connect(&server, "192.0.2.1:1");
        let started = tokio::time::Instant::now();
        slow.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n")
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = slow.read_to_end(&mut rest).await;
        assert!(started.elapsed() <= HEADER_READ_TIMEOUT * 2);
        // ...and a connection kept open after a request without another.
        let mut idle = connect(&server, "192.0.2.1:2");
        assert!(answers(&mut idle, GET).await.is_some());
        let started = tokio::time::Instant::now();
        let _ = idle.read_to_end(&mut rest).await;
        assert!(started.elapsed() <= HEADER_READ_TIMEOUT * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_loses_the_connection() {
        let router = Router::new().route("/", get(|| async { "x".repeat(1 << 20) }));
        let (server, shutdown) = serve(SecurityConfig::default(), router);
        let mut client = connect(&server, "192.0.2.1:1");
        client.write_all(GET.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(shutdown.active_sessions(), 1);
        tokio::time::sleep(WRITE_STALL_TIMEOUT).await;
        assert_eq!(shutdown.active_sessions(), 0);
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_bind("127.0.0.1:8080"));
        assert!(is_loopback_bind("[::1]:8080"));
        assert!(!is_loopback_bind("0.0.0.0:8080"));
        assert!(!is_loopback_bind("[::]:8080"));
    }
}
