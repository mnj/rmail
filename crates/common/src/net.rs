use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct TcpListenerConfig {
    #[serde(default = "default_backlog")]
    pub backlog: u32,
    /// Permit multiple rMail processes to bind the same address for rolling
    /// restarts or kernel-level load distribution. Disabled by default.
    #[serde(default)]
    pub reuse_port: bool,
    /// Keep IPv6 wildcard listeners separate from IPv4 listeners. Set false to
    /// make a single `[::]:port` listener accept both address families.
    #[serde(default = "default_ipv6_only")]
    pub ipv6_only: bool,
}

const fn default_backlog() -> u32 {
    1024
}

const fn default_ipv6_only() -> bool {
    true
}

impl Default for TcpListenerConfig {
    fn default() -> Self {
        Self {
            backlog: default_backlog(),
            reuse_port: false,
            ipv6_only: default_ipv6_only(),
        }
    }
}

pub fn bind_tcp_listener(addr: &str) -> Result<TcpListener> {
    bind_tcp_listener_with_config(addr, &TcpListenerConfig::default())
}

pub fn bind_tcp_listener_with_config(
    addr: &str,
    config: &TcpListenerConfig,
) -> Result<TcpListener> {
    let addr: SocketAddr = addr
        .parse()
        .with_context(|| format!("invalid listen address {addr:?}"))?;
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("creating socket for {addr}"))?;
    socket
        .set_reuse_address(true)
        .with_context(|| format!("setting SO_REUSEADDR for {addr}"))?;
    if config.reuse_port {
        #[cfg(unix)]
        socket
            .set_reuse_port(true)
            .with_context(|| format!("setting SO_REUSEPORT for {addr}"))?;
        #[cfg(not(unix))]
        anyhow::bail!("reuse_port is not supported on this platform");
    }
    if addr.is_ipv6() {
        socket
            .set_only_v6(config.ipv6_only)
            .with_context(|| format!("setting IPV6_V6ONLY for {addr}"))?;
    }
    socket
        .set_nonblocking(true)
        .with_context(|| format!("setting nonblocking mode for {addr}"))?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("binding listener on {addr}"))?;
    let backlog =
        i32::try_from(config.backlog).context("TCP listener backlog exceeds the platform limit")?;
    if backlog < 1 {
        anyhow::bail!("TCP listener backlog must be at least 1");
    }
    socket
        .listen(backlog)
        .with_context(|| format!("listening on {addr}"))?;
    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener).with_context(|| format!("creating tokio listener for {addr}"))
}

/// Pause after the first failed accept; doubled per consecutive failure.
const ACCEPT_RETRY_INITIAL: Duration = Duration::from_millis(100);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(1);

/// Accept the next connection on `listener`. A failed accept (usually the
/// process running out of file descriptors or memory) is logged and retried
/// after a short pause instead of ending the listener, which would otherwise
/// stay down until the daemon restarts.
pub async fn accept_retrying(
    listener: &TcpListener,
    component: &str,
    address: &str,
) -> (TcpStream, SocketAddr) {
    retry_accept(component, address, || listener.accept()).await
}

pub(crate) async fn retry_accept<T, F, Fut>(component: &str, address: &str, mut accept: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let mut pause = ACCEPT_RETRY_INITIAL;
    loop {
        match accept().await {
            Ok(accepted) => return accepted,
            Err(error) => {
                crate::structured_log!("error", component, "accept_failed", {
                    "listener": address,
                    "error": error.to_string(),
                    "retry_ms": pause.as_millis() as u64,
                });
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(ACCEPT_RETRY_MAX);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ACCEPT_RETRY_MAX, Duration, TcpListenerConfig, bind_tcp_listener,
        bind_tcp_listener_with_config, retry_accept,
    };

    /// True when the host has no usable IPv6 (common in containers). The OS
    /// error sits below our context, so inspect the whole error chain.
    fn ipv6_unavailable(error: &anyhow::Error) -> bool {
        let text = format!("{error:#}");
        text.contains("Cannot assign requested address")
            || text.contains("Address family not supported")
            || text.contains("Network is unreachable")
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_loopback_can_share_port() {
        let v4 = bind_tcp_listener("127.0.0.1:0").expect("bind ipv4");
        let port = v4.local_addr().expect("local addr").port();
        let v6_addr = format!("[::1]:{port}");

        match bind_tcp_listener(&v6_addr) {
            Ok(_v6) => {}
            Err(err) if ipv6_unavailable(&err) => {}
            Err(err) => panic!("failed to bind IPv6 loopback on same port: {err:#}"),
        }
    }

    #[tokio::test]
    async fn listener_can_rebind_immediately_after_active_connection_closes() {
        let listener = bind_tcp_listener("127.0.0.1:0").expect("first bind");
        let address = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        drop(listener);
        drop(server);
        drop(client);

        bind_tcp_listener(&address.to_string()).expect("immediate rebind with SO_REUSEADDR");
    }

    #[tokio::test]
    async fn ipv6_wildcard_can_be_configured_as_one_dual_stack_socket() {
        let config = TcpListenerConfig {
            ipv6_only: false,
            ..TcpListenerConfig::default()
        };
        let listener = match bind_tcp_listener_with_config("[::]:0", &config) {
            Ok(listener) => listener,
            Err(error) if ipv6_unavailable(&error) => return,
            Err(error) => panic!("dual-stack bind failed: {error:#}"),
        };
        let port = listener.local_addr().unwrap().port();
        let client = tokio::net::TcpStream::connect(("127.0.0.1", port));
        let accepted = listener.accept();
        let (client, accepted) = tokio::join!(client, accepted);

        client.expect("IPv4 connection to dual-stack listener");
        accepted.expect("accept IPv4 connection on IPv6 wildcard");
    }

    #[test]
    fn listener_options_validate_backlog() {
        let config = TcpListenerConfig {
            backlog: 0,
            ..TcpListenerConfig::default()
        };
        assert!(bind_tcp_listener_with_config("127.0.0.1:0", &config).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reuse_port_is_explicit_and_allows_parallel_listeners() {
        let config = TcpListenerConfig {
            reuse_port: true,
            ..TcpListenerConfig::default()
        };
        let first = bind_tcp_listener_with_config("127.0.0.1:0", &config).unwrap();
        let address = first.local_addr().unwrap();
        let second = bind_tcp_listener_with_config(&address.to_string(), &config).unwrap();

        assert_eq!(second.local_addr().unwrap(), address);
    }

    #[tokio::test(start_paused = true)]
    async fn accept_errors_are_retried_with_capped_backoff() {
        let started = tokio::time::Instant::now();
        let mut attempts = 0;
        let accepted = retry_accept("test", "127.0.0.1:0", || {
            attempts += 1;
            let attempt = attempts;
            async move {
                if attempt <= 6 {
                    Err(std::io::Error::from_raw_os_error(24)) // EMFILE
                } else {
                    Ok(attempt)
                }
            }
        })
        .await;
        assert_eq!(accepted, 7);
        // 100 + 200 + 400 + 800 ms, then capped at 1 s twice.
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(1_500) + ACCEPT_RETRY_MAX * 2
        );
    }
}
