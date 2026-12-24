//! Requests that carry a token, a key or somebody's mail go to the configured
//! address and nowhere else. A redirect would hand them to whoever it names,
//! with a 307 or 308 body and all, also without encryption. Such clients are
//! built with `redirect(Policy::none())`, and a redirect is an error that says
//! where it led.

use reqwest::header::{HeaderMap, LOCATION};
use reqwest::{StatusCode, Url};

/// Why the answer to a request for `asked` was no answer, if it was a redirect.
pub fn refused(asked: &Url, status: StatusCode, headers: &HeaderMap) -> Option<String> {
    if !status.is_redirection() {
        return None;
    }
    // Only the origin: the rest can have a signature or a password in it.
    let to = headers
        .get(LOCATION)
        .and_then(|location| asked.join(location.to_str().ok()?).ok())
        .filter(|to| to.has_host())
        .map(|to| to.origin().ascii_serialization());
    Some(match to {
        Some(to) => {
            format!("HTTP {status} is a redirect to {to}, which is not followed")
        }
        None => format!("HTTP {status} is a redirect, which is not followed"),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// The address of a server that sends every request on to a second one,
    /// and how many requests that one got.
    pub(crate) async fn redirecting(status: u16) -> (String, Arc<AtomicUsize>) {
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = format!("http://{}", second.local_addr().unwrap());
        let reached = Arc::new(AtomicUsize::new(0));
        let count = reached.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = second.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                answer(stream, "200 OK", "").await;
            }
        });
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", first.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = first.accept().await {
                let location = format!("Location: {to}/elsewhere?signature=SECRET\r\n");
                answer(stream, &format!("{status} Elsewhere"), &location).await;
            }
        });
        (address, reached)
    }

    async fn answer(mut stream: tokio::net::TcpStream, status: &str, header: &str) {
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        // The whole request, so that closing does not cut the answer off.
        loop {
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            request.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let Some((head, _)) = text.split_once("\r\n\r\n") else {
                if read == 0 {
                    return;
                }
                continue;
            };
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse::<usize>().unwrap());
            if read == 0 || request.len() >= head.len() + 4 + length {
                break;
            }
        }
        let answer = format!(
            "HTTP/1.1 {status}\r\n{header}Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let _ = stream.write_all(answer.as_bytes()).await;
    }

    #[test]
    fn a_redirect_is_named_without_what_may_be_secret_in_it() {
        let asked = Url::parse("https://id.example.test/introspect").unwrap();
        let said = |status: u16, location: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(location) = location {
                headers.insert(LOCATION, location.parse().unwrap());
            }
            refused(&asked, StatusCode::from_u16(status).unwrap(), &headers)
        };
        assert_eq!(said(200, None), None);
        assert_eq!(said(500, Some("https://other.example.test/")), None);
        let text = said(307, Some("http://me:pw@other.example.test:81/a?sig=SECRET")).unwrap();
        assert_eq!(
            text,
            "HTTP 307 Temporary Redirect is a redirect to http://other.example.test:81, which is not followed"
        );
        assert!(
            said(308, Some("/elsewhere"))
                .unwrap()
                .contains("https://id.example.test,")
        );
        for location in [None, Some("mailto:x@example.test"), Some("http://[")] {
            assert_eq!(
                said(301, location).unwrap(),
                "HTTP 301 Moved Permanently is a redirect, which is not followed"
            );
        }
    }
}
