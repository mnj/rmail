//! Request bodies that carry a whole message: sending, drafts, JMAP uploads
//! and ActiveSync. They may be far larger than other requests, so they are
//! read by the handler, after it knows who is asking, and only a few large
//! ones at a time are held in memory.

use std::sync::LazyLock;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use rmail_common::message_size::max_message_bytes;
use tokio::sync::{Semaphore, SemaphorePermit};

/// Deadline for these requests; the usual minute would need a fast line.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Bodies up to this size are not counted.
const SMALL: usize = 1024 * 1024;
/// Larger bodies held at once. Each is parsed, decoded and built into a
/// message, so it takes a few times its size.
const MAX_LARGE: usize = 4;
/// How long a large request waits for its turn.
const WAIT: Duration = Duration::from_secs(30);

static LARGE: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(MAX_LARGE));

/// The largest body. Attachments come as base64 in JSON, which is no larger
/// than they are in the message; the rest is for the text in its forms.
pub(crate) fn max_body_bytes() -> usize {
    max_message_bytes().saturating_add(6 * 1024 * 1024)
}

/// A body, and its place among the large ones for as long as it is used.
pub(crate) struct MessageBody {
    pub bytes: Bytes,
    _place: Option<SemaphorePermit<'static>>,
}

pub(crate) async fn read(body: Body, limit: usize) -> Result<MessageBody, Box<Response>> {
    read_with(body, limit, &LARGE, WAIT).await
}

async fn read_with(
    body: Body,
    limit: usize,
    large: &'static Semaphore,
    wait: Duration,
) -> Result<MessageBody, Box<Response>> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    let mut place = None;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            let status = if over_limit(&error) {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            Box::new(status.into_response())
        })?;
        if bytes.len() + chunk.len() > limit {
            return Err(Box::new(StatusCode::PAYLOAD_TOO_LARGE.into_response()));
        }
        if place.is_none() && bytes.len() + chunk.len() > SMALL {
            place = match tokio::time::timeout(wait, large.acquire()).await {
                Ok(Ok(permit)) => Some(permit),
                _ => {
                    return Err(Box::new(
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "too many large messages at once, try again in a moment",
                        )
                            .into_response(),
                    ));
                }
            };
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(MessageBody {
        bytes: bytes.into(),
        _place: place,
    })
}

/// The router's own body limit came first.
fn over_limit(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source())
        .any(|error| error.is::<http_body_util::LengthLimitError>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bodies_are_capped_and_large_ones_take_turns() {
        static ONE: Semaphore = Semaphore::const_new(1);
        let wait = Duration::from_millis(20);
        let read = |size: usize| read_with(Body::from(vec![0; size]), 3 * SMALL, &ONE, wait);

        let refused = read(3 * SMALL + 1).await.err().unwrap();
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let held = read(2 * SMALL).await.ok().unwrap();
        assert_eq!(held.bytes.len(), 2 * SMALL);
        let busy = read(2 * SMALL).await.err().unwrap();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Ordinary messages do not wait behind large ones.
        assert!(read(SMALL).await.is_ok());
        drop(held);
        assert!(read(2 * SMALL).await.is_ok());
    }
}
