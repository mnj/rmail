//! The answer when a mailbox's database is in use for longer than a request
//! waits for it (see `rmail_common::sqlite_pool::is_busy`), over HTTP.
//!
//! An app that hears "404" or "you are signed out" acts on it: it deletes its
//! copy, or asks for the password. So whatever turns an error into an answer
//! of its own asks here first.

use axum::body::HttpBody;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rmail_common::sqlite_pool::is_busy;

pub(crate) const MESSAGE: &str = "The mailbox is busy. Try again in a moment.";

/// Seconds until it is worth another try.
const RETRY_AFTER: HeaderValue = HeaderValue::from_static("5");

pub(crate) fn response() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, MESSAGE).into_response()
}

/// `otherwise`, unless `error` only says that a database was busy.
pub(crate) fn or<R: IntoResponse>(
    error: anyhow::Error,
    otherwise: impl FnOnce(anyhow::Error) -> R,
) -> Response {
    if is_busy(&error) {
        response()
    } else {
        otherwise(error).into_response()
    }
}

/// For what can be done without when it fails: `None` then. Not when it only
/// could not be read right now, which would look as if it were not there.
pub(crate) fn optional<T>(result: anyhow::Result<T>) -> anyhow::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_busy(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

/// Say when to come back with every 503, wherever it is made, and why with
/// those that are a mere status.
pub(crate) async fn retry_after(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
        if response.body().size_hint().exact() == Some(0) {
            response = self::response();
        }
        response
            .headers_mut()
            .entry(header::RETRY_AFTER)
            .or_insert(RETRY_AFTER);
    }
    response
}

/// Where a database may become busy in the middle of a request, for the tests
/// that lock it there.
#[cfg(not(test))]
pub(crate) mod hooks {
    pub(crate) fn step(_name: &'static str) {}

    pub(crate) fn unreadable() -> bool {
        false
    }
}

#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::{Cell, RefCell};

    type Hook = Box<dyn FnMut(&'static str)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static UNREADABLE: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn step(name: &'static str) {
        HOOK.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook(name);
            }
        });
    }

    /// Whether to act as if the mailbox could not be read either, which a lock
    /// does only while SQLite recovers or replaces its log.
    pub(crate) fn unreadable() -> bool {
        UNREADABLE.get()
    }

    pub(crate) fn set_unreadable(unreadable: bool) {
        UNREADABLE.set(unreadable);
    }

    /// Call `hook` at each step of what this thread does.
    pub(crate) fn on_step(hook: Option<Hook>) {
        HOOK.set(hook);
    }
}
