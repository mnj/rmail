//! Activity: the page that shows who changed what, and the parts of its
//! record that belong to requests. What an entry is and how it is written is
//! in `rmail_common::activity`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Query, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmail_common::activity::{
    self, Actor, CSV_HEADER, Entry, Failure, Filter, Kind, MAX_PAGE, Via, entries,
};
use rmail_common::http::Peer;
use serde::Deserialize;
use serde_json::json;

use super::{AdminState, ApiError, Shared, blocking, error, require_db};

const DEFAULT_PAGE: usize = 50;
/// How often old entries are looked for.
const PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);
const FIRST_PRUNE: Duration = Duration::from_secs(5 * 60);

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/activity", get(show))
        .route("/api/activity/export", get(export))
}

// ---------------------------------------------------------------------------
// Whose request it is

tokio::task_local! {
    static ACTOR: Actor;
}

/// Whoever sent the request that is being answered, once they are known.
pub(super) fn actor() -> Option<Actor> {
    ACTOR.try_with(Clone::clone).ok()
}

/// Requests that are no GET and change nothing, so they leave no entry, and
/// why. A test finds every other one that leaves none.
pub(crate) const UNRECORDED: &[(Method, &str, &str)] = &[
    (Method::POST, "/api/settings/clashes", "only compares"),
    (Method::POST, "/api/checkup", "looks at the server again"),
    (Method::POST, "/api/dns-checks", "asks DNS again"),
    (
        Method::POST,
        "/api/dns-checks/test",
        "signs a message nobody gets",
    ),
    (Method::POST, "/api/setup-guide/check", "looks again"),
    (
        Method::POST,
        "/api/setup-guide/scanners",
        "asks whether they answer",
    ),
    (
        Method::POST,
        "/api/admin/two-factor/start",
        "nothing applies before it is confirmed",
    ),
    (Method::POST, "/api/backups/look", "reads a backup"),
    (
        Method::POST,
        "/api/backups/close",
        "closes what the page shows",
    ),
    (
        Method::POST,
        "/api/organization/reload",
        "loads what is saved",
    ),
    (Method::POST, "/api/organization/test", "tries a model"),
];

fn is_unrecorded(method: &Method, path: &str) -> bool {
    UNRECORDED
        .iter()
        .any(|(known, at, _)| known == method && *at == path)
}

/// Answer a request of `actor`. A change that no handler has recorded gets an
/// entry that says little, which is better than none.
pub(super) async fn recording(
    state: &AdminState,
    actor: Actor,
    request: Request,
    next: Next,
) -> Response {
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return next.run(request).await;
    }
    let (method, path) = (request.method().clone(), request.uri().path().to_string());
    let response = ACTOR.scope(actor.clone(), next.run(request)).await;
    if response.status().is_success() && !actor.is_noted() && !is_unrecorded(&method, &path) {
        record(state, actor, entries::other(&format!("{method} {path}"))).await;
    }
    response
}

/// Record `entry` for somebody whose request was not let in as theirs yet.
async fn record(state: &AdminState, actor: Actor, entry: Entry) {
    let Some(db) = state.db_path.clone() else {
        return;
    };
    let work = move || {
        let _acting = activity::act_as(actor);
        activity::record(Path::new(&db), entry);
        Ok(())
    };
    // What goes wrong with the record itself is logged where it is written.
    let _ = blocking(work).await;
}

// ---------------------------------------------------------------------------
// Sign-ins

pub(super) async fn signed_in(state: &AdminState, user: &str, peer: Peer) {
    let actor = Actor::new(user, Via::Console, peer.ip());
    record(state, actor, entries::signed_in(false)).await;
}

/// Where scripts signed in from lately. They do so with each request, and
/// monitoring sends one every few seconds.
#[derive(Default)]
pub(crate) struct Scripts(Mutex<HashMap<(String, Option<IpAddr>), Instant>>);

const SCRIPT_AGAIN_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SCRIPTS: usize = 1000;

impl Scripts {
    /// Whether this is worth an entry.
    fn is_new(&self, user: &str, address: Option<IpAddr>) -> bool {
        let mut known = self.0.lock().unwrap_or_else(|broken| broken.into_inner());
        let key = (user.to_string(), address);
        if known
            .get(&key)
            .is_some_and(|since| since.elapsed() < SCRIPT_AGAIN_AFTER)
        {
            return false;
        }
        known.retain(|_, since| since.elapsed() < SCRIPT_AGAIN_AFTER);
        if known.len() >= MAX_SCRIPTS {
            return false;
        }
        known.insert(key, Instant::now());
        true
    }
}

pub(super) async fn script_signed_in(state: &AdminState, user: &str, peer: Peer) {
    if state.scripts.is_new(user, peer.ip()) {
        let actor = Actor::new(user, Via::Script, peer.ip());
        record(state, actor, entries::signed_in(true)).await;
    }
}

pub(super) async fn sign_in_failed(state: &AdminState, failure: Failure, peer: Peer) {
    count_failure(state, failure, peer.ip()).await;
}

/// Somebody signed in gave a wrong password for a change that asks for it.
pub(super) async fn confirmation_failed(state: &AdminState) {
    let address = actor().and_then(|actor| actor.address());
    count_failure(state, Failure::Confirmation, address).await;
}

async fn count_failure(state: &AdminState, failure: Failure, address: Option<IpAddr>) {
    let Some(db) = state.db_path.clone() else {
        return;
    };
    let failed = state.failed_sign_ins.clone();
    let noted = blocking(move || failed.note(Path::new(&db), failure, address)).await;
    if let Err(error) = noted {
        web_log!("warn", "failed_sign_in_not_recorded", { "error": format!("{error:#}") });
    }
}

// ---------------------------------------------------------------------------
// The page

/// `?who=…&kind=…&object=…&domain=…&q=…&from=…&to=…`, with times in Unix
/// seconds, and for a page also `before` (the `next` of the page before it)
/// and `limit`.
#[derive(Deserialize)]
struct Wanted {
    #[serde(default)]
    who: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    object: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    from: Option<i64>,
    #[serde(default)]
    to: Option<i64>,
    #[serde(default)]
    before: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    format: String,
}

impl Wanted {
    fn filter(&self) -> Result<Filter, ApiError> {
        let kind = match self.kind.as_str() {
            "" => None,
            kind => Some(Kind::parse(kind).ok_or_else(|| {
                ApiError(StatusCode::BAD_REQUEST, "there is no such kind".into())
            })?),
        };
        let some = |text: &String| Some(text.clone()).filter(|text| !text.is_empty());
        Ok(Filter {
            who: some(&self.who),
            kind,
            object: some(&self.object),
            domain: some(&self.domain),
            text: some(&self.q),
            from: self.from,
            to: self.to,
        })
    }
}

async fn show(State(state): State<Shared>, Query(wanted): Query<Wanted>) -> Response {
    let (db, filter) = match require_db(&state).and_then(|db| Ok((db, wanted.filter()?))) {
        Ok(it) => it,
        Err(error) => return error.into_response(),
    };
    let result = blocking(move || {
        let db = Path::new(&db);
        let limit = wanted.limit.unwrap_or(DEFAULT_PAGE);
        let mut view = json!(activity::list(db, &filter, wanted.before, limit)?);
        // What there is to choose from does not change from page to page.
        if wanted.before.is_none() {
            let kept = rmail_common::settings::activity(&rmail_common::settings::open(db)?)?;
            view["people"] = json!(activity::people(db)?);
            view["kinds"] = Kind::ALL
                .iter()
                .map(|kind| json!({ "id": kind.as_str(), "label": kind.label() }))
                .collect();
            view["kept"] = json!({ "days": kept.keep_days, "entries": kept.max_entries });
        }
        Ok(view)
    });
    match result.await {
        Ok(view) => Json(view).into_response(),
        Err(error) => super::unavailable(&error),
    }
}

/// All entries that fit, as a file. It is sent while it is read, so that it
/// may be long.
async fn export(State(state): State<Shared>, Query(wanted): Query<Wanted>) -> Response {
    let (db, filter) = match require_db(&state).and_then(|db| Ok((db, wanted.filter()?))) {
        Ok(it) => it,
        Err(error) => return error.into_response(),
    };
    let (csv, media) = match wanted.format.as_str() {
        "csv" => (true, "text/csv; charset=utf-8"),
        "json" => (false, "application/json"),
        _ => return error(StatusCode::BAD_REQUEST, "format must be csv or json"),
    };
    struct At {
        before: Option<i64>,
        begun: bool,
        done: bool,
    }
    let at = At {
        before: None,
        begun: false,
        done: false,
    };
    let parts = futures_util::stream::unfold(at, move |at| {
        let (db, filter) = (db.clone(), filter.clone());
        async move {
            if at.done {
                return None;
            }
            let (before, begun) = (at.before, at.begun);
            let part = blocking(move || {
                let page = activity::list(Path::new(&db), &filter, before, MAX_PAGE)?;
                Ok((part(&page, csv, !begun)?, page.next))
            })
            .await;
            let (part, next) = match part {
                Ok((part, next)) => (Ok(Bytes::from(part)), next),
                // The download breaks off, so nobody takes it for complete.
                Err(error) => (Err(std::io::Error::other(format!("{error:#}"))), None),
            };
            let at = At {
                before: next,
                begun: true,
                done: next.is_none(),
            };
            Some((part, at))
        }
    });
    let name = if csv { "activity.csv" } else { "activity.json" };
    (
        [
            (header::CONTENT_TYPE, media.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        Body::from_stream(parts),
    )
        .into_response()
}

/// A page of the file, with what comes before the first and after the last.
fn part(page: &activity::Page, csv: bool, first: bool) -> anyhow::Result<String> {
    let mut out = String::new();
    if csv {
        if first {
            // Without the mark, Excel takes it for another encoding.
            out.push('\u{feff}');
            out.push_str(CSV_HEADER);
        }
        page.entries
            .iter()
            .for_each(|entry| out.push_str(&activity::csv_row(entry)));
        return Ok(out);
    }
    out.push_str(if first { "[" } else { "" });
    for (index, entry) in page.entries.iter().enumerate() {
        out.push_str(if first && index == 0 { "\n" } else { ",\n" });
        out.push_str(&serde_json::to_string(entry)?);
    }
    if page.next.is_none() {
        out.push_str("\n]\n");
    }
    Ok(out)
}

/// Delete what is too old or too much, now and then.
pub(crate) fn spawn_task(db: String) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_PRUNE).await;
        loop {
            let of = db.clone();
            match blocking(move || activity::prune(Path::new(&of))).await {
                Ok(0) => {}
                Ok(deleted) => {
                    web_log!("info", "activity_old_entries_deleted", { "entries": deleted })
                }
                Err(error) => {
                    web_log!("warn", "activity_old_entries_kept", { "error": format!("{error:#}") })
                }
            }
            tokio::time::sleep(PRUNE_EVERY).await;
        }
    });
}
