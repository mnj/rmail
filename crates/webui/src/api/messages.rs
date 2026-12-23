//! What happened to a message: searching the tracking history, and the
//! history of one message.

use rmail_common::message_trace::{self, Coverage, Found, Outcome, Role, Search};

use super::*;

const DEFAULT_PAGE: usize = 50;

/// `?q=…&role=sender&outcome=waiting&from=…&to=…`, and for a page also
/// `after` (the `next` of the page before it) and `limit`.
#[derive(Deserialize)]
pub(super) struct Listing {
    #[serde(default)]
    q: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    outcome: String,
    /// The first and last moment of arrival, in Unix milliseconds.
    #[serde(default)]
    from: Option<i64>,
    #[serde(default)]
    to: Option<i64>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

impl Listing {
    fn search(self) -> Result<Search> {
        Ok(Search {
            text: self.q,
            role: match self.role.as_str() {
                "" => Role::Any,
                role => Role::parse(role)?,
            },
            outcome: match self.outcome.as_str() {
                "" => None,
                outcome => Some(Outcome::parse(outcome)?),
            },
            from_ms: self.from,
            to_ms: self.to,
            after: self.after,
            limit: self.limit.unwrap_or(DEFAULT_PAGE),
        })
    }
}

#[derive(serde::Serialize)]
struct Page {
    #[serde(flatten)]
    found: Found,
    kept: Kept,
}

/// What the history holds and for how long.
#[derive(serde::Serialize)]
struct Kept {
    #[serde(flatten)]
    coverage: Coverage,
    /// Zero for no limit.
    days: u32,
    events: u64,
    /// Of mail that was refused or never finished; in addition.
    refused_events: u64,
}

pub(super) async fn search(State(state): State<Shared>, Query(params): Query<Listing>) -> Response {
    let root = state.mail_root.clone();
    let config_path = state.config_path.clone();
    outcome(
        blocking(move || {
            let limits = config_path
                .and_then(|path| rmail_common::config::Config::load(path).ok())
                .map(|config| config.global.tracking)
                .unwrap_or_default();
            Ok(Page {
                found: message_trace::search(&root, &params.search()?)?,
                kept: Kept {
                    coverage: message_trace::coverage(&root)?,
                    days: limits.retention_days,
                    events: limits.max_events,
                    refused_events: limits.max_refused_events,
                },
            })
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(Deserialize)]
pub(super) struct Show {
    id: String,
}

pub(super) async fn show(State(state): State<Shared>, Query(params): Query<Show>) -> Response {
    let root = state.mail_root.clone();
    match blocking(move || message_trace::history(&root, &params.id)).await {
        Ok(Some(history)) => Json(history).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "nothing is recorded under this ID"),
        Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}")),
    }
}
