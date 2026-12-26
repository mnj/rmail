//! The outbound spools: listing, and actions on the messages an admin picked.

use rmail_queue_manager::history;
use rmail_queue_manager::spool::{self, Action, Filter, Spool};

use super::*;

const DEFAULT_PAGE: usize = 50;

/// `?spool=failed&sender=…&recipient=…&domain=…`, and for a page also
/// `before` (the `next` of the page before it) and `limit`.
#[derive(Deserialize)]
pub(super) struct Listing {
    #[serde(default = "default_spool")]
    spool: String,
    #[serde(default)]
    sender: String,
    #[serde(default)]
    recipient: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

fn default_spool() -> String {
    Spool::Queue.as_str().to_string()
}

impl Listing {
    fn filter(&self) -> Filter {
        Filter::new(&self.sender, &self.recipient, &self.domain)
    }
}

pub(super) async fn summary(State(state): State<Shared>) -> Response {
    let root = state.mail_root.clone();
    outcome(
        blocking(move || queue_summary_sync(&root)).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

/// One page of a spool, newest first.
pub(super) async fn listing(
    State(state): State<Shared>,
    Query(params): Query<Listing>,
) -> Response {
    let root = state.mail_root.clone();
    let config_path = state.config_path.clone();
    outcome(
        blocking(move || {
            let policy = config_path
                .and_then(|path| rmail_common::config::Config::load(path).ok())
                .map(|config| config.outbound);
            spool::list(
                &root,
                Spool::parse(&params.spool)?,
                &params.filter(),
                params.before.as_deref(),
                params.limit.unwrap_or(DEFAULT_PAGE),
                policy.as_ref(),
            )
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

/// The names of the messages the filter matches, so the console can say how
/// many a bulk action is about and then name exactly those. Large spools
/// take several requests: `next` is the `before` of the one after.
pub(super) async fn names(State(state): State<Shared>, Query(params): Query<Listing>) -> Response {
    let root = state.mail_root.clone();
    outcome(
        blocking(move || {
            spool::select(
                &root,
                Spool::parse(&params.spool)?,
                &params.filter(),
                params.before.as_deref(),
            )
        })
        .await,
        StatusCode::BAD_REQUEST,
    )
}

#[derive(Deserialize)]
struct ActionRequest {
    action: String,
    /// The spool the messages were seen in; one that left it is skipped.
    spool: Option<String>,
    #[serde(default)]
    names: Vec<String>,
    /// For `promote`.
    #[serde(default)]
    priority: i32,
}

/// Do something to the named messages. The answer has how many were
/// changed and which were skipped, and why.
pub(super) async fn action(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let input: ActionRequest = match parse(&body) {
        Ok(input) => input,
        Err(err) => return err.into_response(),
    };
    let action = match input.action.as_str() {
        "retry" => Action::Retry,
        "promote" => Action::Promote {
            priority: input.priority,
        },
        "delete" => Action::Delete,
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "action must be retry, promote or delete",
            );
        }
    };
    let Some(spool) = input.spool else {
        return error(StatusCode::BAD_REQUEST, "say which spool the names are in");
    };
    let root = state.mail_root.clone();
    let requested = spool.clone();
    let db = state.db_path.clone();
    let result = blocking(move || {
        let (spool, names) = (Spool::parse(&requested)?, &input.names);
        let done = match db {
            Some(db) => history::apply_recorded(Path::new(&db), &root, spool, names, action),
            None => history::apply(&root, spool, names, action),
        }?;
        for event in done.events {
            rmail_common::tracking::note(&root, event);
        }
        Ok(done.outcome)
    })
    .await;
    if let Ok(done) = &result {
        web_log!("info", "queue_changed", { "peer": peer.0.map(|a| a.to_string()), "action": input.action, "spool": spool, "affected": done.affected, "skipped": done.skipped.len() });
    }
    outcome(result, StatusCode::BAD_REQUEST)
}
