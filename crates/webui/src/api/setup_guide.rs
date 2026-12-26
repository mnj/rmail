//! The setup guide of the console. Which steps there are, and whether they
//! are done, is in `rmail_common::checkup::guide`; the work of a step is done
//! by the same endpoints as on the other pages where there are some.
//!
//! Reading the guide asks nobody outside: it shows what was found the last
//! time. Names are looked up, other servers asked and messages sent only by
//! the requests that say so.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rmail_common::activity::{self, entries};
use rmail_common::checkup::guide::{self, Guide, Refused, Step};
use rmail_common::checkup::presets::{self, Plan, Preset};
use rmail_common::checkup::{self, Local, Outcome, Probes, Report};
use rmail_common::dnscheck::{self, RecordCheck};
use rmail_common::http::Peer;
use rmail_common::message_trace::{self, Facts};
use rmail_common::outbound::{self, QueueOptions};
use rmail_common::tracking::{self, TrackingEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, Shared, blocking, dnscheck as others, parse, require_db};

/// Mailboxes offered to choose from; an address can always be typed.
const MAX_MAILBOXES: usize = 100;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/setup-guide", get(show))
        .route("/api/setup-guide/check", post(check))
        .route("/api/setup-guide/skip", post(skip))
        .route("/api/setup-guide/put-away", post(put_away))
        .route("/api/setup-guide/dismiss", post(dismiss))
        .route("/api/setup-guide/settings", post(settings))
        .route("/api/setup-guide/preset", post(preset))
        .route("/api/setup-guide/undo", post(undo))
        .route("/api/setup-guide/scanners", post(scanners))
        .route("/api/setup-guide/role-addresses", post(role_addresses))
        .route("/api/setup-guide/test-message", post(send_test))
}

type Answer = Result<Response, Box<Response>>;

fn answer(result: Answer) -> Response {
    result.unwrap_or_else(|response| *response)
}

fn refuse(status: StatusCode, message: impl Into<String>) -> Box<Response> {
    Box::new(ApiError(status, message.into()).into_response())
}

fn failed(error: anyhow::Error) -> Box<Response> {
    refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
}

impl From<ApiError> for Box<Response> {
    fn from(error: ApiError) -> Self {
        Box::new(error.into_response())
    }
}

// ---------------------------------------------------------------------------
// What is shown

#[derive(Serialize)]
struct Domain {
    name: String,
    /// The records to publish, and what DNS has.
    records: Vec<RecordCheck>,
    /// Whether DNS was asked about them as they are now.
    looked_up: bool,
    has_key: bool,
    mailboxes: Vec<String>,
    /// The addresses every domain should have and this one does not.
    missing_roles: Vec<String>,
}

#[derive(Serialize)]
struct View {
    #[serde(flatten)]
    guide: Guide,
    hostname: String,
    looked_up_at: Option<i64>,
    /// When others were last asked about port 25 and blocklists.
    tested_at: Option<i64>,
    domains: Vec<Domain>,
    presets: Vec<Plan>,
}

async fn current(state: &Shared) -> Result<(Arc<Local>, Probes, Report), Box<Response>> {
    let local = super::checkup::local(state).await?;
    let probes = super::checkup::known(state, &local).await;
    let report = checkup::evaluate(&local, Some(&probes));
    Ok((local, probes, report))
}

fn domains(local: &Local, probes: &Probes, mailboxes: &[String]) -> Vec<Domain> {
    let has = |address: &str| {
        local.accounts.iter().any(|accounts| {
            accounts.addresses.contains(address)
                || accounts.catchalls.iter().any(|(domain, _)| {
                    address
                        .rsplit_once('@')
                        .is_some_and(|(_, own)| own.eq_ignore_ascii_case(domain))
                })
        })
    };
    local
        .domains
        .iter()
        .flatten()
        .map(|domain| {
            let probe = probes.domains.get(&domain.name);
            Domain {
                records: probe.map_or_else(
                    || dnscheck::unanswered(&domain.records, "DNS has not been asked yet."),
                    |probe| probe.records.clone(),
                ),
                looked_up: probe.is_some(),
                has_key: domain.dkim_keys > 0,
                mailboxes: mailboxes
                    .iter()
                    .filter(|address| {
                        address
                            .rsplit_once('@')
                            .is_some_and(|(_, own)| own == domain.name)
                    })
                    .take(MAX_MAILBOXES)
                    .cloned()
                    .collect(),
                missing_roles: rmail_common::db::ROLES
                    .iter()
                    .map(|role| format!("{role}@{}", domain.name))
                    .filter(|address| !has(address))
                    .collect(),
                name: domain.name.clone(),
            }
        })
        .collect()
}

async fn view(state: &Shared) -> Answer {
    let db = require_db(state)?;
    let (local, probes, report) = current(state).await?;
    let mailboxes = blocking(move || {
        Ok(rmail_common::db::list_mailboxes(&db)?
            .into_iter()
            .map(|mailbox| mailbox.address)
            .collect::<Vec<_>>())
    })
    .await
    .map_err(failed)?;
    Ok(Json(View {
        guide: guide::evaluate(&local, &report),
        hostname: report.hostname.clone(),
        looked_up_at: report.looked_up_at,
        tested_at: local.outbound.as_ref().map(|seen| seen.at),
        domains: domains(&local, &probes, &mailboxes),
        presets: presets::plans(&local),
    })
    .into_response())
}

/// The guide after something was changed.
async fn view_again(state: &Shared) -> Answer {
    super::checkup::forget_local(state).await;
    view(state).await
}

/// Reads the server's own state anew each time: the work of some steps is done
/// by other endpoints, and what they did is to be seen at once.
async fn show(State(state): State<Shared>) -> Response {
    answer(view_again(&state).await)
}

// ---------------------------------------------------------------------------
// Asking, putting aside

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Whom {
    /// The ports of this server itself.
    Itself,
    /// DNS as well, about the names.
    Dns,
    /// Servers of others: whether port 25 works, and blocklists.
    Others,
}

#[derive(Deserialize)]
struct Check {
    ask: Whom,
}

async fn check(State(state): State<Shared>, body: Bytes) -> Response {
    let work = async {
        let input: Check = parse(&body)?;
        super::checkup::forget_local(&state).await;
        let local = super::checkup::local(&state).await?;
        match input.ask {
            Whom::Itself => super::checkup::ask_itself(&state, &local).await,
            Whom::Dns => super::checkup::ask(&state, &local).await,
            Whom::Others => {
                others::ask(&state, &local).await;
                // What they saw is noted among the server's own things.
                super::checkup::forget_local(&state).await;
            }
        }
        view(&state).await
    };
    answer(work.await)
}

#[derive(Deserialize)]
struct Skip {
    step: Step,
    skipped: bool,
}

async fn skip(State(state): State<Shared>, body: Bytes) -> Response {
    let work = async {
        let input: Skip = parse(&body)?;
        store(&state, move |db| {
            let entry = entries::guide_step(input.step.title(), input.skipped);
            activity::change(db, entry, || guide::skip(db, input.step, input.skipped))
        })
        .await
    };
    answer(work.await)
}

#[derive(Deserialize)]
struct PutAway {
    away: bool,
}

async fn put_away(State(state): State<Shared>, body: Bytes) -> Response {
    let work = async {
        let input: PutAway = parse(&body)?;
        store(&state, move |db| {
            activity::change(db, entries::guide(input.away), || {
                guide::put_away(db, input.away)
            })
        })
        .await
    };
    answer(work.await)
}

#[derive(Deserialize)]
struct Dismissal {
    id: String,
    dismissed: bool,
}

/// As on the overview, but going by what is known, without asking DNS.
async fn dismiss(State(state): State<Shared>, body: Bytes) -> Response {
    let work = async {
        let input: Dismissal = parse(&body)?;
        let (_, _, report) = current(&state).await?;
        if !input.dismissed {
            return store(&state, move |db| {
                super::checkup::take_up(db, &input.id, &report)
            })
            .await;
        }
        let advice = report
            .dismissible(&input.id)
            .map_err(|error| refuse(StatusCode::CONFLICT, format!("{error:#}")))?
            .clone();
        store(&state, move |db| super::checkup::set_aside(db, &advice)).await
    };
    answer(work.await)
}

async fn store(
    state: &Shared,
    write: impl FnOnce(&std::path::Path) -> anyhow::Result<()> + Send + 'static,
) -> Answer {
    let db = PathBuf::from(require_db(state)?);
    blocking(move || write(&db)).await.map_err(failed)?;
    view_again(state).await
}

// ---------------------------------------------------------------------------
// Changing settings

fn refused(refused: Refused) -> Box<Response> {
    match refused {
        Refused::Outdated => refuse(
            StatusCode::CONFLICT,
            "The settings were changed in the meantime, perhaps by somebody else. Nothing was done; look at the step again.",
        ),
        Refused::Invalid(reason) => refuse(StatusCode::UNPROCESSABLE_ENTITY, reason),
        Refused::Unusable(reason) => refuse(
            StatusCode::CONFLICT,
            format!(
                "{reason} Nothing was changed. Under Settings you can change each value by itself."
            ),
        ),
    }
}

/// Record a change of settings, also one that was refused.
fn recorded<T>(
    local: &Local,
    entry: activity::Entry,
    work: impl FnOnce() -> anyhow::Result<Result<T, Refused>>,
) -> anyhow::Result<Result<T, Refused>> {
    let db = std::path::Path::new(&local.config.global.db_path);
    activity::change(db, entry, || {
        let result = work()?;
        if result.is_err() {
            activity::note_refused("refused");
        }
        Ok(result)
    })
}

/// Make the changes, if nobody changed the settings after `revision`.
async fn change(
    state: &Shared,
    local: Arc<Local>,
    peer: Peer,
    step: Step,
    changes: BTreeMap<String, Value>,
    dismissed: Vec<String>,
    revision: u64,
) -> Result<(), Box<Response>> {
    let keys = changes.keys().cloned().collect::<Vec<_>>();
    let work = move || {
        recorded(&local.clone(), entries::settings(changes.keys()), || {
            guide::change(&local, step, &changes, &dismissed, revision)
        })
    };
    blocking(work).await.map_err(failed)?.map_err(refused)?;
    web_log!("info", "setup_guide_settings_changed", { "peer": peer.label(), "step": step, "keys": keys });
    super::checkup::forget_local(state).await;
    Ok(())
}

#[derive(Deserialize)]
struct Settings {
    step: Step,
    /// Of the settings when they were shown.
    revision: u64,
    changes: BTreeMap<String, Value>,
}

async fn settings(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let work = async {
        let mut input: Settings = parse(&body)?;
        let unfit = |why: String| refuse(StatusCode::UNPROCESSABLE_ENTITY, why);
        guide::allowed(input.step, &input.changes).map_err(|error| unfit(format!("{error:#}")))?;
        if let Some(Value::String(name)) = input.changes.get_mut("global.hostname") {
            *name = guide::server_name(name).map_err(unfit)?;
        }
        let local = super::checkup::local(&state).await?;
        scanners_answer(&local, &input.changes).await?;
        let (step, revision) = (input.step, input.revision);
        change(
            &state,
            local,
            peer,
            step,
            input.changes,
            Vec::new(),
            revision,
        )
        .await?;
        view(&state).await
    };
    answer(work.await)
}

/// Refuse `changes` that turn on a scanner that does not answer: all mail
/// would be put off.
async fn scanners_answer(
    local: &Local,
    changes: &BTreeMap<String, Value>,
) -> Result<(), Box<Response>> {
    for (key, name) in [
        ("security.rspamd_enabled", "rspamd"),
        ("security.clamav_enabled", "ClamAV"),
    ] {
        if changes.get(key) == Some(&Value::Bool(true))
            && let Err(error) = reach(local, name).await
        {
            return Err(refuse(
                StatusCode::CONFLICT,
                format!(
                    "{name} does not answer ({error}), and while it does not, no mail is accepted. Install and start it first."
                ),
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Choice {
    preset: Preset,
    revision: u64,
}

async fn preset(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let work = async {
        let input: Choice = parse(&body)?;
        super::checkup::forget_local(&state).await;
        let local = super::checkup::local(&state).await?;
        let plan = presets::plan(&local, input.preset);
        if !plan.changes.is_empty() {
            let set_aside = plan.dismisses.clone();
            change(
                &state,
                local,
                peer,
                Step::Services,
                plan.changes,
                set_aside,
                input.revision,
            )
            .await?;
        }
        // As it is said now that the ports are set: that is what was agreed to.
        let (_, _, report) = current(&state).await?;
        let advice = plan
            .dismisses
            .iter()
            .filter_map(|id| report.checks.iter().find(|check| check.id == *id))
            .filter(|check| check.result == Outcome::Advice && !check.dismissed)
            .cloned()
            .collect::<Vec<_>>();
        store(&state, move |db| {
            // The ports may have been as they should be already.
            activity::nothing_to_record();
            advice
                .iter()
                .try_for_each(|it| super::checkup::set_aside(db, it))
        })
        .await
    };
    answer(work.await)
}

#[derive(Deserialize)]
struct Back {
    step: Step,
}

async fn undo(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let work = async {
        let input: Back = parse(&body)?;
        super::checkup::forget_local(&state).await;
        let (local, _, report) = current(&state).await?;
        let steps = guide::evaluate(&local, &report).steps;
        let undo = steps
            .into_iter()
            .find(|it| it.step == input.step)
            .and_then(|step| step.undo)
            .ok_or_else(|| refused(Refused::Outdated))?;
        scanners_answer(&local, &undo.before).await?;
        // Refuses when anything was changed since the look at the server.
        let work = move || {
            let entry = entries::settings(undo.before.keys());
            recorded(&local, entry, || guide::undo(&local, input.step))
        };
        let was = blocking(work).await.map_err(failed)?.map_err(refused)?;
        web_log!("info", "setup_guide_settings_undone", { "peer": peer.label(), "step": input.step, "keys": was.before.keys().collect::<Vec<_>>() });
        store(&state, move |db| {
            was.dismissed
                .iter()
                .try_for_each(|id| super::checkup::take_up(db, id, &report))
        })
        .await
    };
    answer(work.await)
}

async fn reach(local: &Local, scanner: &str) -> Result<(), String> {
    let security = &local.config.security;
    match scanner {
        "ClamAV" => checkup::reach_clamav(&security.clamav_endpoint).await,
        _ => checkup::reach_rspamd(&security.rspamd_url).await,
    }
    .map_err(|error| format!("{error:#}"))
}

/// Whether the scanners are there to be turned on.
async fn scanners(State(state): State<Shared>) -> Response {
    let work = async {
        let local = super::checkup::local(&state).await?;
        let security = &local.config.security;
        let (rspamd, clamav) = tokio::join!(reach(&local, "rspamd"), reach(&local, "ClamAV"));
        // It may carry a password.
        let rspamd_url = match security.rspamd_url.split_once("://") {
            Some((scheme, rest)) => {
                let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
                format!("{scheme}://{host}{path}")
            }
            None => String::new(),
        };
        Ok(Json(json!({
            "rspamd": { "address": rspamd_url, "error": rspamd.err() },
            "clamav": { "address": security.clamav_endpoint, "error": clamav.err() },
        }))
        .into_response())
    };
    answer(work.await)
}

#[derive(Deserialize)]
struct Roles {
    domain: String,
    mailbox: String,
}

async fn role_addresses(State(state): State<Shared>, body: Bytes) -> Response {
    let work = async {
        let input: Roles = parse(&body)?;
        let db = require_db(&state)?;
        let domain = rmail_common::domain::canonicalize_domain(input.domain.trim())
            .map_err(|_| refuse(StatusCode::BAD_REQUEST, "That is not a domain."))?;
        // The mailbox may have been made a moment ago.
        super::checkup::forget_local(&state).await;
        let local = super::checkup::local(&state).await?;
        if !hosts(&local, &domain) {
            return Err(refuse(
                StatusCode::NOT_FOUND,
                "that domain is not hosted here",
            ));
        }
        let work = move || {
            let entry = entries::role_addresses(&domain).detail("Delivered to", &input.mailbox);
            activity::change(std::path::Path::new(&db), entry, || {
                rmail_common::db::add_role_addresses(&db, &domain, input.mailbox.trim())
            })
        };
        blocking(work)
            .await
            .map_err(|error| refuse(StatusCode::BAD_REQUEST, format!("{error:#}")))?;
        view_again(&state).await
    };
    answer(work.await)
}

fn hosts(local: &Local, domain: &str) -> bool {
    local.domains.iter().flatten().any(|it| it.name == domain)
}

// ---------------------------------------------------------------------------
// The test message

#[derive(Deserialize)]
struct TestMessage {
    from: String,
    to: String,
}

enum Queued {
    Message {
        id: String,
        signed: bool,
    },
    NoMailbox,
    /// Although there is a key for it.
    NotSigned(String),
}

/// Whether `message` gets a signature in the queue. An error when it should
/// and cannot.
fn signature(db: &str, message: &str, from: &str) -> anyhow::Result<bool> {
    let signed = matches!(
        rmail_common::mail_auth::sign_outbound(message.as_bytes(), Some(from))?,
        std::borrow::Cow::Owned(_)
    );
    let domain = from.rsplit_once('@').map_or("", |(_, domain)| domain);
    anyhow::ensure!(
        signed || rmail_common::dkim::keys_for_domain(std::path::Path::new(db), domain)?.is_empty(),
        "the console does not use the keys"
    );
    Ok(signed)
}

/// `text` as it can be quoted back to whoever typed it.
fn shortened(text: &str) -> String {
    rmail_common::terminal::printable(text)
        .chars()
        .take(80)
        .collect()
}

/// Queue a message like any other. Only from a mailbox of this server, to an
/// address that is not. What becomes of it is in the history of messages.
async fn send_test(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let work = async {
        let input: TestMessage = parse(&body)?;
        let address = |text: &str| {
            let text = text.trim();
            let address = rmail_common::domain::canonicalize_mailbox_address(text)
                .ok()
                // None of these belongs into a header as it is.
                .filter(|it| !it.contains(|c: char| c.is_control() || "<>,;:\"()[]\\ ".contains(c)))
                .ok_or_else(|| {
                    refuse(
                        StatusCode::BAD_REQUEST,
                        format!("\"{}\" is not a mail address.", shortened(text)),
                    )
                })?;
            // Not every server takes those yet, so a failure would say
            // nothing about this one.
            if let Some(letter) = address.chars().find(|c| !c.is_ascii()) {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "The test message cannot use an address with \"{letter}\" before the @, as not every server takes those. Choose another address."
                    ),
                ));
            }
            Ok(address)
        };
        let (from, to) = (address(&input.from)?, address(&input.to)?);
        let db = require_db(&state)?;
        super::checkup::forget_local(&state).await;
        let local = super::checkup::local(&state).await?;
        let own = to
            .rsplit_once('@')
            .is_some_and(|(_, domain)| hosts(&local, domain));
        if own {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "This server delivers that address itself, which says nothing about others. Use one at another provider.",
            ));
        }
        let host = local.config.global.server_hostname();
        let root = state.mail_root.clone();
        let queued = blocking(move || {
            if !rmail_common::db::mailbox_exists(&db, &from)? {
                return Ok(Queued::NoMailbox);
            }
            let message = guide::test_message(&host, &from, &to);
            // It is signed on its way into the queue. That it can be is found
            // out first, as a message without the signature that the guide
            // speaks of would show something else than it seems to.
            let signed = match signature(&db, &message, &from) {
                Ok(signed) => signed,
                Err(error) => return Ok(Queued::NotSigned(format!("{error:#}"))),
            };
            let id = tracking::new_tracking_id("message");
            // From before it is in the queue: it can be sent before anything
            // else happens.
            let mut event = TrackingEvent::about(
                "web",
                &id,
                "message",
                "queued",
                Facts {
                    sender: Some(from.clone()),
                    header_id: message_trace::header_id(message.as_bytes()),
                    ..Facts::of(&to, message_trace::Outcome::Waiting)
                },
            );
            let options = QueueOptions {
                tracking_id: Some(id.clone()),
                ..Default::default()
            };
            let path = outbound::queue_outbound_with_options(
                &root,
                &to,
                message.as_bytes(),
                Some(&from),
                options,
            )?;
            if let Some(facts) = event.facts.as_mut() {
                facts.queue_file = message_trace::queue_file(&path);
            }
            tracking::note(&root, event);
            activity::record(std::path::Path::new(&db), entries::test_message(&from, &to));
            Ok(Queued::Message { id, signed })
        })
        .await
        .map_err(failed)?;
        match queued {
            Queued::NoMailbox => Err(refuse(
                StatusCode::BAD_REQUEST,
                "There is no mailbox of that name to send from.",
            )),
            Queued::NotSigned(why) => {
                web_log!("error", "setup_guide_test_message_not_signed", { "error": why });
                Err(refuse(
                    StatusCode::CONFLICT,
                    format!(
                        "Nothing was sent: the domain has a signing key, but signing with it failed ({why}). Replace the key under Domains & DNS."
                    ),
                ))
            }
            Queued::Message { id, signed } => {
                web_log!("info", "setup_guide_test_message", { "peer": peer.label(), "message_id": id, "signed": signed });
                Ok(Json(json!({ "id": id, "signed": signed })).into_response())
            }
        }
    };
    answer(work.await)
}
