//! The security and setup check on the overview. What is checked and how it
//! is judged is in `rmail_common::checkup`, which `rmail_ctl doctor` prints.
//!
//! The answers are kept in memory, each for as long as it may be old: DNS for
//! half an hour, this server's own ports for a minute. The locks are held
//! while asking, so any number of requests wait for one round of lookups, and
//! asking again on purpose starts a new one only every [`AGAIN_AFTER`].

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rmail_common::activity::{self, entries};
use rmail_common::checkup::{self, Local, Memory, Options, Ports, Probes, Report};
use rmail_common::dnscheck::SystemDns;
use serde::Deserialize;
use tokio::sync::Mutex;

use super::{ApiError, Shared, blocking, require_db};

/// How long DNS answers are kept; the background task asks as often.
pub(super) const NAMES_FRESH: Duration = Duration::from_secs(30 * 60);
const PORTS_FRESH: Duration = Duration::from_secs(60);
/// Reading the server's own state is cheap, but not free.
const LOCAL_FRESH: Duration = Duration::from_secs(5);
/// A button pressed again and again must not become a flood of lookups.
pub(super) const AGAIN_AFTER: Duration = Duration::from_secs(15);

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/checkup", get(cached).post(again))
        .route("/api/checkup/dismiss", post(dismiss))
        .route("/api/checkup/restore", post(restore))
}

type Kept<T> = Mutex<Option<(Instant, Arc<T>)>>;

#[derive(Default)]
pub(crate) struct Cache {
    local: Kept<Local>,
    names: Kept<Probes>,
    ports: Kept<Ports>,
    stopping: Arc<AtomicBool>,
    memory: Arc<Memory>,
}

impl Cache {
    /// The console ends, and cannot while the check still reads.
    pub(crate) fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
impl Cache {
    /// Whether DNS was asked.
    pub(crate) async fn has_names(&self) -> bool {
        self.names.lock().await.is_some()
    }

    /// As if these had just been looked up.
    pub(crate) async fn put(&self, probes: Probes) {
        *self.ports.lock().await = Some((Instant::now(), Arc::new(probes.ports.clone())));
        *self.names.lock().await = Some((Instant::now(), Arc::new(probes)));
    }
}

/// What is kept in `cache`, if it is no older than `fresh` and still `applies`.
fn kept<T>(
    cache: &Option<(Instant, Arc<T>)>,
    fresh: Duration,
    applies: impl Fn(&T) -> bool,
) -> Option<Arc<T>> {
    cache
        .as_ref()
        .filter(|(at, value)| at.elapsed() < fresh && applies(value))
        .map(|(_, value)| value.clone())
}

/// The server's own state.
pub(super) async fn local(state: &Shared) -> Result<Arc<Local>, ApiError> {
    require_db(state)?;
    let Some(path) = state.config_path.clone() else {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "no configuration file is loaded".to_string(),
        ));
    };
    let mut cache = state.checkup.local.lock().await;
    if let Some(local) = kept(&cache, LOCAL_FRESH, |_| true) {
        return Ok(local);
    }
    let stopping = state.checkup.stopping.clone();
    let memory = state.checkup.memory.clone();
    let read = move || {
        let local = Local::gather_until(&path, &stopping, &memory)?;
        if let Err(error) = local.keep() {
            web_log!("warn", "mail_seen_not_kept", { "error": format!("{error:#}") });
        }
        Ok(local)
    };
    let local = blocking(read)
        .await
        .map_err(|err| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}")))?;
    let local = Arc::new(local);
    *cache = Some((Instant::now(), local.clone()));
    Ok(local)
}

/// What DNS says about the names in `local`, looked up again when `again` is
/// set or it is old or about other names.
pub(super) async fn names(state: &Shared, local: &Local, again: bool) -> Arc<Probes> {
    let mut cache = state.checkup.names.lock().await;
    let fresh = if again { AGAIN_AFTER } else { NAMES_FRESH };
    if let Some(names) = kept(&cache, fresh, |names| names.names_apply(local)) {
        return names;
    }
    if again {
        SystemDns::forget_cached_answers();
    }
    let names = Arc::new(checkup::look_up(&SystemDns, local, &Options::default()).await);
    *cache = Some((Instant::now(), names.clone()));
    let (found, mail_root) = (names.clone(), state.mail_root.clone());
    if let Err(error) = blocking(move || found.save_names(&mail_root)).await {
        web_log!("warn", "dns_answers_not_kept", { "error": format!("{error:#}") });
    }
    names
}

/// What is known of the server's names without asking for any, be it from
/// before a restart. [`Probes::at`] says how old it is.
pub(super) async fn known(state: &Shared, local: &Arc<Local>) -> Probes {
    let ports = (*ports(state, local, false).await).clone();
    match &*state.checkup.names.lock().await {
        Some((_, names)) => names.that_apply(local, ports),
        None => {
            let about = local.clone();
            match blocking(move || Ok(Probes::load_names(&about))).await {
                Ok(Some(names)) => names.that_apply(local, ports),
                _ => Probes::without_names(local, ports),
            }
        }
    }
}

/// Ask DNS about the names, and try the ports, again.
pub(super) async fn ask(state: &Shared, local: &Local) {
    tokio::join!(names(state, local, true), ports(state, local, true));
}

/// Try the ports again.
pub(super) async fn ask_itself(state: &Shared, local: &Local) {
    ports(state, local, true).await;
}

/// Read the server's own state again the next time it is needed.
pub(super) async fn forget_local(state: &Shared) {
    *state.checkup.local.lock().await = None;
}

async fn ports(state: &Shared, local: &Local, again: bool) -> Arc<Ports> {
    let mut cache = state.checkup.ports.lock().await;
    let fresh = if again { AGAIN_AFTER } else { PORTS_FRESH };
    if let Some(ports) = kept(&cache, fresh, |ports| ports.apply(local)) {
        return ports;
    }
    let ports = Arc::new(checkup::try_ports(local).await);
    *cache = Some((Instant::now(), ports.clone()));
    ports
}

async fn report(state: &Shared, again: bool) -> Result<Report, ApiError> {
    let local = local(state).await?;
    let (names, ports) = tokio::join!(names(state, &local, again), ports(state, &local, again));
    let probes = Probes {
        ports: (*ports).clone(),
        ..(*names).clone()
    };
    Ok(checkup::evaluate(&local, Some(&probes)))
}

async fn respond(state: &Shared, again: bool) -> Response {
    match report(state, again).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => err.into_response(),
    }
}

async fn cached(State(state): State<Shared>) -> Response {
    respond(&state, false).await
}

async fn again(State(state): State<Shared>) -> Response {
    respond(&state, true).await
}

#[derive(Deserialize)]
struct Advice {
    id: String,
}

async fn dismiss(State(state): State<Shared>, body: Bytes) -> Response {
    let advice: Advice = match super::parse(&body) {
        Ok(advice) => advice,
        Err(err) => return err.into_response(),
    };
    // As it is now, not as the page showed it: advice may have become a
    // problem since.
    let check = match report(&state, false).await {
        Ok(report) => match report.dismissible(&advice.id) {
            Ok(check) => check.clone(),
            Err(err) => {
                return ApiError(StatusCode::CONFLICT, format!("{err:#}")).into_response();
            }
        },
        Err(err) => return err.into_response(),
    };
    change(&state, move |db| set_aside(db, &check)).await
}

async fn restore(State(state): State<Shared>, body: Bytes) -> Response {
    let advice: Advice = match super::parse(&body) {
        Ok(advice) => advice,
        Err(err) => return err.into_response(),
    };
    let report = match report(&state, false).await {
        Ok(report) => report,
        Err(err) => return err.into_response(),
    };
    // One that is shown already is what was asked for.
    change(&state, move |db| take_up(db, &advice.id, &report)).await
}

/// Dismiss the advice `check`, and record that it was.
pub(super) fn set_aside(db: &Path, check: &checkup::Check) -> anyhow::Result<()> {
    let entry = entries::advice(&check.id, Some(&check.title), true);
    activity::change(db, entry, || checkup::dismiss(db, check))
}

/// Show the advice `id` again, and record that it is. `report` knows what it
/// is called, if it is still given.
pub(super) fn take_up(db: &Path, id: &str, report: &checkup::Report) -> anyhow::Result<()> {
    let check = report.checks.iter().find(|check| check.id == id);
    let title = check.map(|check| check.title.as_str());
    activity::change(db, entries::advice(id, title, false), || {
        checkup::restore(db, id).map(|_| ())
    })
}

/// Change the list of dismissed advice and answer with the new report.
async fn change(
    state: &Shared,
    change: impl FnOnce(&Path) -> anyhow::Result<()> + Send + 'static,
) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(err) => return err.into_response(),
    };
    if let Err(err) = blocking(move || change(Path::new(&db))).await {
        return ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}")).into_response();
    }
    forget_local(state).await;
    respond(state, false).await
}
