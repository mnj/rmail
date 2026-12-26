//! Alerts: the page that shows them, and the task that looks for them. What
//! an alert is and how it is sent is in `rmail_common::alerts`.

use std::path::Path;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rmail_common::alerts;
use rmail_common::config::Config;
use rmail_common::http::Peer;
use serde_json::json;

use super::{ApiError, Shared, blocking, checkup, require_db};

/// The services report themselves within a minute of a start of the machine.
const FIRST_LOOK: Duration = Duration::from_secs(60);

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/alerts", get(show))
        .route("/api/alerts/test", post(test))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// Look at the server and send what there is to tell.
async fn look(state: &Shared) -> anyhow::Result<()> {
    let db = require_db(state).map_err(|error| anyhow::anyhow!(error.1))?;
    let local = checkup::local(state)
        .await
        .map_err(|error| anyhow::anyhow!(error.1))?;
    // Without asking DNS: the task that does so has its own times.
    let probes = checkup::known(state, &local).await;
    let read = local.clone();
    blocking(move || {
        let report = rmail_common::checkup::evaluate(&read, Some(&probes));
        alerts::note(Path::new(&db), &read.config.alerts, &report, now())
    })
    .await?;
    alerts::due(&local.config, now()).await
}

pub(crate) fn spawn_task(state: Shared) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_LOOK).await;
        loop {
            if let Err(error) = look(&state).await {
                web_log!("warn", "alerts_look_failed", { "error": format!("{error:#}") });
            }
            tokio::time::sleep(alerts::LOOK_EVERY).await;
        }
    });
}

async fn show(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(error) => return error.into_response(),
    };
    match blocking(move || alerts::status(Path::new(&db))).await {
        Ok(status) => {
            let current = status.is_current(now());
            let mut view = json!(status);
            view["current"] = json!(current);
            Json(view).into_response()
        }
        Err(error) => super::unavailable(&error),
    }
}

async fn test(State(state): State<Shared>, Extension(peer): Extension<Peer>) -> Response {
    let Some(path) = state.config_path.clone() else {
        let why = "no configuration file is loaded".to_string();
        return ApiError(StatusCode::BAD_REQUEST, why).into_response();
    };
    // The settings as they are now, not as the last look found them.
    let config = match blocking(move || Config::load(&path)).await {
        Ok(config) => config,
        Err(error) => return super::unavailable(&error),
    };
    web_log!("info", "alerts_test", { "peer": peer.label() });
    match alerts::test(&config, now()).await {
        Ok(sent) => Json(json!({ "sent": sent })).into_response(),
        Err(error) => ApiError(StatusCode::CONFLICT, format!("{error:#}")).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::AdminState;
    use rmail_common::settings;
    use std::sync::Arc;

    fn server() -> (tempfile::TempDir, Shared) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "admin@example.com", None, None, None).unwrap();
        // Nothing of the machine that runs the tests is to be found there.
        let closed = json!(["127.0.0.1:1"]);
        let changes = ["smtp", "imap", "admin", "webmail"]
            .map(|name| (format!("global.listeners.{name}"), closed.clone()));
        settings::update(&mut settings::open(&db).unwrap(), &changes.into()).unwrap();
        let mut state = AdminState::new(
            root,
            Some(db.to_string_lossy().into_owned()),
            None,
            Default::default(),
        );
        state.config_path = Some(config.to_string_lossy().into_owned());
        (dir, Arc::new(state))
    }

    async fn body(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn a_look_is_taken_note_of_and_asks_no_dns() {
        let (_dir, state) = server();
        let (status, view) = body(show(State(state.clone())).await).await;
        assert_eq!((status, &view["current"]), (StatusCode::OK, &json!(false)));
        look(&state).await.unwrap();
        let (_, view) = body(show(State(state.clone())).await).await;
        assert_eq!(view["current"], json!(true));
        // One look is not enough to say that something is wrong.
        assert_eq!(view["open"], json!([]));
        assert!(!state.checkup.has_names().await);
    }

    #[tokio::test]
    async fn a_test_goes_to_those_in_the_settings_and_to_nobody_else() {
        let (_dir, state) = server();
        let send = || async { body(test(State(state.clone()), Extension(Peer(None))).await).await };
        let (status, answer) = send().await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        let mut conn = settings::open(state.db_path.as_ref().unwrap()).unwrap();
        let change = ("alerts.email".to_string(), json!(["admin@example.com"]));
        settings::update(&mut conn, &[change].into()).unwrap();
        let (status, answer) = send().await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["sent"][0]["recipient"], "admin@example.com");
        assert_eq!(answer["sent"][0]["error"], json!(null));
    }
}
