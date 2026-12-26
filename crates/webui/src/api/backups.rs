//! Backups: how the last one went, a backup now, and one account back out of
//! a backup.
//!
//! The console makes no backup itself: the unit of the nightly one does, which
//! may write where backups are kept, as the console may not. It reads from
//! there, by names of its own listing, and it writes an account's mail as it
//! always may. A whole server is restored at the command line.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rmail_common::activity::{self, entries};
use rmail_common::backup::{self, Held, Phase};
use rmail_common::backup_state::Outcome;
use rmail_common::backup_turn::{self, Turn};
use rmail_common::checkup::{PACKAGED_BACKUPS, free_space, known_backups};
use rmail_common::http::Peer;
use rmail_common::{imap_state, offsite, restart, shell};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, Shared, blocking, error, outcome, parse, require_db};

/// More than anybody keeps in one folder and wants to choose from.
const MAX_LISTED: usize = 500;
/// What was found out about a backup is good for this long: mail goes on
/// arriving, and nobody should confirm what they no longer have in mind.
const GOOD_FOR: Duration = Duration::from_secs(30 * 60);
/// Has to stay free on the disk, so that mail can go on arriving.
const SPARE: u64 = 256 * 1024 * 1024;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/backups", get(show))
        .route("/api/backups/run", post(run))
        .route("/api/backups/look", post(look))
        .route("/api/backups/restore", post(restore))
        .route("/api/backups/close", post(close))
}

/// The one restore at a time, from the first look to its end.
#[derive(Default)]
pub(crate) struct Slot(Mutex<Option<Job>>);

#[derive(Clone, Serialize)]
struct Job {
    id: String,
    backup: String,
    address: String,
    #[serde(flatten)]
    stage: Stage,
    #[serde(skip)]
    since: Instant,
}

#[derive(Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Stage {
    /// Nothing is changed by this.
    Looking {
        done: u64,
        total: Option<u64>,
    },
    Ready(Found),
    Restoring {
        done: u64,
        total: Option<u64>,
    },
    Done {
        messages: u64,
        /// Where what was there before is now.
        aside: Vec<PathBuf>,
    },
    Failed {
        error: String,
    },
}

/// What there is to decide by.
#[derive(Clone, Serialize)]
struct Found {
    made_at: i64,
    in_backup: Held,
    now: Held,
    free: u64,
    enough: bool,
}

impl Slot {
    fn get(&self) -> std::sync::MutexGuard<'_, Option<Job>> {
        self.0.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Change the job `id`, unless it was given up.
    fn update(&self, id: &str, stage: Stage) -> anyhow::Result<()> {
        match self.get().as_mut().filter(|job| job.id == id) {
            Some(job) => {
                job.stage = stage;
                job.since = Instant::now();
                Ok(())
            }
            None => bail!("given up"),
        }
    }
}

fn is_busy(job: &Job) -> bool {
    matches!(job.stage, Stage::Looking { .. } | Stage::Restoring { .. })
}

/// Where backups are: where the last one went, and where the package has them
/// put. The first is only a place to look if it is a full path.
fn folders(last: Option<&Outcome>) -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = last
        .map(|last| PathBuf::from(&last.place))
        .filter(|place| place.is_absolute())
        .into_iter()
        .collect();
    let packaged = PathBuf::from(PACKAGED_BACKUPS);
    if !folders.contains(&packaged) {
        folders.push(packaged);
    }
    folders
}

/// The backup `name`: one that the page lists, and nothing else.
fn find(folders: &[PathBuf], name: &str) -> anyhow::Result<PathBuf> {
    let path = folders
        .iter()
        .filter(|_| offsite::is_backup_name(name))
        .map(|folder| folder.join(name))
        .find(|path| path.symlink_metadata().is_ok_and(|meta| meta.is_file()));
    path.context("there is no such backup any more")
}

fn went(outcome: &Outcome) -> Value {
    json!({
        "place": outcome.place,
        "last_success": outcome.last_success,
        "last_failure": outcome.last_failure,
        "reason": outcome.reason.map(|reason| reason.text()),
        "name": outcome.name,
        "bytes": outcome.bytes,
    })
}

fn view(state: &Shared, db: &str) -> anyhow::Result<Value> {
    let known = known_backups(Path::new(db))?;
    let folders = folders(known.local.as_ref());
    let mut listed: Vec<(PathBuf, String, i64, u64)> = Vec::new();
    let mut unreadable = None;
    for folder in &folders {
        match backup::list(folder) {
            Ok(found) => {
                for (name, at, bytes) in found {
                    if !listed.iter().any(|(_, known, ..)| *known == name) {
                        listed.push((folder.clone(), name, at, bytes));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => unreadable = Some(format!("{}: {error}", folder.display())),
        }
    }
    listed.sort_by(|a, b| b.1.cmp(&a.1));
    listed.truncate(MAX_LISTED);
    let config = state.config_path.as_deref();
    let config = config.and_then(|path| rmail_common::config::Config::load(path).ok());
    let uploads = config.is_some_and(|config| {
        !matches!(
            offsite::target(&config.backup_upload, &state.mail_root),
            Ok(None)
        )
    });
    let newest = listed.first().map(|(folder, name, ..)| folder.join(name));
    // For the terminal of root: no command where the name cannot be written.
    let restore = newest.and_then(|path| {
        let path = shell::path(&path)?;
        Some(format!("sudo rmail_ctl backup restore --force {path}"))
    });
    Ok(json!({
        "folder": folders[0],
        "unreadable": unreadable,
        "last": known.local.as_ref().map(went),
        "offsite": known.offsite.as_ref().map(went),
        "uploads": uploads,
        "nightly": known.nightly,
        "can_start": restart::backup_installed(),
        "running": backup_turn::running(&state.mail_root),
        "backups": listed
            .iter()
            .map(|(_, name, at, bytes)| json!({"name": name, "made_at": at, "bytes": bytes}))
            .collect::<Vec<_>>(),
        "restore": *state.restore.get(),
        "moved_aside": backup::moved_aside(&state.mail_root)
            .into_iter()
            .take(MAX_LISTED)
            .collect::<Vec<_>>(),
        "full_restore": restore.map(|restore| {
            ["sudo rmail_ctl service stop", &restore, "sudo rmail_ctl service start"]
                .map(String::from)
        }),
    }))
}

async fn show(State(state): State<Shared>) -> Response {
    let db = match require_db(&state) {
        Ok(db) => db,
        Err(error) => return error.into_response(),
    };
    match blocking(move || view(&state, &db)).await {
        Ok(view) => Json(view).into_response(),
        Err(error) => super::unavailable(&error),
    }
}

/// Ask for the nightly backup now. Its unit runs it (see
/// `rmail_common::restart`), and does nothing about a second request while it
/// is at work.
async fn run(State(state): State<Shared>, Extension(peer): Extension<Peer>) -> Response {
    if !restart::backup_installed() {
        return error(
            StatusCode::NOT_IMPLEMENTED,
            "The units rmail_restart.path and rmail_backup.service are not installed. Make a backup with rmail_ctl.",
        );
    }
    let result = blocking(move || {
        if backup_turn::running(&state.mail_root).is_some() {
            bail!("a backup or a restore is running already");
        }
        let request = || restart::request_backup(&state.mail_root);
        match &state.db_path {
            Some(db) => activity::change(Path::new(db), entries::backup_request(), request)?,
            None => request()?,
        }
        Ok(json!({"result": "requested"}))
    })
    .await;
    if result.is_ok() {
        web_log!("info", "backup_requested", { "peer": peer.label() });
    }
    outcome(result, StatusCode::CONFLICT)
}

/// The mailbox `address` as it is stored, if its mail may be exchanged here.
fn may_restore(state: &Shared, db: &str, address: &str) -> anyhow::Result<String> {
    let stored = rmail_common::db::mailbox_address(db, address)?
        .with_context(|| format!("{address} has no mailbox here; create it first"))?;
    let (local, domain) = stored.split_once('@').context("invalid address")?;
    if imap_state::legal_hold(&state.mail_root, domain, local)? {
        // The mark is in what would be exchanged, and an older backup may not
        // have it. This is looked at once more just before the exchange.
        return Err(backup::OnHold(stored).into());
    }
    Ok(stored)
}

#[derive(Deserialize)]
struct LookRequest {
    backup: String,
    address: String,
}

/// Find out what restoring an account would do. Answers at once; the page
/// asks how it goes.
async fn look(State(state): State<Shared>, body: Bytes) -> Response {
    let (db, input) = match require_db(&state).and_then(|db| Ok((db, parse(&body)?))) {
        Ok(it) => it,
        Err(error) => return error.into_response(),
    };
    let result = blocking(move || start_look(&state, &db, input)).await;
    outcome(result, StatusCode::CONFLICT)
}

fn start_look(state: &Shared, db: &str, input: LookRequest) -> anyhow::Result<Job> {
    let known = known_backups(Path::new(db))?;
    let path = find(&folders(known.local.as_ref()), &input.backup)?;
    let address = may_restore(state, db, &input.address)?;
    // The progress is of all that is in the backup, known of the last one.
    let last = known
        .local
        .filter(|last| last.name.as_ref() == Some(&input.backup));
    let total = last.and_then(|last| last.contents);
    let job = Job {
        id: format!("{:032x}", rand::random::<u128>()),
        backup: input.backup,
        address,
        stage: Stage::Looking { done: 0, total },
        since: Instant::now(),
    };
    {
        let mut slot = state.restore.get();
        if slot.as_ref().is_some_and(is_busy) {
            bail!("another restore is under way");
        }
        *slot = Some(job.clone());
    }
    let (state, wanted) = (state.clone(), job.clone());
    std::thread::spawn(move || {
        let found = find_out(&state, &path, &wanted, total);
        let _ = state.restore.update(
            &wanted.id,
            match found {
                Ok(found) => Stage::Ready(found),
                Err(error) => Stage::Failed {
                    error: format!("{error:#}"),
                },
            },
        );
    });
    Ok(job)
}

fn is_enough(in_backup: &Held, free: u64) -> bool {
    in_backup.bytes.saturating_add(SPARE) <= free
}

fn find_out(state: &Shared, path: &Path, job: &Job, total: Option<u64>) -> anyhow::Result<Found> {
    let (manifest, in_backup) = backup::look_for_account(path, &job.address, &mut |_, done| {
        state
            .restore
            .update(&job.id, Stage::Looking { done, total })
    })?;
    if in_backup.files == 0 {
        bail!("{} is not in this backup", job.address);
    }
    let free = free_space(&state.mail_root)?;
    Ok(Found {
        made_at: manifest.created,
        now: backup::account_in_place(&state.mail_root, &job.address)?,
        free,
        enough: is_enough(&in_backup, free),
        in_backup,
    })
}

#[derive(Deserialize)]
struct JobRequest {
    id: String,
}

/// Do what the page has shown: only for the job it has shown it for.
async fn restore(
    State(state): State<Shared>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let (db, input) = match require_db(&state).and_then(|db| Ok((db, parse(&body)?))) {
        Ok(it) => it,
        Err(error) => return error.into_response(),
    };
    let result = blocking(move || start_restore(state, db, input, peer)).await;
    outcome(result, StatusCode::CONFLICT)
}

fn start_restore(state: Shared, db: String, input: JobRequest, peer: Peer) -> anyhow::Result<Job> {
    // No backup is made meanwhile, nor by another program an account restored.
    let turn = Turn::take(&state.mail_root, Phase::Restoring, Duration::ZERO, || ())?;
    let (job, found) = {
        let mut slot = state.restore.get();
        let job = slot
            .as_mut()
            .filter(|job| job.id == input.id && job.since.elapsed() < GOOD_FOR)
            .context("this is out of date; look into the backup again")?;
        let Stage::Ready(found) = job.stage.clone() else {
            bail!("this was started already");
        };
        if !found.enough {
            bail!("there is not enough room on the disk");
        }
        job.stage = Stage::Restoring {
            done: 0,
            total: Some(found.in_backup.bytes),
        };
        (job.clone(), found)
    };
    let wanted = job.clone();
    let entry = entries::backup_restore(&wanted.backup, Some(&wanted.address));
    let mut running = activity::start(Path::new(&db), entry);
    std::thread::spawn(move || {
        let event =
            json!({ "peer": peer.label(), "address": wanted.address, "backup": wanted.backup });
        web_log!("info", "account_restore_started", { "restore": event });
        let stage = match put_back(&state, &db, &wanted, &found, turn) {
            Ok(aside) => {
                let mut event = event;
                event["aside"] = json!(aside);
                web_log!("info", "account_restored", { "restore": event });
                for folder in &aside {
                    running.note("What was there is in", folder.display());
                }
                running.finish(Path::new(&db), Ok(()));
                Stage::Done {
                    messages: found.in_backup.messages,
                    aside,
                }
            }
            Err(error) => {
                running.finish(Path::new(&db), Err(&error));
                let error = format!("{error:#}");
                web_log!("error", "account_restore_failed", { "restore": event, "error": error });
                Stage::Failed { error }
            }
        };
        let _ = state.restore.update(&wanted.id, stage);
    });
    Ok(job)
}

fn put_back(
    state: &Shared,
    db: &str,
    job: &Job,
    found: &Found,
    mut turn: Turn,
) -> anyhow::Result<Vec<PathBuf>> {
    // Both may have changed since somebody looked.
    let address = may_restore(state, db, &job.address)?;
    let known = known_backups(Path::new(db))?;
    let path = find(&folders(known.local.as_ref()), &job.backup)?;
    let free = free_space(&state.mail_root)?;
    if !is_enough(&found.in_backup, free) {
        bail!("there is not enough room on the disk any more");
    }
    let total = Some(found.in_backup.bytes);
    turn.expect(total);
    let restored = backup::restore_account_from(
        &path,
        &state.mail_root,
        &address,
        &address,
        true,
        &mut |phase, done| {
            turn.step(phase, done);
            state
                .restore
                .update(&job.id, Stage::Restoring { done, total })
        },
    )?;
    Ok(restored.moved_aside)
}

/// Forget about a look or a finished restore. One at work goes on to its end.
async fn close(State(state): State<Shared>, body: Bytes) -> Response {
    let input: JobRequest = match parse(&body) {
        Ok(input) => input,
        Err(error) => return error.into_response(),
    };
    let mut slot = state.restore.get();
    match slot.as_ref() {
        Some(job) if job.id == input.id => {
            if matches!(job.stage, Stage::Restoring { .. }) {
                let why = "the restore is at work and cannot be stopped".to_string();
                return ApiError(StatusCode::CONFLICT, why).into_response();
            }
            *slot = None;
        }
        _ => {}
    }
    super::ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::AdminState;
    use rmail_common::backup::{Sources, create_full};
    use rmail_common::backup_state::{self, Kind, Made};
    use std::sync::Arc;

    const NAME: &str = "rmail-20260102-031500.tar.zst";
    const ANN: &str = "ann@example.com";

    struct Server {
        dir: tempfile::TempDir,
        state: Shared,
    }

    impl Server {
        /// With a backup of one message, and another that came later.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
            std::fs::create_dir(&root).unwrap();
            rmail_common::db::init_db(&db).unwrap();
            for address in [ANN, "new@example.com"] {
                rmail_common::db::add_mailbox(&db, address, None, None, None).unwrap();
            }
            let state = AdminState::new(
                root.clone(),
                Some(db.to_string_lossy().into_owned()),
                None,
                Default::default(),
            );
            let server = Self {
                dir,
                state: Arc::new(state),
            };
            server.deliver();
            let sources = Sources {
                config: None,
                db: db.clone(),
                mail_root: root,
                tls: Vec::new(),
            };
            let place = server.folder();
            create_full(&sources, &place.join(NAME)).unwrap();
            let made = Made {
                name: NAME,
                ..Default::default()
            };
            let place = place.to_str().unwrap();
            backup_state::record(&db, Kind::Local, place, Ok(made), 1).unwrap();
            server.deliver();
            server
        }

        fn folder(&self) -> PathBuf {
            self.dir.path().join("backups")
        }

        fn deliver(&self) {
            let root = &self.state.mail_root;
            imap_state::deliver_message(root, "example.com", "ann", b"Subject: a\r\n\r\nx")
                .unwrap();
        }

        fn messages(&self) -> u64 {
            let held = backup::account_in_place(&self.state.mail_root, ANN);
            held.unwrap().messages
        }

        async fn view(&self) -> Value {
            body(show(State(self.state.clone())).await).await.1
        }

        async fn look(&self, backup: &str, address: &str) -> (StatusCode, Value) {
            let input = json!({"backup": backup, "address": address}).to_string();
            body(look(State(self.state.clone()), input.into()).await).await
        }

        async fn restore(&self, id: &Value) -> (StatusCode, Value) {
            let input = json!({ "id": id }).to_string();
            let peer = Extension(Peer(None));
            body(restore(State(self.state.clone()), peer, input.into()).await).await
        }

        /// The job once nothing is at work.
        async fn settled(&self) -> Value {
            for _ in 0..600 {
                let job = self.view().await["restore"].clone();
                if job["state"] != "looking" && job["state"] != "restoring" {
                    return job;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("still at work after half a minute");
        }
    }

    async fn body(response: Response) -> (StatusCode, Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn one_mailbox_is_restored_after_a_look() {
        let server = Server::new();
        let view = server.view().await;
        assert_eq!(view["backups"][0]["name"], NAME);
        assert_eq!(view["last"]["name"], NAME);
        assert_eq!(view["restore"], Value::Null);
        assert_eq!(view["running"], Value::Null);

        let (status, job) = server.look(NAME, ANN).await;
        assert_eq!((status, &job["state"]), (StatusCode::OK, &json!("looking")));
        let job = server.settled().await;
        assert_eq!(job["state"], "ready", "{job}");
        assert_eq!(
            (&job["in_backup"]["messages"], &job["now"]["messages"]),
            (&json!(1), &json!(2))
        );
        assert!(job["in_backup"]["newest"].as_i64().unwrap() > 1_700_000_000);
        assert!(job["now"]["newest"].as_i64() >= job["in_backup"]["newest"].as_i64());
        assert_eq!(server.messages(), 2);
        assert_eq!(server.view().await["moved_aside"], json!([]));

        // Only what was looked at, and once.
        let (status, _) = server.restore(&json!("another")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = server.restore(&job["id"]).await;
        assert_eq!(status, StatusCode::OK);
        let done = server.settled().await;
        assert_eq!(done["state"], "done", "{done}");
        assert_eq!(server.messages(), 1);
        let aside = Path::new(done["aside"][0].as_str().unwrap());
        assert!(aside.is_dir() && aside.starts_with(&server.state.mail_root));
        // It is found again later, also by a console that was restarted.
        let there = server.view().await["moved_aside"].clone();
        assert_eq!(there.as_array().unwrap().len(), 1, "{there}");
        assert_eq!(
            (&there[0]["account"], &there[0]["path"]),
            (&json!(ANN), &done["aside"][0])
        );
        let db = server.dir.path().join("rmail.db");
        let entries = activity::list(&db, &Default::default(), None, 10)
            .unwrap()
            .entries;
        let told: Vec<_> = entries
            .iter()
            .map(|entry| (&*entry.action, &*entry.result, entry.object.as_deref()))
            .collect();
        let entry = |result| ("backup.restore_mailbox", result, Some(ANN));
        assert_eq!(told, [entry("done"), entry("started")]);
        let (status, _) = server.restore(&job["id"]).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let input = json!({ "id": job["id"] }).to_string();
        let (status, _) = body(close(State(server.state.clone()), input.into()).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(server.view().await["restore"], Value::Null);
    }

    #[tokio::test]
    async fn nothing_but_listed_backups_and_mailboxes_of_here_is_looked_at() {
        let server = Server::new();
        // Beside the folder, and a link in it.
        std::fs::copy(
            server.folder().join(NAME),
            server.dir.path().join("rmail-beside.tar.zst"),
        )
        .unwrap();
        let link = server.folder().join("rmail-link.tar.zst");
        std::os::unix::fs::symlink(server.dir.path().join("rmail.db"), link).unwrap();
        for name in [
            "../rmail-beside.tar.zst",
            "rmail-/../../rmail-beside.tar.zst",
            "rmail-link.tar.zst",
            "rmail.db",
            "",
        ] {
            let (status, answer) = server.look(name, ANN).await;
            assert_eq!(status, StatusCode::CONFLICT, "{name}: {answer}");
        }
        for address in ["nobody@example.com", "../ann@example.com", "ann"] {
            let (status, answer) = server.look(NAME, address).await;
            assert_eq!(status, StatusCode::CONFLICT, "{address}: {answer}");
        }
        assert_eq!(server.view().await["restore"], Value::Null);
        // It is made after the backup.
        server.look(NAME, "new@example.com").await;
        let job = server.settled().await;
        assert_eq!(job["state"], "failed", "{job}");
    }

    #[tokio::test]
    async fn a_mailbox_on_legal_hold_is_left_alone() {
        let server = Server::new();
        let hold = |on| {
            imap_state::set_legal_hold(&server.state.mail_root, "example.com", "ann", on).unwrap();
        };
        hold(true);
        let (status, answer) = server.look(NAME, ANN).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(answer["error"].as_str().unwrap().contains("legal hold"));
        // And if that comes after the look.
        hold(false);
        server.look(NAME, ANN).await;
        let job = server.settled().await;
        hold(true);
        server.restore(&job["id"]).await;
        assert_eq!(server.settled().await["state"], "failed");
        assert_eq!(server.messages(), 2);
    }

    #[tokio::test]
    async fn no_restore_without_the_room_for_it() {
        let server = Server::new();
        server.look(NAME, ANN).await;
        let job = server.settled().await;
        assert_eq!(job["enough"], true);
        if let Some(Job {
            stage: Stage::Ready(found),
            ..
        }) = server.state.restore.get().as_mut()
        {
            found.enough = false;
        }
        let (status, answer) = server.restore(&job["id"]).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(answer["error"].as_str().unwrap().contains("room"));
        assert_eq!(server.messages(), 2);
        // And if it is used up after the look.
        if let Some(Job {
            stage: Stage::Ready(found),
            ..
        }) = server.state.restore.get().as_mut()
        {
            found.enough = true;
            found.in_backup.bytes = u64::MAX;
        }
        server.restore(&job["id"]).await;
        let job = server.settled().await;
        assert!(job["error"].as_str().unwrap().contains("room"), "{job}");
        assert_eq!(server.messages(), 2);
    }

    #[tokio::test]
    async fn no_restore_while_a_backup_is_made() {
        let server = Server::new();
        server.look(NAME, ANN).await;
        let job = server.settled().await;
        let root = &server.state.mail_root;
        let turn = Turn::take(root, Phase::Copying, Duration::ZERO, || ()).unwrap();
        assert_eq!(server.view().await["running"]["phase"], "copying");
        let (status, answer) = server.restore(&job["id"]).await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        drop(turn);
        // It can be tried again.
        let (status, _) = server.restore(&job["id"]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(server.settled().await["state"], "done");
    }
}
